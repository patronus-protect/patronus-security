use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use patronus_ark::{QueuedSecurityEvent, RequestId, SecurityGateway};
use tokio::sync::broadcast;

use crate::config::Config;
use crate::worker_admission::Admission;

const EVENT_CHANNEL_CAPACITY: usize = 64;
/// How long a finished `POST /v1/scan` request's events stay, so a client (or the
/// entrypoint) that opens `/v1/scan/{id}/events` only after the scan finished still gets
/// them all instead of a 404.
pub const FINISHED_RETENTION: Duration = Duration::from_secs(60);
/// The kept events of all finished requests together stay under this many bytes (their JSON
/// size); the oldest go first. A request whose events alone are larger is not kept.
pub const FINISHED_RETENTION_BYTES: usize = 64 * 1024 * 1024;

/// The events so far and a receiver of the ones still to come.
pub type Subscription = (
    Vec<QueuedSecurityEvent>,
    broadcast::Receiver<QueuedSecurityEvent>,
);

/// The events of one request and the subscribers that follow it.
struct RequestChannel {
    /// Every event published for this request so far, replayed to any
    /// subscriber that joins late.
    buffer: Vec<Arc<QueuedSecurityEvent>>,
    sender: broadcast::Sender<QueuedSecurityEvent>,
    /// When the request finished and the JSON bytes of its kept events.
    finished: Option<(Instant, usize)>,
    owner_key_hash: Option<String>,
    /// A `POST /v1/scan/sync` request: its handler subscribed when it registered it and
    /// answers from that receiver, so nothing is kept once it finished.
    answered_in_place: bool,
}

impl RequestChannel {
    fn new() -> Self {
        let (sender, _receiver) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            buffer: Vec::new(),
            sender,
            finished: None,
            owner_key_hash: None,
            answered_in_place: false,
        }
    }

    fn subscription(&self) -> Subscription {
        (
            self.buffer.iter().map(|event| (**event).clone()).collect(),
            self.sender.subscribe(),
        )
    }
}

/// The event channels of the requests a worker runs, and the finished ones it keeps for a
/// late subscriber: at most `retention` long and `max_bytes` in all.
struct Channels {
    open: HashMap<RequestId, RequestChannel>,
    /// The kept finished requests, oldest first.
    finished: VecDeque<RequestId>,
    finished_bytes: usize,
    retention: Duration,
    max_bytes: usize,
}

impl Channels {
    fn new(retention: Duration, max_bytes: usize) -> Self {
        Self {
            open: HashMap::new(),
            finished: VecDeque::new(),
            finished_bytes: 0,
            retention,
            max_bytes,
        }
    }

    fn publish(&mut self, event: QueuedSecurityEvent, now: Instant) {
        let request_id = event.request_id().to_string();
        let is_terminal = matches!(event, QueuedSecurityEvent::Finished { .. });
        let channel = self
            .open
            .entry(request_id.clone())
            .or_insert_with(RequestChannel::new);
        if channel.finished.is_some() {
            return;
        }
        channel.buffer.push(Arc::new(event.clone()));
        let _ = channel.sender.send(event);
        if !is_terminal {
            return;
        }
        if channel.answered_in_place {
            // Its handler holds a receiver, which still gets every event sent.
            self.open.remove(&request_id);
            return;
        }
        let bytes = channel.buffer.iter().map(|event| event_bytes(event)).sum();
        channel.finished = Some((now, bytes));
        self.finished_bytes += bytes;
        self.finished.push_back(request_id);
        self.evict(now);
    }

    /// Drop the oldest finished requests while they are past `retention` or the kept bytes
    /// exceed `max_bytes`.
    fn evict(&mut self, now: Instant) {
        while let Some(oldest) = self.finished.front() {
            if let Some((at, _)) = self.open.get(oldest).and_then(|channel| channel.finished) {
                if self.finished_bytes <= self.max_bytes && now.duration_since(at) < self.retention
                {
                    break;
                }
            }
            if let Some(oldest) = self.finished.pop_front() {
                self.remove(&oldest);
            }
        }
    }

    fn remove(&mut self, request_id: &str) {
        if let Some((_, bytes)) = self
            .open
            .remove(request_id)
            .and_then(|channel| channel.finished)
        {
            self.finished_bytes -= bytes;
        }
    }

    fn register(&mut self, request_id: RequestId, owner_key_hash: &str) {
        self.open
            .entry(request_id)
            .or_insert_with(RequestChannel::new)
            .owner_key_hash = Some(owner_key_hash.to_owned());
    }

    /// Register a request answered in place and subscribe to it in one step, so no event
    /// falls between the two. Finished already, it is handed over and not kept.
    fn register_answered_in_place(
        &mut self,
        request_id: RequestId,
        owner_key_hash: &str,
    ) -> Subscription {
        let channel = self
            .open
            .entry(request_id.clone())
            .or_insert_with(RequestChannel::new);
        channel.owner_key_hash = Some(owner_key_hash.to_owned());
        channel.answered_in_place = true;
        let subscription = channel.subscription();
        if channel.finished.is_some() {
            self.finished.retain(|id| *id != request_id);
            self.remove(&request_id);
        }
        subscription
    }

    fn subscribe(
        &mut self,
        request_id: &str,
        owner_key_hash: Option<&str>,
        now: Instant,
    ) -> Option<Subscription> {
        self.evict(now);
        let channel = self.open.get(request_id)?;
        if owner_key_hash.is_some_and(|owner| channel.owner_key_hash.as_deref() != Some(owner)) {
            return None;
        }
        Some(channel.subscription())
    }

    fn active_jobs(&self) -> usize {
        self.open
            .values()
            .filter(|channel| channel.finished.is_none())
            .count()
    }
}

/// The JSON size of an event, as a client receives it.
fn event_bytes(event: &QueuedSecurityEvent) -> usize {
    let mut counter = ByteCounter(0);
    let written = match event {
        QueuedSecurityEvent::Result(result) | QueuedSecurityEvent::Provisional(result) => {
            serde_json::to_writer(&mut counter, result)
        }
        QueuedSecurityEvent::Progress(progress) => serde_json::to_writer(&mut counter, progress),
        QueuedSecurityEvent::Finished { request_id, .. } => {
            serde_json::to_writer(&mut counter, request_id)
        }
    };
    // A value that does not serialize still holds memory: count at least its request id.
    written.map_or(event.request_id().len(), |()| counter.0)
}

/// Counts the bytes written to it.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub gateway: Arc<SecurityGateway>,
    channels: Arc<Mutex<Channels>>,
    pub admission: Arc<Mutex<Admission>>,
}

impl AppState {
    pub fn new(config: Config, gateway: SecurityGateway) -> Self {
        let state = Self {
            config: Arc::new(config),
            gateway: Arc::new(gateway),
            channels: Arc::new(Mutex::new(Channels::new(
                FINISHED_RETENTION,
                FINISHED_RETENTION_BYTES,
            ))),
            admission: Arc::new(Mutex::new(Admission::default())),
        };
        state.spawn_dispatcher();
        state
    }

    fn channels(&self) -> MutexGuard<'_, Channels> {
        self.channels
            .lock()
            .expect("channel registry mutex poisoned")
    }

    /// Whether accepted work still runs: a submission not yet enqueued or a job not finished,
    /// whether or not its client still listens.
    pub fn busy(&self) -> bool {
        let admission = self.admission.lock().expect("admission mutex poisoned");
        admission.active_submissions != 0 || self.active_jobs() != 0
    }

    /// Call while holding admission: active submissions cover the interval
    /// before enqueue/register, and channels cover all work after registration.
    pub fn active_jobs(&self) -> usize {
        self.channels().active_jobs()
    }

    /// The finished requests whose events are kept for a late subscriber, and their bytes.
    pub fn finished_events(&self) -> (usize, usize) {
        let mut channels = self.channels();
        channels.evict(Instant::now());
        (channels.finished.len(), channels.finished_bytes)
    }

    /// Ensure the event buffer of a `POST /v1/scan` request exists. The dispatcher also
    /// creates the buffer on first event, covering fast scans that finish before the HTTP
    /// handler returns from enqueueing. Once finished, it stays for
    /// [`FINISHED_RETENTION`], within [`FINISHED_RETENTION_BYTES`].
    pub fn register(&self, request_id: RequestId, owner_key_hash: &str) {
        self.channels().register(request_id, owner_key_hash);
    }

    /// Register a `POST /v1/scan/sync` request and subscribe to it: its handler answers from
    /// this subscription, and nothing of it stays once it finished.
    pub fn register_answered_in_place(
        &self,
        request_id: RequestId,
        owner_key_hash: &str,
    ) -> Subscription {
        self.channels()
            .register_answered_in_place(request_id, owner_key_hash)
    }

    /// Subscribe to the event stream for a request registered via
    /// [`register`]: replays every event recorded so far, then continues
    /// with a live receiver for subsequent ones. Returns `None` once the
    /// finished request is no longer kept.
    pub fn subscribe(&self, request_id: &str) -> Option<Subscription> {
        self.channels().subscribe(request_id, None, Instant::now())
    }

    pub fn subscribe_for_key(
        &self,
        request_id: &str,
        owner_key_hash: &str,
    ) -> Option<Subscription> {
        self.channels()
            .subscribe(request_id, Some(owner_key_hash), Instant::now())
    }

    /// Background thread that drains `SecurityGateway::consume_next_event`
    /// (a single shared queue covering all concurrently running requests)
    /// and fans each event out to the channel registered for its
    /// `request_id`. `SecurityGateway` itself schedules and executes many
    /// requests concurrently; this loop only routes their results.
    fn spawn_dispatcher(&self) {
        let gateway = Arc::clone(&self.gateway);
        let channels = Arc::clone(&self.channels);
        std::thread::spawn(move || loop {
            let Some(event) = gateway.consume_next_event(Some(Duration::from_secs(1))) else {
                continue;
            };
            channels
                .lock()
                .expect("channel registry mutex poisoned")
                .publish(event, Instant::now());
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use patronus_ark::{QueuedSecurityProgress, SecurityRequestCompletion};

    fn progress(request_id: &str, padding: usize) -> QueuedSecurityEvent {
        QueuedSecurityEvent::Progress(QueuedSecurityProgress {
            request_id: request_id.into(),
            category: "x".repeat(padding),
            model: String::new(),
            stage: String::new(),
            completed_chunks: 0,
            total_chunks: 0,
            inferred_chunks: 0,
            propagated_chunks: 0,
            cache_hits: 0,
            early_exit: false,
            coverage: 0.0,
            details: HashMap::new(),
        })
    }

    fn finished(request_id: &str) -> QueuedSecurityEvent {
        QueuedSecurityEvent::Finished {
            request_id: request_id.into(),
            completion: SecurityRequestCompletion::Complete,
        }
    }

    fn run(channels: &mut Channels, request_id: &str, padding: usize, now: Instant) {
        channels.publish(progress(request_id, padding), now);
        channels.publish(finished(request_id), now);
    }

    #[test]
    fn a_sync_request_keeps_nothing_once_it_finished() {
        let mut channels = Channels::new(FINISHED_RETENTION, FINISHED_RETENTION_BYTES);
        let now = Instant::now();
        for index in 0..100 {
            let id = format!("sync-{index}");
            let (replayed, mut receiver) = channels.register_answered_in_place(id.clone(), "key");
            assert!(replayed.is_empty());
            run(&mut channels, &id, 100_000, now);
            // The handler still gets both events from its receiver.
            assert!(matches!(
                receiver.try_recv(),
                Ok(QueuedSecurityEvent::Progress(_))
            ));
            assert!(matches!(
                receiver.try_recv(),
                Ok(QueuedSecurityEvent::Finished { .. })
            ));
        }
        assert!(channels.open.is_empty());
        assert_eq!((channels.finished.len(), channels.finished_bytes), (0, 0));
    }

    #[test]
    fn a_sync_request_that_finished_before_its_handler_registered_it_is_handed_over() {
        let mut channels = Channels::new(FINISHED_RETENTION, FINISHED_RETENTION_BYTES);
        run(&mut channels, "fast", 10, Instant::now());
        let (replayed, _) = channels.register_answered_in_place("fast".into(), "key");
        assert!(matches!(
            replayed.last(),
            Some(QueuedSecurityEvent::Finished { .. })
        ));
        assert!(channels.open.is_empty());
        assert_eq!((channels.finished.len(), channels.finished_bytes), (0, 0));
    }

    #[test]
    fn an_async_request_can_be_fetched_within_the_retention_and_not_after() {
        let mut channels = Channels::new(FINISHED_RETENTION, FINISHED_RETENTION_BYTES);
        let start = Instant::now();
        channels.register("async".into(), "key");
        run(&mut channels, "async", 10, start);
        let late = start + FINISHED_RETENTION - Duration::from_secs(1);
        let (events, _) = channels
            .subscribe("async", Some("key"), late)
            .expect("kept within the retention");
        assert_eq!(events.len(), 2);
        assert!(channels.subscribe("async", Some("other"), late).is_none());
        assert!(channels
            .subscribe("async", Some("key"), start + FINISHED_RETENTION)
            .is_none());
        assert_eq!(channels.finished_bytes, 0);
    }

    #[test]
    fn finished_async_requests_stay_under_the_byte_bound_oldest_first() {
        let mut channels = Channels::new(FINISHED_RETENTION, 10_000);
        let now = Instant::now();
        for index in 0..10 {
            let id = format!("async-{index}");
            channels.register(id.clone(), "key");
            run(&mut channels, &id, 3_000, now);
            assert!(channels.finished_bytes <= 10_000);
        }
        // About 3 KB each: the last three stay, the older ones went first.
        let kept: Vec<&str> = channels.finished.iter().map(String::as_str).collect();
        assert_eq!(kept, ["async-7", "async-8", "async-9"]);
        assert!(channels.subscribe("async-6", None, now).is_none());
        assert!(channels.subscribe("async-9", None, now).is_some());
        // One request larger than the bound is not kept at all.
        channels.register("huge".into(), "key");
        run(&mut channels, "huge", 20_000, now);
        assert!(channels.subscribe("huge", None, now).is_none());
        assert!(channels.finished_bytes <= 10_000);
    }

    #[test]
    fn a_running_request_is_never_evicted() {
        let mut channels = Channels::new(Duration::ZERO, 0);
        let now = Instant::now();
        channels.register("running".into(), "key");
        channels.publish(progress("running", 50_000), now);
        run(&mut channels, "done", 10, now);
        let later = now + Duration::from_secs(3600);
        assert!(channels.subscribe("running", Some("key"), later).is_some());
        assert_eq!(channels.active_jobs(), 1);
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        #[derive(Debug, Clone)]
        enum Step {
            Async { id: u8, padding: usize },
            Sync { id: u8, padding: usize },
            Event { id: u8, padding: usize },
            Finish { id: u8 },
            Wait { secs: u64 },
            Subscribe { id: u8 },
        }

        fn step() -> impl Strategy<Value = Step> {
            prop_oneof![
                (0u8..16, 0usize..4_000).prop_map(|(id, padding)| Step::Async { id, padding }),
                (0u8..16, 0usize..4_000).prop_map(|(id, padding)| Step::Sync { id, padding }),
                (0u8..16, 0usize..4_000).prop_map(|(id, padding)| Step::Event { id, padding }),
                (0u8..16).prop_map(|id| Step::Finish { id }),
                (0u64..90).prop_map(|secs| Step::Wait { secs }),
                (0u8..16).prop_map(|id| Step::Subscribe { id }),
            ]
        }

        proptest! {
            /// Whatever requests run, finish and are fetched: the kept finished events never
            /// exceed the byte bound and add up to what is counted, no request answered in
            /// place stays once it finished, a subscription never returns a finished request
            /// past the retention, and a running request is always there.
            #[test]
            fn finished_events_never_exceed_the_bound(
                steps in proptest::collection::vec(step(), 1..80),
                max_bytes in 0usize..20_000,
            ) {
                let retention = Duration::from_secs(60);
                let mut channels = Channels::new(retention, max_bytes);
                let mut now = Instant::now();
                let mut receivers = Vec::new();
                for step in steps {
                    match step {
                        Step::Async { id, padding } => {
                            channels.register(format!("a{id}"), "key");
                            channels.publish(progress(&format!("a{id}"), padding), now);
                        }
                        Step::Sync { id, padding } => {
                            receivers.push(channels.register_answered_in_place(format!("s{id}"), "key"));
                            channels.publish(progress(&format!("s{id}"), padding), now);
                        }
                        Step::Event { id, padding } => {
                            channels.publish(progress(&format!("a{id}"), padding), now);
                        }
                        Step::Finish { id } => {
                            channels.publish(finished(&format!("a{id}")), now);
                            channels.publish(finished(&format!("s{id}")), now);
                        }
                        Step::Wait { secs } => now += Duration::from_secs(secs),
                        Step::Subscribe { id } => {
                            let _ = channels.subscribe(&format!("a{id}"), Some("key"), now);
                        }
                    }
                    prop_assert!(channels.finished_bytes <= max_bytes);
                    let kept: usize = channels
                        .open
                        .values()
                        .filter_map(|channel| channel.finished.map(|(_, bytes)| bytes))
                        .sum();
                    prop_assert_eq!(kept, channels.finished_bytes);
                    let mut expired = Vec::new();
                    for (id, channel) in &channels.open {
                        match channel.finished {
                            Some((at, _)) => {
                                prop_assert!(!channel.answered_in_place, "{} stayed", id);
                                prop_assert!(channels.finished.contains(id));
                                if now.duration_since(at) >= retention {
                                    expired.push(id.clone());
                                }
                            }
                            None => prop_assert!(!channels.finished.contains(id)),
                        }
                    }
                    let running: Vec<String> = channels
                        .open
                        .iter()
                        .filter(|(_, channel)| channel.finished.is_none())
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in expired {
                        prop_assert!(channels.subscribe(&id, None, now).is_none());
                    }
                    for id in running {
                        prop_assert!(channels.subscribe(&id, None, now).is_some());
                    }
                }
            }
        }
    }
}
