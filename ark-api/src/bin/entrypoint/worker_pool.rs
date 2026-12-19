use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::WorkerConfig;

/// The most submissions the gateway sends one worker at a time (`gateway.max_inflight_per_worker`,
/// else the worker's `l3_threads`): a worker with several L3 threads runs that many documents
/// at once.
pub(super) const MAX_INFLIGHT_PER_WORKER: usize = 16;

#[derive(Clone, Deserialize)]
pub(super) struct WorkerStatus {
    pub instance_id: String,
    pub epoch: u64,
    pub ready: bool,
    pub active_submissions: usize,
    pub active_jobs: usize,
    /// Documents the worker scans at once; absent from workers before it was reported.
    #[serde(default)]
    pub l3_threads: Option<usize>,
}

struct PoolState {
    idle: VecDeque<WorkerConfig>,
    quarantined: HashSet<String>,
    status: HashMap<String, (WorkerStatus, Instant)>,
    active: HashMap<String, usize>,
    /// The slots of each worker the admission semaphore counts: those it last reported.
    counted_slots: HashMap<String, usize>,
    /// Admission permits still to remove after a worker came back with fewer slots: they were
    /// held then, and are removed as they come back ([`WorkerPool::reserve`]).
    admission_debt: usize,
}

/// Each bounded slot is held until every upstream job finishes. Recovery
/// requires all leases to drain and an authenticated idle fence.
pub(super) struct WorkerPool {
    workers: Vec<WorkerConfig>,
    /// `gateway.max_inflight_per_worker`; unset, each worker's `l3_threads` ([`Self::slots_of`]).
    max_inflight_per_worker: Option<usize>,
    state: Mutex<PoolState>,
    slots: Arc<Semaphore>,
    admission: Arc<Semaphore>,
}

pub(super) struct WorkerLease {
    pub worker: WorkerConfig,
    pub instance_id: String,
    pub epoch: u64,
    pool: Arc<WorkerPool>,
    slot: Option<OwnedSemaphorePermit>,
    _admission: Arc<OwnedSemaphorePermit>,
    reusable: AtomicBool,
    unfinished: AtomicUsize,
}

impl PoolState {
    fn healthy(&self, name: &str) -> bool {
        self.status.get(name).is_some_and(|(status, checked)| {
            status.ready && checked.elapsed() < Duration::from_secs(5)
        })
    }
}

impl WorkerPool {
    #[cfg(test)]
    pub fn new(workers: Vec<WorkerConfig>, max_waiting: usize) -> Arc<Self> {
        Self::with_capacity(workers, max_waiting, Some(1))
    }

    /// A pool that admits each worker's slots and `max_waiting` requests waiting for one. A
    /// worker takes `max_inflight_per_worker` submissions at once, or when that is unset as many
    /// as it reports L3 threads.
    pub fn with_capacity(
        workers: Vec<WorkerConfig>,
        max_waiting: usize,
        max_inflight_per_worker: Option<usize>,
    ) -> Arc<Self> {
        assert!(max_inflight_per_worker
            .is_none_or(|inflight| (1..=MAX_INFLIGHT_PER_WORKER).contains(&inflight)));
        // Until a worker reports its threads, admission counts one slot for it.
        let counted = max_inflight_per_worker.unwrap_or(1);
        Arc::new(Self {
            slots: Arc::new(Semaphore::new(0)),
            admission: Arc::new(Semaphore::new(workers.len() * counted + max_waiting)),
            state: Mutex::new(PoolState {
                idle: VecDeque::new(),
                quarantined: workers.iter().map(|worker| worker.name.clone()).collect(),
                status: HashMap::new(),
                active: HashMap::new(),
                counted_slots: workers
                    .iter()
                    .map(|worker| (worker.name.clone(), counted))
                    .collect(),
                admission_debt: 0,
            }),
            workers,
            max_inflight_per_worker,
        })
    }

    /// The submissions a worker with `status` takes at once.
    fn slots_of(&self, status: &WorkerStatus) -> usize {
        self.max_inflight_per_worker
            .or(status.l3_threads)
            .unwrap_or(1)
            .clamp(1, MAX_INFLIGHT_PER_WORKER)
    }

    /// One healthy worker at `url`.
    #[cfg(test)]
    pub fn healthy_test_pool(url: &str) -> Arc<Self> {
        let worker = WorkerConfig {
            name: "healthy-fixture".into(),
            url: url.into(),
        };
        let pool = Self::new(vec![worker.clone()], 0);
        pool.recovered(
            &worker,
            WorkerStatus {
                instance_id: "fixture-process".into(),
                epoch: 1,
                ready: true,
                active_submissions: 0,
                active_jobs: 0,
                l3_threads: None,
            },
        );
        pool
    }

    pub fn ready(&self) -> bool {
        let state = self.state.lock().expect("worker state mutex poisoned");
        self.workers
            .iter()
            .any(|worker| !state.quarantined.contains(&worker.name) && state.healthy(&worker.name))
    }

    pub fn reserve(&self) -> Result<Arc<OwnedSemaphorePermit>, &'static str> {
        {
            let mut state = self.state.lock().expect("worker state mutex poisoned");
            if state.admission_debt > 0 {
                state.admission_debt -= self.admission.forget_permits(state.admission_debt);
            }
        }
        self.admission
            .clone()
            .try_acquire_owned()
            .map(Arc::new)
            .map_err(|_| "worker queue full")
    }

    #[cfg(test)]
    pub async fn acquire(self: &Arc<Self>) -> Result<Arc<WorkerLease>, &'static str> {
        self.acquire_reserved(self.reserve()?).await
    }

    pub async fn acquire_reserved(
        self: &Arc<Self>,
        admission: Arc<OwnedSemaphorePermit>,
    ) -> Result<Arc<WorkerLease>, &'static str> {
        loop {
            // Semaphore waiters are FIFO; the next completion supplies their worker.
            let slot = self
                .slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| "worker pool closed")?;
            let mut state = self.state.lock().expect("worker state mutex poisoned");
            let worker = state
                .idle
                .pop_front()
                .expect("worker slot without idle worker");
            if state.quarantined.contains(&worker.name) || !state.healthy(&worker.name) {
                state.quarantined.insert(worker.name.clone());
                slot.forget();
                continue;
            }
            *state.active.entry(worker.name.clone()).or_default() += 1;
            let status = &state.status[&worker.name].0;
            return Ok(Arc::new(WorkerLease {
                instance_id: status.instance_id.clone(),
                epoch: status.epoch,
                worker,
                pool: self.clone(),
                slot: Some(slot),
                _admission: admission,
                reusable: AtomicBool::new(true),
                unfinished: AtomicUsize::new(0),
            }));
        }
    }

    fn recovered(&self, worker: &WorkerConfig, status: WorkerStatus) {
        if !status.ready
            || status.active_submissions != 0
            || status.active_jobs != 0
            || status.instance_id.is_empty()
        {
            return;
        }
        let mut state = self.state.lock().expect("worker state mutex poisoned");
        if state.active.get(&worker.name).copied().unwrap_or(0) != 0
            || state.idle.iter().any(|idle| idle.name == worker.name)
        {
            return;
        }
        if state.quarantined.remove(&worker.name) {
            let slots = self.slots_of(&status);
            let counted = std::mem::replace(
                state.counted_slots.entry(worker.name.clone()).or_default(),
                slots,
            );
            // Admission follows the worker's slots: room for further ones, so they never wait
            // on admission, and fewer permits when it came back with fewer.
            if slots > counted {
                let grow = slots - counted;
                let repaid = grow.min(state.admission_debt);
                state.admission_debt -= repaid;
                self.admission.add_permits(grow - repaid);
            } else if slots < counted {
                let shrink = counted - slots;
                state.admission_debt += shrink - self.admission.forget_permits(shrink);
            }
            state
                .status
                .insert(worker.name.clone(), (status, Instant::now()));
            for _ in 0..slots {
                state.idle.push_back(worker.clone());
            }
            self.slots.add_permits(slots);
            tracing::info!(worker = %worker.name, "worker admitted after idle fence");
        }
    }

    fn observed(&self, worker: &WorkerConfig, status: Option<WorkerStatus>) {
        let mut state = self.state.lock().expect("worker state mutex poisoned");
        let Some((previous, checked)) = state.status.get_mut(&worker.name) else {
            return;
        };
        let healthy = status.as_ref().is_some_and(|status| {
            status.ready
                && status.instance_id == previous.instance_id
                && status.epoch == previous.epoch
        });
        previous.ready = healthy;
        *checked = Instant::now();
        if !healthy {
            self.quarantine_locked(&mut state, &worker.name);
        }
    }

    fn quarantine_locked(&self, state: &mut PoolState, name: &str) {
        state.quarantined.insert(name.to_owned());
        // An awakened acquirer may already own a permit. Leave its entry in
        // place: it will observe quarantine and consume the remaining slot.
        while let Some(index) = state.idle.iter().position(|idle| idle.name == name) {
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                break;
            };
            state.idle.remove(index);
            slot.forget();
        }
    }

    pub fn spawn_monitor(self: &Arc<Self>, client: reqwest::Client, token: String) {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                futures::future::join_all(pool.workers.iter().map(|worker| {
                    let pool = &pool;
                    let client = &client;
                    let token = &token;
                    async move {
                        let recover = pool
                            .state
                            .lock()
                            .expect("worker state mutex poisoned")
                            .quarantined
                            .contains(&worker.name);
                        let path = if recover {
                            "/internal/recover"
                        } else {
                            "/internal/status"
                        };
                        let url = format!("{}{}", worker.url.trim_end_matches('/'), path);
                        let request = if recover {
                            client.post(url)
                        } else {
                            client.get(url)
                        };
                        // Bound both response headers and JSON body reads.
                        let status = tokio::time::timeout(Duration::from_millis(500), async {
                            let mut response = request.bearer_auth(token).send().await.ok()?;
                            if !response.status().is_success() {
                                return None;
                            }
                            let mut body = Vec::new();
                            while let Some(chunk) = response.chunk().await.ok()? {
                                if body.len() + chunk.len() > 4096 {
                                    return None;
                                }
                                body.extend_from_slice(&chunk);
                            }
                            serde_json::from_slice::<WorkerStatus>(&body).ok()
                        })
                        .await
                        .ok()
                        .flatten();
                        if recover {
                            if let Some(status) = status {
                                pool.recovered(worker, status);
                            }
                        } else {
                            pool.observed(worker, status);
                        }
                    }
                }))
                .await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
}

impl WorkerLease {
    pub fn start_dispatch(&self) {
        self.unfinished.store(1, Ordering::Relaxed);
    }
    pub fn accepted(&self, jobs: usize) {
        self.unfinished.store(jobs, Ordering::Relaxed);
    }
    pub fn finished(&self) {
        self.unfinished.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn quarantine(&self) {
        self.reusable.store(false, Ordering::Relaxed);
        let mut state = self.pool.state.lock().expect("worker state mutex poisoned");
        self.pool.quarantine_locked(&mut state, &self.worker.name);
    }
}

impl Drop for WorkerLease {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock().expect("worker state mutex poisoned");
        *state
            .active
            .get_mut(&self.worker.name)
            .expect("active lease missing") -= 1;
        if !state.quarantined.contains(&self.worker.name)
            && self.reusable.load(Ordering::Relaxed)
            && self.unfinished.load(Ordering::Relaxed) == 0
            && state.healthy(&self.worker.name)
        {
            state.idle.push_back(self.worker.clone());
            // Return the permit only after publishing the idle worker.
        } else if let Some(slot) = self.slot.take() {
            self.pool.quarantine_locked(&mut state, &self.worker.name);
            slot.forget();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn pool(count: usize, waiting: usize) -> Arc<WorkerPool> {
        let pool = WorkerPool::new(
            (1..=count)
                .map(|i| WorkerConfig {
                    name: format!("worker-{i}"),
                    url: format!("http://worker-{i}:8080"),
                })
                .collect(),
            waiting,
        );
        for worker in &pool.workers {
            pool.recovered(worker, healthy_status());
        }
        pool
    }

    fn healthy_status() -> WorkerStatus {
        WorkerStatus {
            instance_id: "process-1".into(),
            epoch: 1,
            ready: true,
            active_submissions: 0,
            active_jobs: 0,
            l3_threads: None,
        }
    }

    #[tokio::test]
    async fn next_request_uses_first_finished_worker_not_round_robin() {
        let pool = pool(3, 2);
        let slow = pool.acquire().await.unwrap();
        let fast = pool.acquire().await.unwrap();
        let other = pool.acquire().await.unwrap();
        let waiting_pool = pool.clone();
        let next = tokio::spawn(async move { waiting_pool.acquire().await.unwrap() });
        tokio::task::yield_now().await;
        assert!(
            !next.is_finished(),
            "busy workers must not receive another request"
        );
        drop(fast);
        let next = tokio::time::timeout(Duration::from_secs(1), next)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.worker.name, "worker-2");
        assert_eq!(slow.worker.name, "worker-1");
        assert_eq!(other.worker.name, "worker-3");
    }

    #[tokio::test]
    async fn batch_lease_is_held_until_last_job_finishes() {
        let pool = pool(1, 1);
        let first = pool.acquire().await.unwrap();
        let second = first.clone();
        drop(first);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), pool.acquire())
                .await
                .is_err()
        );
        drop(second);
        assert!(tokio::time::timeout(Duration::from_secs(1), pool.acquire())
            .await
            .unwrap()
            .is_ok());
    }

    #[tokio::test]
    async fn cancelled_waiter_releases_admission_and_saturation_is_bounded() {
        let pool = pool(1, 1);
        let active = pool.acquire().await.unwrap();
        let waiting_pool = pool.clone();
        let waiting = tokio::spawn(async move { waiting_pool.acquire().await });
        tokio::task::yield_now().await;
        assert!(matches!(pool.acquire().await, Err("worker queue full")));
        waiting.abort();
        let _ = waiting.await;
        drop(active);
        assert!(pool.acquire().await.is_ok());
    }

    #[tokio::test]
    async fn uncertain_worker_is_not_reused_but_other_workers_continue() {
        let pool = pool(2, 1);
        let failed = pool.acquire().await.unwrap();
        failed.quarantine();
        drop(failed);
        for _ in 0..3 {
            let active = pool.acquire().await.unwrap();
            assert_eq!(active.worker.name, "worker-2");
        }
    }

    #[tokio::test]
    async fn cancelled_dispatch_does_not_release_an_upstream_worker_still_computing() {
        let pool = pool(2, 1);
        let cancelled = pool.acquire().await.unwrap();
        cancelled.start_dispatch();
        drop(cancelled);
        assert_eq!(pool.acquire().await.unwrap().worker.name, "worker-2");
    }

    #[tokio::test]
    async fn accepted_batch_is_reusable_only_after_all_terminal_events() {
        let pool = pool(1, 1);
        let batch = pool.acquire().await.unwrap();
        batch.start_dispatch();
        batch.accepted(2);
        batch.finished();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), pool.acquire())
                .await
                .is_err()
        );
        batch.finished();
        drop(batch);
        assert!(pool.acquire().await.is_ok());
    }
    #[tokio::test]
    async fn busy_healthy_worker_remains_ready_but_quarantine_does_not() {
        let pool = pool(1, 0);
        let worker = pool.acquire().await.unwrap();
        assert!(pool.ready());
        worker.quarantine();
        drop(worker);
        assert!(!pool.ready());
    }

    #[tokio::test]
    async fn recovery_requires_idle_and_does_not_duplicate_slots() {
        let pool = pool(1, 0);
        let worker = pool.acquire().await.unwrap();
        let config = worker.worker.clone();
        worker.quarantine();
        drop(worker);
        let mut busy = healthy_status();
        busy.active_jobs = 1;
        pool.recovered(&config, busy);
        assert!(!pool.ready());
        let mut submitting = healthy_status();
        submitting.active_submissions = 1;
        pool.recovered(&config, submitting);
        assert!(!pool.ready());
        let mut recovered = healthy_status();
        recovered.epoch = 2;
        pool.recovered(&config, recovered.clone());
        pool.recovered(&config, recovered);
        assert!(pool.ready());
        assert_eq!(pool.slots.available_permits(), 1);
        assert_eq!(pool.acquire().await.unwrap().epoch, 2);
    }

    #[tokio::test]
    async fn failed_idle_worker_is_removed_and_restarted_worker_needs_new_fence() {
        let pool = pool(1, 0);
        let worker = pool.workers[0].clone();
        let mut restarted = healthy_status();
        restarted.instance_id = "process-2".into();
        pool.observed(&worker, Some(restarted.clone()));
        assert!(!pool.ready());
        assert_eq!(pool.slots.available_permits(), 0);
        pool.recovered(&worker, restarted);
        let lease = pool.acquire().await.unwrap();
        assert_eq!(lease.instance_id, "process-2");
    }

    #[tokio::test]
    async fn failed_busy_worker_is_quarantined_on_release() {
        let pool = pool(1, 0);
        let worker = pool.acquire().await.unwrap();
        pool.observed(&worker.worker, None);
        assert!(!pool.ready());
        drop(worker);
        assert_eq!(pool.slots.available_permits(), 0);
        assert!(pool.state.lock().unwrap().quarantined.contains("worker-1"));
    }
    #[tokio::test]
    async fn overlap_is_bounded_and_waits_for_a_completed_slot() {
        let worker = WorkerConfig {
            name: "worker".into(),
            url: "http://worker".into(),
        };
        let pool = WorkerPool::with_capacity(vec![worker.clone()], 1, Some(2));
        pool.recovered(&worker, healthy_status());
        let first = pool.acquire().await.unwrap();
        first.start_dispatch();
        let second = pool.acquire().await.unwrap();
        second.start_dispatch();
        let waiting_pool = pool.clone();
        let third = tokio::spawn(async move { waiting_pool.acquire().await.unwrap() });
        tokio::task::yield_now().await;
        assert!(!third.is_finished());
        assert!(matches!(pool.reserve(), Err("worker queue full")));
        second.finished();
        drop(second);
        let third = tokio::time::timeout(Duration::from_secs(1), third)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(third.worker.name, first.worker.name);
        first.finished();
    }

    #[tokio::test]
    async fn a_worker_takes_up_to_its_inflight_submissions_at_once() {
        let worker = WorkerConfig {
            name: "worker".into(),
            url: "http://worker".into(),
        };
        let pool = WorkerPool::with_capacity(vec![worker.clone()], 1, Some(4));
        pool.recovered(&worker, healthy_status());
        let mut leases = Vec::new();
        for _ in 0..4 {
            let lease = tokio::time::timeout(Duration::from_secs(1), pool.acquire())
                .await
                .expect("a free slot is leased at once")
                .unwrap();
            lease.start_dispatch();
            leases.push(lease);
        }
        let waiting_pool = pool.clone();
        let fifth = tokio::spawn(async move { waiting_pool.acquire().await.unwrap() });
        tokio::task::yield_now().await;
        assert!(!fifth.is_finished());
        let done = leases.pop().unwrap();
        done.finished();
        drop(done);
        let fifth = tokio::time::timeout(Duration::from_secs(1), fifth)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fifth.worker.name, worker.name);
        fifth.finished();
        for lease in leases {
            lease.finished();
        }
    }

    /// Without `max_inflight_per_worker`, a worker takes as many submissions at once as it
    /// reports L3 threads, and admission makes room for them; one that reports none takes one.
    #[tokio::test]
    async fn an_unset_inflight_takes_the_l3_threads_each_worker_reports() {
        let worker = |name: &str| WorkerConfig {
            name: name.into(),
            url: format!("http://{name}"),
        };
        let (threaded, plain) = (worker("threaded"), worker("plain"));
        let pool = WorkerPool::with_capacity(vec![threaded.clone(), plain.clone()], 1, None);
        pool.recovered(
            &threaded,
            WorkerStatus {
                l3_threads: Some(3),
                ..healthy_status()
            },
        );
        pool.recovered(&plain, healthy_status());
        let mut leases = Vec::new();
        for _ in 0..4 {
            let lease = tokio::time::timeout(Duration::from_secs(1), pool.acquire())
                .await
                .expect("a free slot is leased at once")
                .unwrap();
            lease.start_dispatch();
            leases.push(lease);
        }
        let held = |name: &str| {
            leases
                .iter()
                .filter(|lease| lease.worker.name == name)
                .count()
        };
        assert_eq!((held("threaded"), held("plain")), (3, 1));
        // Four slots and one waiting request: the next is admitted, the one after is not.
        let waiting = pool.reserve().expect("one request may wait");
        assert!(pool.reserve().is_err());
        drop(waiting);
        for lease in leases {
            lease.finished();
        }
    }

    /// A worker that comes back with fewer L3 threads takes fewer requests in admission too,
    /// also when requests held admission while it shrank.
    #[tokio::test]
    async fn admission_shrinks_when_a_worker_comes_back_with_fewer_slots() {
        let worker = WorkerConfig {
            name: "worker".into(),
            url: "http://worker".into(),
        };
        let pool = WorkerPool::with_capacity(vec![worker.clone()], 0, None);
        let threads = |n| WorkerStatus {
            l3_threads: Some(n),
            ..healthy_status()
        };
        let admitted = |pool: &WorkerPool| {
            let held: Vec<_> = std::iter::from_fn(|| pool.reserve().ok()).collect();
            held.len()
        };
        pool.recovered(&worker, threads(16));
        assert_eq!(admitted(&pool), 16);
        // It restarts with one thread while three requests hold admission.
        let held: Vec<_> = (0..3).map(|_| pool.reserve().unwrap()).collect();
        pool.quarantine_locked(&mut pool.state.lock().unwrap(), &worker.name);
        pool.recovered(&worker, threads(1));
        assert!(pool.reserve().is_err());
        drop(held);
        assert_eq!(admitted(&pool), 1);
        // Back to four threads: admission grows again.
        pool.quarantine_locked(&mut pool.state.lock().unwrap(), &worker.name);
        pool.recovered(&worker, threads(4));
        assert_eq!(admitted(&pool), 4);
    }

    #[tokio::test]
    async fn overlapping_failure_quarantines_every_slot_until_all_leases_drain() {
        let worker = WorkerConfig {
            name: "worker".into(),
            url: "http://worker".into(),
        };
        let pool = WorkerPool::with_capacity(vec![worker.clone()], 1, Some(2));
        pool.recovered(&worker, healthy_status());
        let first = pool.acquire().await.unwrap();
        let second = pool.acquire().await.unwrap();
        first.quarantine();
        drop(first);
        pool.recovered(&worker, healthy_status());
        assert!(!pool.ready());
        assert_eq!(pool.slots.available_permits(), 0);
        drop(second);
        let mut status = healthy_status();
        status.epoch = 2;
        pool.recovered(&worker, status.clone());
        pool.recovered(&worker, status);
        assert_eq!(pool.slots.available_permits(), 2);
        assert_eq!(pool.acquire().await.unwrap().epoch, 2);
    }

    #[tokio::test]
    async fn overlapping_cancellation_removes_unused_slots() {
        let worker = WorkerConfig {
            name: "worker".into(),
            url: "http://worker".into(),
        };
        let pool = WorkerPool::with_capacity(vec![worker.clone()], 0, Some(2));
        pool.recovered(&worker, healthy_status());
        let first = pool.acquire().await.unwrap();
        first.start_dispatch();
        drop(first);
        assert!(!pool.ready());
        assert_eq!(pool.slots.available_permits(), 0);
        assert!(pool.state.lock().unwrap().idle.is_empty());
    }
    #[tokio::test]
    async fn quarantine_drains_slots_already_assigned_to_waiters() {
        let worker = WorkerConfig {
            name: "worker".into(),
            url: "http://worker".into(),
        };
        let pool = WorkerPool::with_capacity(vec![worker.clone()], 1, Some(2));
        pool.recovered(&worker, healthy_status());
        let first = pool.acquire().await.unwrap();
        let second = pool.acquire().await.unwrap();
        let waiting_pool = pool.clone();
        let waiter = tokio::spawn(async move { waiting_pool.acquire().await.unwrap() });
        tokio::task::yield_now().await;
        // On this single-thread runtime the waiter owns the released permit,
        // but cannot inspect its idle entry until we yield again.
        drop(second);
        first.quarantine();
        drop(first);
        pool.recovered(&worker, healthy_status());
        assert!(!pool.ready());
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        assert!(pool.state.lock().unwrap().idle.is_empty());
        let mut status = healthy_status();
        status.epoch = 2;
        pool.recovered(&worker, status);
        let recovered = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.epoch, 2);
    }
}
