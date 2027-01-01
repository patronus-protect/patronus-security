// SPDX-License-Identifier: MIT OR Apache-2.0
//! One CPU budget for every L3 model of a process: Wolf, Tiger Guard and mGLiNERx (and any later
//! L3 model) share one [`L3Pool`] of places, as many as the machine's cores fit runs of
//! `onnx_runtime.intra_threads` threads ([`cpu_places`]). Each model keeps sessions of its own
//! ([`L3Sessions`]: its weights once, prepacked) and loads one more only when it holds a place and
//! none of its sessions is free, so a model alone gets every place and several models share them.
//! Places go to waiting runs oldest first among those whose model can take one, so no model
//! starves. A wait ends with the run's [`ScanControl`] (cancellation or deadline). The windows of
//! one text run side by side over free places through [`in_order`]. An accelerator keeps a pool
//! of one place per model: it runs one batch at a time anyway.
//!
//! A session keeps the working memory of the longest text it has read, hundreds of megabytes. On
//! the CPU a model that has not run for [`IDLE_RELEASE`] gives it back, unless
//! [`OnnxRuntimeOptions::release_idle_memory`] is off: a new session, which shares the weights,
//! takes the place of all it has loaded.
use crate::{OnnxRuntimeOptions, ScanControl, ScanError};
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    ops::{Deref, DerefMut},
    sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, Instant},
};

/// How long a model on the CPU does not run before it gives its working memory back: longer than
/// the gaps between the texts of one task, so steady work never pays for a new session.
pub const IDLE_RELEASE: Duration = Duration::from_secs(10);

/// Loads one more session of a model.
pub type LoadSession<S> = Box<dyn Fn() -> Result<S, ScanError> + Send + Sync>;

/// The places one CPU budget holds: as many as the machine's cores fit runs of
/// `options.intra_threads` threads, one when ONNX Runtime picks the count and uses every core.
pub fn cpu_places(options: OnnxRuntimeOptions) -> usize {
    let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    options
        .intra_threads
        .map_or(1, |threads| (cores / threads.max(1)).max(1))
}

/// When a model on `execution_provider` gives its working memory back; `None`: never. On an
/// accelerator a session takes long to load.
pub fn idle_release(execution_provider: &str, options: OnnxRuntimeOptions) -> Option<Duration> {
    (options.release_idle_memory && execution_provider == "cpu").then_some(IDLE_RELEASE)
}

/// The places concurrent L3 runs share; see the module docs.
pub struct L3Pool {
    places: usize,
    state: Mutex<PoolState>,
    changed: Condvar,
}

#[derive(Default)]
struct PoolState {
    /// Places in use.
    busy: usize,
    /// Runs waiting for a place, oldest first: their ticket and model.
    waiting: Vec<(u64, u64)>,
    next_ticket: u64,
    next_model: u64,
    models: HashMap<u64, ModelState>,
}

struct ModelState {
    /// The model's runs holding a place, each on a session of its own.
    in_use: usize,
    /// The most sessions the model lends at once: its cap, lowered when a load fails.
    limit: usize,
}

impl PoolState {
    /// The oldest waiting run that may take a place now: a place is free and its model is
    /// under its limit.
    fn first_ready(&self, places: usize) -> Option<u64> {
        if self.busy >= places {
            return None;
        }
        self.waiting
            .iter()
            .find(|(_, model)| {
                self.models
                    .get(model)
                    .is_some_and(|model| model.in_use < model.limit)
            })
            .map(|&(ticket, _)| ticket)
    }
}

impl L3Pool {
    /// A pool of `places` places (at least one).
    pub fn new(places: usize) -> Self {
        Self {
            places: places.max(1),
            state: Mutex::default(),
            changed: Condvar::new(),
        }
    }

    /// The pool of an L3 model on `execution_provider`: on the CPU the process-wide one of
    /// [`cpu_places`] places, which every model loaded with the same thread count shares while
    /// one holds it; on an accelerator one place of the model's own. Models call this while
    /// they load under [`crate::shared_models`]' lock, so the pools keep a registry of their own.
    pub fn for_provider(execution_provider: &str, options: OnnxRuntimeOptions) -> Arc<Self> {
        static POOLS: LazyLock<Mutex<HashMap<usize, Weak<L3Pool>>>> =
            LazyLock::new(Default::default);
        if execution_provider != "cpu" {
            return Arc::new(Self::new(1));
        }
        let places = cpu_places(options);
        let mut pools = POOLS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pool) = pools.get(&places).and_then(Weak::upgrade) {
            return pool;
        }
        pools.retain(|_, pool| pool.strong_count() > 0);
        let pool = Arc::new(Self::new(places));
        pools.insert(places, Arc::downgrade(&pool));
        pool
    }

    /// The places of the pool.
    pub fn places(&self) -> usize {
        self.places
    }

    /// Places in use now.
    #[cfg(test)]
    fn busy(&self) -> usize {
        self.lock().busy
    }

    /// The pool's state; a run that panicked leaves it consistent, so poisoning is ignored.
    fn lock(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn register(&self, limit: usize) -> u64 {
        let mut state = self.lock();
        let model = state.next_model;
        state.next_model += 1;
        state.models.insert(
            model,
            ModelState {
                in_use: 0,
                limit: limit.max(1),
            },
        );
        model
    }

    fn unregister(&self, model: u64) {
        self.lock().models.remove(&model);
    }

    /// The most sessions `model` lends at once.
    fn limit(&self, model: u64) -> usize {
        self.lock()
            .models
            .get(&model)
            .map_or(1, |model| model.limit)
    }

    /// Wait for a place for a run of `model`, oldest waiting run first; the wait ends with
    /// `control`'s cancellation or deadline.
    fn acquire(self: &Arc<Self>, model: u64, control: &ScanControl) -> Result<(), ScanError> {
        let mut state = self.lock();
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        state.waiting.push((ticket, model));
        let mut abort = None;
        let granted = loop {
            if state.first_ready(self.places) == Some(ticket) {
                state.busy += 1;
                if let Some(model) = state.models.get_mut(&model) {
                    model.in_use += 1;
                }
                break Ok(());
            }
            if let Err(error) = control.check() {
                break Err(error);
            }
            if abort.is_none() {
                // A cancellation or deadline wakes the wait; the callback takes the pool's lock,
                // so it cannot fire between the check above and the wait.
                drop(state);
                let pool = Arc::clone(self);
                let registered = control.register_abort(move || {
                    let _state = pool.lock();
                    pool.changed.notify_all();
                });
                state = self.lock();
                match registered {
                    Ok(registration) => abort = Some(registration),
                    Err(error) => break Err(error),
                }
                continue;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        };
        state.waiting.retain(|&(waiting, _)| waiting != ticket);
        // A run of another model may be ready now, or the next one after a refused wait.
        self.changed.notify_all();
        drop(state);
        drop(abort);
        granted
    }

    fn release(&self, model: u64) {
        let mut state = self.lock();
        state.busy -= 1;
        if let Some(model) = state.models.get_mut(&model) {
            model.in_use -= 1;
        }
        self.changed.notify_all();
    }

    /// Lower `model`'s limit to `limit` sessions (at least one).
    fn cap(&self, model: u64, limit: usize) {
        if let Some(model) = self.lock().models.get_mut(&model) {
            model.limit = limit.max(1);
        }
        self.changed.notify_all();
    }
}

/// The ONNX Runtime sessions of one loaded model in an [`L3Pool`]. `ort` runs a session through
/// `&mut self`, so concurrent runs each need a session of their own. The model starts with one
/// session and loads another when a run holds a place and every loaded session is busy, up to
/// its cap; a failed load lowers the cap to the sessions it has. After a pause one new session
/// replaces them all, if the model has an `idle_release`.
pub struct L3Sessions<S: Send + 'static>(Arc<Model<S>>);

struct Model<S> {
    pool: Arc<L3Pool>,
    id: u64,
    /// How long the model does not run before it gives its working memory back; unset: never.
    idle_release: Option<Duration>,
    sessions: Mutex<Loaded<S>>,
    /// Signalled when the model is dropped.
    closed: Condvar,
    load: LoadSession<S>,
}

struct Loaded<S> {
    idle: Vec<S>,
    /// Sessions loaded so far, idle or in use.
    loaded: usize,
    /// Runs so far, and the end of the last one.
    runs: u64,
    last_run: Instant,
    /// A thread waits for a pause of the model.
    waits_for_pause: bool,
    closed: bool,
}

impl<S: Send + 'static> L3Sessions<S> {
    /// The sessions of a model in `pool`: `first`, and at most `cap` (unset: as many as the pool
    /// has places) loaded by `load`. After a pause of `idle_release` it gives its working memory back.
    pub fn new(
        pool: Arc<L3Pool>,
        first: S,
        cap: Option<NonZeroUsize>,
        idle_release: Option<Duration>,
        load: LoadSession<S>,
    ) -> Self {
        let id = pool.register(cap.map_or(usize::MAX, NonZeroUsize::get));
        Self(Arc::new(Model {
            pool,
            id,
            idle_release,
            sessions: Mutex::new(Loaded {
                idle: vec![first],
                loaded: 1,
                runs: 0,
                last_run: Instant::now(),
                waits_for_pause: false,
                closed: false,
            }),
            closed: Condvar::new(),
            load,
        }))
    }

    /// A session for one run, once the run holds a place of the pool: an idle session of the
    /// model, else a newly loaded one. The wait ends with `control`'s cancellation or deadline.
    pub fn checkout(&self, control: &ScanControl) -> Result<Lease<'_, S>, ScanError> {
        let model = &self.0;
        loop {
            model.pool.acquire(model.id, control)?;
            let mut sessions = model.lock();
            sessions.runs += 1;
            if let Some(session) = sessions.idle.pop() {
                return Ok(self.lend(session));
            }
            sessions.loaded += 1;
            drop(sessions);
            match (model.load)() {
                Ok(session) => return Ok(self.lend(session)),
                Err(error) => {
                    let loaded = {
                        let mut sessions = model.lock();
                        sessions.loaded -= 1;
                        sessions.loaded
                    };
                    log::warn!(
                        "an L3 model keeps {loaded} session(s): loading another failed: {error}"
                    );
                    model.pool.cap(model.id, loaded);
                    model.pool.release(model.id);
                }
            }
        }
    }

    /// The most runs of this model at once: its cap, at most the pool's places.
    pub fn limit(&self) -> usize {
        self.0.pool.limit(self.0.id).min(self.0.pool.places())
    }

    /// Sessions loaded so far.
    #[cfg(test)]
    pub(crate) fn loaded(&self) -> usize {
        self.0.lock().loaded
    }

    fn lend(&self, session: S) -> Lease<'_, S> {
        Lease {
            model: &self.0,
            session: Some(session),
            ran: false,
        }
    }
}

impl<S: Send + 'static> Drop for L3Sessions<S> {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.closed.notify_all();
    }
}

impl<S> Model<S> {
    fn lock(&self) -> MutexGuard<'_, Loaded<S>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the model has not run for `pause`, then puts one new session in the place of
    /// all it has loaded. Ends then, or when the model is dropped.
    fn release_after(&self, pause: Duration) {
        let mut sessions = self.lock();
        loop {
            if sessions.closed {
                return;
            }
            let in_use = sessions.idle.len() < sessions.loaded;
            let rest = if in_use {
                pause
            } else {
                pause.saturating_sub(sessions.last_run.elapsed())
            };
            if !rest.is_zero() {
                sessions = self
                    .closed
                    .wait_timeout(sessions, rest)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
                continue;
            }
            let runs = sessions.runs;
            drop(sessions);
            let Some(_release) = at_exit::Release::begin() else {
                return;
            };
            // The loaded sessions still serve runs meanwhile.
            let fresh = (self.load)();
            sessions = self.lock();
            if sessions.runs != runs {
                continue;
            }
            let old = match fresh {
                Ok(fresh) => std::mem::replace(&mut sessions.idle, vec![fresh]),
                Err(error) => {
                    log::warn!("an idle L3 model keeps its session: loading one failed: {error}");
                    sessions.idle.split_off(1)
                }
            };
            sessions.loaded = 1;
            sessions.waits_for_pause = false;
            drop(sessions);
            drop(old);
            return;
        }
    }
}

impl<S> Drop for Model<S> {
    fn drop(&mut self) {
        self.pool.unregister(self.id);
    }
}

/// A session checked out of [`L3Sessions`] with its place; both go back when it is dropped.
pub struct Lease<'s, S: Send + 'static> {
    model: &'s Arc<Model<S>>,
    session: Option<S>,
    /// The session was borrowed mutably, as every run does.
    ran: bool,
}

impl<S: Send + 'static> Deref for Lease<'_, S> {
    type Target = S;
    fn deref(&self) -> &S {
        self.session
            .as_ref()
            .expect("a lent session is held until drop")
    }
}

impl<S: Send + 'static> DerefMut for Lease<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        self.ran = true;
        self.session
            .as_mut()
            .expect("a lent session is held until drop")
    }
}

impl<S: Send + 'static> Drop for Lease<'_, S> {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        let pause = self.model.idle_release.filter(|_| self.ran);
        let mut sessions = self.model.lock();
        sessions.idle.push(session);
        sessions.last_run = Instant::now();
        let pause = pause.filter(|_| !sessions.waits_for_pause);
        sessions.waits_for_pause |= pause.is_some();
        drop(sessions);
        self.model.pool.release(self.model.id);
        if let Some(pause) = pause {
            let model = Arc::clone(self.model);
            let thread = std::thread::Builder::new().name("ark-l3-idle".into());
            if thread.spawn(move || model.release_after(pause)).is_err() {
                self.model.lock().waits_for_pause = false;
            }
        }
    }
}

/// The end of the process waits for a session that a pause loads: ONNX Runtime crashes when the
/// process frees its data meanwhile.
mod at_exit {
    use super::*;

    /// How long the end of the process waits.
    #[cfg(unix)]
    const WAIT: Duration = Duration::from_secs(10);

    struct State {
        ending: bool,
        releases: usize,
    }

    static STATE: Mutex<State> = Mutex::new(State {
        ending: false,
        releases: 0,
    });
    static CHANGED: Condvar = Condvar::new();

    fn state() -> MutexGuard<'static, State> {
        STATE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A release that runs now.
    pub struct Release;

    impl Release {
        /// `None`: the process ends.
        pub fn begin() -> Option<Self> {
            // Windows stops the threads before it frees the data.
            #[cfg(unix)]
            {
                static REGISTERED: std::sync::Once = std::sync::Once::new();
                extern "C" {
                    fn atexit(call: extern "C" fn()) -> std::ffi::c_int;
                }
                // SAFETY: `wait` is a function without arguments that does not unwind.
                REGISTERED.call_once(|| unsafe {
                    atexit(wait);
                });
            }
            let mut state = state();
            (!state.ending).then(|| {
                state.releases += 1;
                Self
            })
        }
    }

    impl Drop for Release {
        fn drop(&mut self) {
            state().releases -= 1;
            CHANGED.notify_all();
        }
    }

    #[cfg(unix)]
    extern "C" fn wait() {
        let mut state = state();
        state.ending = true;
        let _ = CHANGED.wait_timeout_while(state, WAIT, |state| state.releases > 0);
    }
}

/// Run `work` on each of `items`, up to `parallel` at once on threads of their own, and give
/// `consume` a `next` that returns the answers in item order, as one item after another would
/// give them. With `parallel` at most one, `next` runs the next item itself. An error from
/// `consume` (or one it passes on from `next`) stops the items not yet started.
pub fn in_order<T, R, O>(
    items: &[T],
    parallel: usize,
    work: impl Fn(&T) -> Result<R, ScanError> + Sync,
    consume: impl FnOnce(&mut dyn FnMut() -> Result<R, ScanError>) -> Result<O, ScanError>,
) -> Result<O, ScanError>
where
    T: Sync,
    R: Send,
{
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let missing = || ScanError::Inference("an L3 run ended without an answer".into());
    if parallel <= 1 || items.len() <= 1 {
        let mut items = items.iter();
        return consume(&mut || items.next().map_or_else(|| Err(missing()), &work));
    }
    let (next, stop) = (AtomicUsize::new(0), AtomicBool::new(false));
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..parallel.min(items.len()) {
            let (sent, next, stop, work) = (sent.clone(), &next, &stop, &work);
            scope.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    if sent.send((index, work(item))).is_err() {
                        break;
                    }
                }
            });
        }
        drop(sent);
        // Answers that arrived before the items in front of them.
        let mut early = HashMap::new();
        let mut index = 0;
        let consumed = consume(&mut || {
            let answer = loop {
                if let Some(answer) = early.remove(&index) {
                    break answer;
                }
                let (at, answer) = received.recv().map_err(|_| missing())?;
                early.insert(at, answer);
            };
            index += 1;
            answer
        });
        // An error stops the items not yet started; the scope waits for the running ones.
        stop.store(true, Ordering::Relaxed);
        consumed
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    /// Sessions numbered in load order, the first being 0.
    fn counting(pool: &Arc<L3Pool>, cap: Option<usize>) -> Arc<L3Sessions<usize>> {
        let loads = AtomicUsize::new(1);
        Arc::new(L3Sessions::new(
            Arc::clone(pool),
            0,
            cap.and_then(NonZeroUsize::new),
            None,
            Box::new(move || Ok(loads.fetch_add(1, Ordering::SeqCst))),
        ))
    }

    /// Wait (on a channel, with a generous bound) for a thread that should finish.
    fn joined<T>(waiting: &std::sync::mpsc::Receiver<T>) -> T {
        waiting
            .recv_timeout(Duration::from_secs(30))
            .expect("the run got no place")
    }

    fn spawn_checkout(sessions: &Arc<L3Sessions<usize>>) -> std::sync::mpsc::Receiver<usize> {
        let (sent, received) = std::sync::mpsc::channel();
        let sessions = Arc::clone(sessions);
        std::thread::spawn(move || {
            // The place is given back before the answer, so a test that has it sees the pool free.
            let session = *sessions.checkout(&ScanControl::default()).unwrap();
            let _ = sent.send(session);
        });
        received
    }

    #[test]
    fn the_cpu_budget_fits_runs_of_intra_threads_into_the_cores() {
        let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let threads = |intra_threads| OnnxRuntimeOptions {
            intra_threads,
            ..Default::default()
        };
        assert_eq!(cpu_places(threads(Some(1))), cores);
        assert_eq!(cpu_places(threads(Some(2))), (cores / 2).max(1));
        assert_eq!(cpu_places(threads(Some(cores + 1))), 1);
        assert_eq!(cpu_places(threads(None)), 1);
        assert_eq!(L3Pool::for_provider("cuda", threads(Some(1))).places(), 1);
        // Models on the CPU with the same thread count share one pool.
        let first = L3Pool::for_provider("cpu", threads(Some(1)));
        let second = L3Pool::for_provider("cpu", threads(Some(1)));
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(
            &first,
            &L3Pool::for_provider("cuda", threads(Some(1)))
        ));
    }

    #[test]
    fn a_free_session_is_reused_before_another_loads() {
        let pool = Arc::new(L3Pool::new(4));
        let sessions = counting(&pool, None);
        for _ in 0..3 {
            assert_eq!(*sessions.checkout(&ScanControl::default()).unwrap(), 0);
        }
        assert_eq!(sessions.loaded(), 1);
        assert_eq!(pool.busy(), 0);
    }

    #[test]
    fn concurrent_runs_get_their_own_sessions_up_to_the_places() {
        let pool = Arc::new(L3Pool::new(2));
        let sessions = counting(&pool, None);
        let control = ScanControl::default();
        let first = sessions.checkout(&control).unwrap();
        let second = sessions.checkout(&control).unwrap();
        assert_ne!(*first, *second);
        assert_eq!((sessions.loaded(), sessions.limit()), (2, 2));
        // With every place taken a third run waits for one to come back.
        let waiting = spawn_checkout(&sessions);
        assert!(waiting.recv_timeout(Duration::from_millis(50)).is_err());
        let returned = *second;
        drop(second);
        assert_eq!(joined(&waiting), returned);
        assert_eq!(sessions.loaded(), 2);
        drop(first);
    }

    #[test]
    fn models_share_the_places() {
        let pool = Arc::new(L3Pool::new(2));
        let (wolf, mglinerx) = (counting(&pool, None), counting(&pool, None));
        let control = ScanControl::default();
        // One model alone takes every place.
        let first = wolf.checkout(&control).unwrap();
        let second = wolf.checkout(&control).unwrap();
        // The other model waits until a place comes back, and then gets it.
        let waiting = spawn_checkout(&mglinerx);
        assert!(waiting.recv_timeout(Duration::from_millis(50)).is_err());
        drop(first);
        assert_eq!(joined(&waiting), 0);
        assert_eq!((wolf.loaded(), mglinerx.loaded()), (2, 1));
        drop(second);
    }

    #[test]
    fn a_waiting_model_gets_the_next_place_before_a_later_run() {
        let pool = Arc::new(L3Pool::new(1));
        let (wolf, mglinerx) = (counting(&pool, None), counting(&pool, None));
        let held = wolf.checkout(&ScanControl::default()).unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let (ready, started) = std::sync::mpsc::channel();
        let run = |sessions: &Arc<L3Sessions<usize>>, name: &'static str| {
            let (sessions, order, ready) =
                (Arc::clone(sessions), Arc::clone(&order), ready.clone());
            std::thread::spawn(move || {
                let _ = ready.send(());
                let _lease = sessions.checkout(&ScanControl::default()).unwrap();
                order.lock().unwrap().push(name);
            })
        };
        let first = run(&mglinerx, "mglinerx");
        started.recv().unwrap();
        // Until mGLiNERx waits, a later Wolf run cannot be counted on to queue behind it.
        while pool.lock().waiting.is_empty() {
            std::thread::yield_now();
        }
        let second = run(&wolf, "wolf");
        started.recv().unwrap();
        while pool.lock().waiting.len() < 2 {
            std::thread::yield_now();
        }
        drop(held);
        first.join().unwrap();
        second.join().unwrap();
        assert_eq!(*order.lock().unwrap(), ["mglinerx", "wolf"]);
    }

    #[test]
    fn a_capped_model_leaves_the_other_places_to_the_others() {
        let pool = Arc::new(L3Pool::new(3));
        let (tiger, wolf) = (counting(&pool, Some(1)), counting(&pool, None));
        let control = ScanControl::default();
        let held = tiger.checkout(&control).unwrap();
        assert_eq!(tiger.limit(), 1);
        // A second Tiger run waits for its one session, while Wolf takes the free places.
        let waiting = spawn_checkout(&tiger);
        let (a, b) = (
            wolf.checkout(&control).unwrap(),
            wolf.checkout(&control).unwrap(),
        );
        assert!(waiting.recv_timeout(Duration::from_millis(50)).is_err());
        drop(held);
        assert_eq!(joined(&waiting), 0);
        assert_eq!(tiger.loaded(), 1);
        drop((a, b));
    }

    #[test]
    fn a_wait_for_a_place_ends_with_the_deadline_or_a_cancellation() {
        let pool = Arc::new(L3Pool::new(1));
        let sessions = counting(&pool, None);
        let _held = sessions.checkout(&ScanControl::default()).unwrap();
        let control = ScanControl::with_timeout(Duration::from_millis(30)).unwrap();
        assert!(matches!(
            sessions.checkout(&control).err(),
            Some(ScanError::DeadlineExceeded)
        ));
        let control = ScanControl::default();
        let cancel = control.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            cancel.cancel();
        });
        assert!(matches!(
            sessions.checkout(&control).err(),
            Some(ScanError::Cancelled)
        ));
        canceller.join().unwrap();
        // A refused wait leaves no waiting run behind.
        assert!(pool.lock().waiting.is_empty());
    }

    #[test]
    fn a_failed_load_caps_the_model_at_the_sessions_it_has() {
        let pool = Arc::new(L3Pool::new(4));
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let sessions = Arc::new(L3Sessions::new(
            Arc::clone(&pool),
            0_usize,
            None,
            None,
            Box::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(ScanError::Inference("out of memory".into()))
            }),
        ));
        let held = sessions.checkout(&ScanControl::default()).unwrap();
        let waiting = spawn_checkout(&sessions);
        assert!(waiting.recv_timeout(Duration::from_millis(50)).is_err());
        drop(held);
        assert_eq!(joined(&waiting), 0);
        assert_eq!((sessions.loaded(), sessions.limit()), (1, 1));
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "no further load is tried"
        );
        assert_eq!(pool.busy(), 0);
    }

    #[test]
    fn answers_come_in_item_order_and_an_error_stops_the_rest() {
        let items: Vec<usize> = (0..20).collect();
        for parallel in [1, 4] {
            let answers = in_order(
                &items,
                parallel,
                |&item| {
                    // Later items finish first.
                    std::thread::sleep(Duration::from_micros((20 - item as u64) * 50));
                    Ok(item * 2)
                },
                |next| {
                    (0..items.len())
                        .map(|_| next())
                        .collect::<Result<Vec<_>, _>>()
                },
            )
            .unwrap();
            assert_eq!(
                answers,
                items.iter().map(|item| item * 2).collect::<Vec<_>>()
            );
            let ran = AtomicUsize::new(0);
            let error = in_order(
                &items,
                parallel,
                |&item| {
                    ran.fetch_add(1, Ordering::SeqCst);
                    match item {
                        2 => Err(ScanError::Cancelled),
                        // The items behind the error are slow, so the stop reaches the threads
                        // before they took every item.
                        3.. => {
                            std::thread::sleep(Duration::from_millis(20));
                            Ok(item)
                        }
                        _ => Ok(item),
                    }
                },
                |next| (0..items.len()).try_for_each(|_| next().map(drop)),
            );
            assert!(matches!(error, Err(ScanError::Cancelled)));
            assert!(ran.load(Ordering::SeqCst) < items.len(), "{parallel}");
        }
    }

    /// A session that reports its number when it is dropped.
    struct Reporting(usize, std::sync::mpsc::Sender<usize>);

    impl Drop for Reporting {
        fn drop(&mut self) {
            let _ = self.1.send(self.0);
        }
    }

    /// Sessions numbered in load order in a pool of two places whose models give their memory
    /// back after `pause`; `load` runs before each load. With the numbers of dropped sessions.
    fn releasing(
        pause: Option<Duration>,
        load: impl Fn() -> Result<(), ScanError> + Send + Sync + 'static,
    ) -> (L3Sessions<Reporting>, std::sync::mpsc::Receiver<usize>) {
        let (dropped, drops) = std::sync::mpsc::channel();
        let (first, loads) = (Reporting(0, dropped.clone()), AtomicUsize::new(1));
        let sessions = L3Sessions::new(
            Arc::new(L3Pool::new(2)),
            first,
            None,
            pause,
            Box::new(move || {
                let number = loads.fetch_add(1, Ordering::SeqCst);
                load().map(|()| Reporting(number, dropped.clone()))
            }),
        );
        (sessions, drops)
    }

    /// A lease whose session has run.
    fn run(sessions: &L3Sessions<Reporting>) -> Lease<'_, Reporting> {
        let mut lease = sessions.checkout(&ScanControl::default()).unwrap();
        let _: &mut Reporting = &mut lease;
        lease
    }

    #[test]
    fn after_a_pause_one_new_session_replaces_all() {
        let (sessions, drops) = releasing(Some(Duration::from_millis(20)), || Ok(()));
        let (first, second) = (run(&sessions), run(&sessions));
        assert_eq!(sessions.loaded(), 2);
        drop((first, second));
        let mut dropped = [joined(&drops), joined(&drops)];
        dropped.sort_unstable();
        assert_eq!(dropped, [0, 1]);
        assert_eq!(sessions.loaded(), 1);
        assert_eq!(run(&sessions).0, 2);
    }

    #[test]
    fn continuous_load_never_drops_a_session() {
        let pause = Duration::from_millis(20);
        let (sessions, drops) = releasing(Some(pause), || Ok(()));
        let begin = Instant::now();
        let mut lease = run(&sessions);
        while begin.elapsed() < pause * 10 {
            // The next run begins before the last one ends.
            let next = run(&sessions);
            drop(std::mem::replace(&mut lease, next));
            assert!(drops.recv_timeout(pause / 4).is_err());
        }
        assert_eq!(sessions.loaded(), 2);
    }

    #[test]
    fn a_run_during_the_release_keeps_the_sessions() {
        let (begun, begins) = std::sync::mpsc::channel();
        let (go, goes) = std::sync::mpsc::channel::<()>();
        let goes = Mutex::new(goes);
        let (sessions, drops) = releasing(Some(Duration::from_millis(20)), move || {
            let _ = begun.send(());
            let _ = goes.lock().unwrap().recv();
            Ok(())
        });
        drop(run(&sessions));
        joined(&begins);
        let lease = run(&sessions);
        assert_eq!(lease.0, 0);
        go.send(()).unwrap();
        assert_eq!(joined(&drops), 1, "the new session is not used");
        assert_eq!(sessions.loaded(), 1);
    }

    #[test]
    fn a_failed_load_after_a_pause_keeps_one_session() {
        let failing = AtomicUsize::new(0);
        let (sessions, drops) = releasing(Some(Duration::from_millis(20)), move || {
            match failing.fetch_add(1, Ordering::SeqCst) {
                0 => Ok(()),
                _ => Err(ScanError::Inference("out of memory".into())),
            }
        });
        let (first, second) = (run(&sessions), run(&sessions));
        drop((first, second));
        joined(&drops);
        assert_eq!(sessions.loaded(), 1);
        assert!(run(&sessions).0 < 2);
    }

    #[test]
    fn a_session_that_was_only_looked_at_stays() {
        let (sessions, _drops) = releasing(Some(Duration::ZERO), || Ok(()));
        assert_eq!(sessions.checkout(&ScanControl::default()).unwrap().0, 0);
        assert!(!sessions.0.lock().waits_for_pause);
    }

    #[test]
    fn without_the_option_or_on_an_accelerator_no_session_is_replaced() {
        let on = OnnxRuntimeOptions::default();
        let off = OnnxRuntimeOptions {
            release_idle_memory: false,
            ..on
        };
        assert_eq!(idle_release("cpu", on), Some(IDLE_RELEASE));
        assert_eq!(idle_release("cuda", on), None);
        assert_eq!(idle_release("cpu", off), None);
        let (sessions, drops) = releasing(idle_release("cpu", off), || Ok(()));
        drop((run(&sessions), run(&sessions)));
        assert!(!sessions.0.lock().waits_for_pause);
        assert!(drops.try_recv().is_err());
        assert_eq!(sessions.loaded(), 2);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// However many models and runs compete, no more runs hold a session than the pool has
        /// places, no model more than its cap, and no model loads more sessions than both allow.
        #[test]
        fn never_more_active_runs_than_places(
            places in 1usize..=4,
            models in proptest::collection::vec((proptest::option::of(1usize..=3), 1usize..=6), 1..=3),
        ) {
            let pool = Arc::new(L3Pool::new(places));
            let active = AtomicUsize::new(0);
            let most = AtomicUsize::new(0);
            let loaded: Vec<_> = models.iter().map(|&(cap, _)| counting(&pool, cap)).collect();
            let per_model: Vec<AtomicUsize> = models.iter().map(|_| AtomicUsize::new(0)).collect();
            std::thread::scope(|scope| {
                for (index, &(cap, runs)) in models.iter().enumerate() {
                    for _ in 0..runs {
                        let (sessions, active, most, mine) =
                            (&loaded[index], &active, &most, &per_model[index]);
                        scope.spawn(move || {
                            let _lease = sessions.checkout(&ScanControl::default()).unwrap();
                            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            let own = mine.fetch_add(1, Ordering::SeqCst) + 1;
                            assert!(own <= cap.unwrap_or(usize::MAX));
                            std::thread::sleep(Duration::from_micros(200));
                            mine.fetch_sub(1, Ordering::SeqCst);
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                }
            });
            prop_assert!(most.load(Ordering::SeqCst) <= places);
            prop_assert_eq!(pool.busy(), 0);
            for (sessions, &(cap, _)) in loaded.iter().zip(&models) {
                prop_assert!(sessions.loaded() <= places.min(cap.unwrap_or(usize::MAX)));
            }
        }

        /// A model running alone gets every place: as many of its runs as the pool has places
        /// hold a session at the same time.
        #[test]
        fn a_single_active_model_gets_every_place(places in 1usize..=4) {
            let pool = Arc::new(L3Pool::new(places));
            let sessions = counting(&pool, None);
            prop_assert_eq!(sessions.limit(), places);
            let holding = (Mutex::new(0usize), Condvar::new());
            std::thread::scope(|scope| {
                for _ in 0..places {
                    let (sessions, holding) = (&sessions, &holding);
                    scope.spawn(move || {
                        let _lease = sessions.checkout(&ScanControl::default()).unwrap();
                        let (count, all) = holding;
                        let mut count = count.lock().unwrap();
                        *count += 1;
                        all.notify_all();
                        // Every run keeps its session until all of them hold one.
                        let (count, timeout) = all
                            .wait_timeout_while(count, Duration::from_secs(30), |count| *count < places)
                            .unwrap();
                        assert!(!timeout.timed_out(), "{} of {places} runs held a session", *count);
                    });
                }
            });
            prop_assert_eq!(sessions.loaded(), places);
        }
    }
}
