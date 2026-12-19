//! The ONNX Runtime sessions of one loaded Wolf graph. `ort` runs a session through
//! `&mut self` (ONNX Runtime's `Run` is not reliably thread safe on every execution
//! provider), so concurrent scans each need a session of their own. The pool starts with
//! one session and loads another only when every loaded one is busy, up to its limit;
//! beyond that a scan waits for a session to come back.
use crate::{ScanControl, ScanError};
use std::{
    ops::{Deref, DerefMut},
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

/// Loads one more session of the pool's graph.
pub(super) type LoadSession<S> = Box<dyn Fn() -> Result<S, ScanError> + Send + Sync>;

/// How often a scan that waits for a free session checks whether it was cancelled or
/// timed out.
const WAIT_CHECK: Duration = Duration::from_millis(20);

pub(super) struct SessionPool<S> {
    state: Mutex<State<S>>,
    returned: Condvar,
    load: LoadSession<S>,
}

struct State<S> {
    idle: Vec<S>,
    /// Sessions loaded so far, idle or in use.
    loaded: usize,
    /// The most sessions the pool loads; lowered to `loaded` when a load fails.
    limit: usize,
}

impl<S> SessionPool<S> {
    /// A pool holding `first` that loads further sessions with `load`, at most `limit`
    /// (at least one) in all.
    pub(super) fn new(first: S, limit: usize, load: LoadSession<S>) -> Self {
        Self {
            state: Mutex::new(State {
                idle: vec![first],
                loaded: 1,
                limit: limit.max(1),
            }),
            returned: Condvar::new(),
            load,
        }
    }

    /// A session for one run: an idle one, else a newly loaded one while the pool is under
    /// its limit, else the next one another run returns. Waiting stops with `control`'s
    /// cancellation or deadline.
    pub(super) fn checkout(
        &self,
        control: &ScanControl,
    ) -> Result<PooledSession<'_, S>, ScanError> {
        let mut state = self.lock();
        loop {
            if let Some(session) = state.idle.pop() {
                return Ok(self.lend(session));
            }
            if state.loaded < state.limit {
                state.loaded += 1;
                drop(state);
                match (self.load)() {
                    Ok(session) => return Ok(self.lend(session)),
                    Err(error) => {
                        state = self.lock();
                        state.loaded -= 1;
                        state.limit = state.loaded;
                        log::warn!(
                            "Wolf keeps {} session(s): loading another failed: {error}",
                            state.loaded
                        );
                        continue;
                    }
                }
            }
            control.check()?;
            state = self
                .returned
                .wait_timeout(state, WAIT_CHECK)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The most sessions the pool loads.
    pub(super) fn limit(&self) -> usize {
        self.lock().limit
    }

    /// Sessions loaded so far.
    #[cfg(test)]
    pub(super) fn loaded(&self) -> usize {
        self.lock().loaded
    }

    fn lend(&self, session: S) -> PooledSession<'_, S> {
        PooledSession {
            pool: self,
            session: Some(session),
        }
    }

    /// The pool's state; a run that panicked leaves it consistent, so poisoning is ignored.
    fn lock(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A session checked out of a [`SessionPool`]; it goes back when dropped.
pub(super) struct PooledSession<'p, S> {
    pool: &'p SessionPool<S>,
    session: Option<S>,
}

impl<S> Deref for PooledSession<'_, S> {
    type Target = S;
    fn deref(&self) -> &S {
        self.session
            .as_ref()
            .expect("a lent session is held until drop")
    }
}

impl<S> DerefMut for PooledSession<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        self.session
            .as_mut()
            .expect("a lent session is held until drop")
    }
}

impl<S> Drop for PooledSession<'_, S> {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            self.pool.lock().idle.push(session);
            self.pool.returned.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    fn counting_pool(limit: usize) -> (Arc<SessionPool<usize>>, Arc<AtomicUsize>) {
        let loads = Arc::new(AtomicUsize::new(1));
        let counter = Arc::clone(&loads);
        let pool = SessionPool::new(
            0,
            limit,
            Box::new(move || Ok(counter.fetch_add(1, Ordering::SeqCst))),
        );
        (Arc::new(pool), loads)
    }

    #[test]
    fn a_free_session_is_reused_before_another_loads() {
        let (pool, loads) = counting_pool(4);
        let control = ScanControl::default();
        for _ in 0..3 {
            assert_eq!(*pool.checkout(&control).unwrap(), 0);
        }
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        assert_eq!(pool.loaded(), 1);
    }

    #[test]
    fn concurrent_runs_get_their_own_sessions_up_to_the_limit() {
        let (pool, _) = counting_pool(2);
        let control = ScanControl::default();
        let first = pool.checkout(&control).unwrap();
        let second = pool.checkout(&control).unwrap();
        assert_ne!(*first, *second);
        assert_eq!(pool.loaded(), 2);
        // At the limit a third run waits for a session to come back.
        let waiting = {
            let pool = Arc::clone(&pool);
            std::thread::spawn(move || *pool.checkout(&ScanControl::default()).unwrap())
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiting.is_finished());
        let returned = *second;
        drop(second);
        assert_eq!(waiting.join().unwrap(), returned);
        assert_eq!(pool.loaded(), 2);
        drop(first);
    }

    #[test]
    fn a_wait_for_a_session_ends_with_the_scan_deadline() {
        let (pool, _) = counting_pool(1);
        let _held = pool.checkout(&ScanControl::default()).unwrap();
        let control = ScanControl::with_timeout(Duration::from_millis(30)).unwrap();
        assert!(matches!(
            pool.checkout(&control).err(),
            Some(ScanError::DeadlineExceeded)
        ));
    }

    #[test]
    fn a_failed_load_caps_the_pool_at_the_sessions_it_has() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let pool = Arc::new(SessionPool::new(
            0_usize,
            4,
            Box::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(ScanError::Inference("out of memory".into()))
            }),
        ));
        let held = pool.checkout(&ScanControl::default()).unwrap();
        let waiting = {
            let pool = Arc::clone(&pool);
            std::thread::spawn(move || *pool.checkout(&ScanControl::default()).unwrap())
        };
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
        assert_eq!(waiting.join().unwrap(), 0);
        assert_eq!(pool.loaded(), 1);
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "no further load is tried"
        );
    }
}
