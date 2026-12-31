// SPDX-License-Identifier: MIT OR Apache-2.0
//! Where the async calls run: on threads of their own, as Node's pool has only four, which also
//! read files. At most [`set_limit`] calls run at once, and long ones never take the last place,
//! so a short text does not wait for a document.
use napi::{bindgen_prelude::*, JsDeferred, JsObject};
use std::{
    collections::VecDeque,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
};

type Job = Box<dyn FnOnce() + Send>;
/// Hands a result to JavaScript, on its thread.
type Resolver<T> = Box<dyn FnOnce(Env) -> Result<T> + Send>;

struct Lanes {
    /// Unset: one per CPU core, at least two.
    limit: Option<usize>,
    running: usize,
    running_long: usize,
    /// The calls that wait, oldest first, and whether each is long.
    waiting: VecDeque<(bool, Job)>,
}

static LANES: Mutex<Lanes> = Mutex::new(Lanes {
    limit: None,
    running: 0,
    running_long: 0,
    waiting: VecDeque::new(),
});

fn lanes() -> MutexGuard<'static, Lanes> {
    LANES.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Lanes {
    fn limit(&self) -> usize {
        self.limit.unwrap_or_else(|| {
            thread::available_parallelism().map_or(2, |cores| cores.get().max(2))
        })
    }

    /// The oldest call that may run now.
    fn next(&mut self) -> Option<(bool, Job)> {
        let long_places = (self.limit() - 1).max(1);
        let free = self.running_long < long_places;
        let index = self.waiting.iter().position(|(long, _)| free || !long)?;
        let next = self.waiting.remove(index)?;
        self.running_long += usize::from(next.0);
        Some(next)
    }
}

pub fn set_limit(limit: usize) {
    lanes().limit = Some(limit.max(1));
}

/// One thread: runs waiting calls until none may run.
fn work() {
    loop {
        let mut state = lanes();
        // A lowered limit ends the threads above it.
        let next = (state.running <= state.limit()).then(|| state.next());
        let Some((long, job)) = next.flatten() else {
            state.running -= 1;
            return;
        };
        drop(state);
        job();
        lanes().running_long -= usize::from(long);
    }
}

/// A promise of what `work` returns, which runs in a lane; `long`: it may take long.
pub fn run<T: ToNapiValue + Send + 'static>(
    env: &Env,
    long: bool,
    call: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<JsObject> {
    let (deferred, promise): (JsDeferred<T, Resolver<T>>, _) = env.create_deferred()?;
    let job: Job = Box::new(move || {
        match catch_unwind(AssertUnwindSafe(call))
            .unwrap_or_else(|_| Err(Error::from_reason("the call panicked")))
        {
            Ok(value) => deferred.resolve(Box::new(move |_| Ok(value))),
            Err(error) => deferred.reject(error),
        }
    });
    let mut state = lanes();
    state.waiting.push_back((long, job));
    if state.running < state.limit() {
        state.running += 1;
        drop(state);
        // Without a new thread the call runs here: late, but it runs.
        if thread::Builder::new().spawn(work).is_err() {
            work();
        }
    }
    Ok(promise)
}
