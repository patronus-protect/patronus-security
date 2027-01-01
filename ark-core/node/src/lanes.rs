// SPDX-License-Identifier: MIT OR Apache-2.0
//! Where the async calls run: on threads of their own, as Node's pool has only four, which also
//! read files. At most [`set_limit`] scans run at once, and long ones never take the last place,
//! so a short text does not wait for a document. Scanners load outside that limit.
use napi::{bindgen_prelude::*, JsDeferred, JsFunction, JsObject};
use napi_derive::module_exports;
use patronus_ark_core::ScanControl;
use std::{
    collections::{BTreeMap, VecDeque},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

/// How long the end of the process waits for calls that do not stop, such as a download.
const END_WAIT: Duration = Duration::from_secs(10);

type Job = Box<dyn FnOnce() + Send>;
/// Hands a result to JavaScript, on its thread.
type Resolver<T> = Box<dyn FnOnce(Env) -> Result<T> + Send>;

struct Call {
    long: bool,
    control: ScanControl,
    job: Job,
}

struct Lanes {
    /// Unset: one per CPU core, at least two.
    limit: Option<usize>,
    threads: usize,
    running_long: usize,
    /// What stops the running calls.
    controls: BTreeMap<u64, ScanControl>,
    calls: u64,
    /// The scans that wait, oldest first.
    waiting: VecDeque<Call>,
    /// The threads that load a scanner.
    loading: usize,
    /// The loads whose thread has not begun.
    loads: VecDeque<Job>,
}

static LANES: Mutex<Lanes> = Mutex::new(Lanes {
    limit: None,
    threads: 0,
    running_long: 0,
    controls: BTreeMap::new(),
    calls: 0,
    waiting: VecDeque::new(),
    loading: 0,
    loads: VecDeque::new(),
});
/// Signalled when a thread ends.
static THREAD_ENDED: Condvar = Condvar::new();

fn lanes() -> MutexGuard<'static, Lanes> {
    LANES.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Lanes {
    fn limit(&self) -> usize {
        self.limit.unwrap_or_else(|| {
            thread::available_parallelism().map_or(2, |cores| cores.get().max(2))
        })
    }

    /// Whether a place may go to a scan, `long` or not.
    fn may_run(&self, long: bool) -> bool {
        !long || self.running_long < (self.limit() - 1).max(1)
    }

    /// The oldest call that may run now.
    fn next(&mut self) -> Option<Call> {
        let index = self
            .waiting
            .iter()
            .position(|call| self.may_run(call.long))?;
        let next = self.waiting.remove(index)?;
        self.running_long += usize::from(next.long);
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
        let next = (state.threads <= state.limit()).then(|| state.next());
        let Some(Call { long, control, job }) = next.flatten() else {
            state.threads -= 1;
            THREAD_ENDED.notify_all();
            return;
        };
        let id = state.calls;
        state.calls += 1;
        state.controls.insert(id, control);
        drop(state);
        job();
        let mut state = lanes();
        state.running_long -= usize::from(long);
        state.controls.remove(&id);
    }
}

/// A free place, held for a scan that a running call does on a thread of its own.
pub struct Place {
    long: bool,
}

/// A place for one more scan, `long` or not, if one is free and no call waits for it.
pub fn spare(long: bool) -> Option<Place> {
    let mut state = lanes();
    let free = state.waiting.is_empty() && state.threads < state.limit() && state.may_run(long);
    free.then(|| {
        state.threads += 1;
        state.running_long += usize::from(long);
        Place { long }
    })
}

impl Drop for Place {
    /// Leaves the place to the calls that came meanwhile.
    fn drop(&mut self) {
        lanes().running_long -= usize::from(self.long);
        spawn(work);
    }
}

/// One thread that loads one scanner.
fn work_load() {
    let job = lanes().loads.pop_front();
    if let Some(job) = job {
        job();
    }
    lanes().loading -= 1;
    THREAD_ENDED.notify_all();
}

/// Stops the scans and waits for them and for scanners that load: the process crashes if ONNX
/// Runtime still runs while the process frees its data.
fn end() {
    let mut state = lanes();
    state.waiting.clear();
    state.loads.clear();
    let controls: Vec<ScanControl> = state.controls.values().cloned().collect();
    drop(state);
    controls.iter().for_each(ScanControl::cancel);
    let _ = THREAD_ENDED
        .wait_timeout_while(lanes(), END_WAIT, |state| state.threads + state.loading > 0);
}

/// Runs [`end`] at `process.exit()` and when a worker thread of Node that uses the addon ends.
#[module_exports]
fn init(_exports: JsObject, mut env: Env) -> Result<()> {
    env.add_env_cleanup_hook((), |()| end())?;
    let process: JsObject = env.get_global()?.get_named_property("process")?;
    let on: JsFunction = process.get_named_property("on")?;
    let listener = env.create_function_from_closure("patronusEnd", |_| {
        end();
        Ok(())
    })?;
    on.call(
        Some(&process),
        &[
            env.create_string("exit")?.into_unknown(),
            listener.into_unknown(),
        ],
    )?;
    Ok(())
}

/// A promise of what `call` returns, and the job that runs it.
fn promise<T: ToNapiValue + Send + 'static>(
    env: &Env,
    call: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<(Job, JsObject)> {
    let (deferred, promise): (JsDeferred<T, Resolver<T>>, _) = env.create_deferred()?;
    let job: Job = Box::new(move || {
        match catch_unwind(AssertUnwindSafe(call))
            .unwrap_or_else(|_| Err(Error::from_reason("the call panicked")))
        {
            Ok(value) => deferred.resolve(Box::new(move |_| Ok(value))),
            Err(error) => deferred.reject(error),
        }
    });
    Ok((job, promise))
}

/// Runs `work` on a thread of its own; without a new thread it runs here: late, but it runs.
fn spawn(work: fn()) {
    if thread::Builder::new().spawn(work).is_err() {
        work();
    }
}

/// A promise of what `call` returns, which loads a scanner.
pub fn load<T: ToNapiValue + Send + 'static>(
    env: &Env,
    call: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<JsObject> {
    let (job, promise) = promise(env, call)?;
    let mut state = lanes();
    state.loads.push_back(job);
    state.loading += 1;
    drop(state);
    spawn(work_load);
    Ok(promise)
}

/// A promise of what `call` returns, a scan that runs in a lane; `long`: it may take long;
/// `control` stops it.
pub fn run<T: ToNapiValue + Send + 'static>(
    env: &Env,
    long: bool,
    control: ScanControl,
    call: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<JsObject> {
    let (job, promise) = promise(env, call)?;
    let mut state = lanes();
    state.waiting.push_back(Call { long, control, job });
    if state.threads < state.limit() {
        state.threads += 1;
        drop(state);
        spawn(work);
    }
    Ok(promise)
}
