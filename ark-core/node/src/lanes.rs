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
    env: EnvId,
    long: bool,
    control: ScanControl,
    job: Job,
}

/// Which environment of Node a call belongs to: the main thread or a worker thread.
type EnvId = usize;

fn id(env: &Env) -> EnvId {
    env.raw() as EnvId
}

struct Lanes {
    /// Unset: one per CPU core, at least two.
    limit: Option<usize>,
    threads: usize,
    running_long: usize,
    /// What stops the running calls.
    controls: BTreeMap<u64, (EnvId, ScanControl)>,
    calls: u64,
    /// The scans that wait, oldest first.
    waiting: VecDeque<Call>,
    /// The loads that run.
    loading: Vec<EnvId>,
    /// The loads whose thread has not begun.
    loads: VecDeque<(EnvId, Job)>,
}

static LANES: Mutex<Lanes> = Mutex::new(Lanes {
    limit: None,
    threads: 0,
    running_long: 0,
    controls: BTreeMap::new(),
    calls: 0,
    waiting: VecDeque::new(),
    loading: Vec::new(),
    loads: VecDeque::new(),
});
/// Signalled when a call ends.
static CALL_ENDED: Condvar = Condvar::new();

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
        let Some(Call {
            env,
            long,
            control,
            job,
        }) = next.flatten()
        else {
            state.threads -= 1;
            return;
        };
        let id = state.calls;
        state.calls += 1;
        state.controls.insert(id, (env, control));
        drop(state);
        job();
        let mut state = lanes();
        state.running_long -= usize::from(long);
        state.controls.remove(&id);
        CALL_ENDED.notify_all();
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
    let mut state = lanes();
    let Some((env, job)) = state.loads.pop_front() else {
        return; // its environment has ended
    };
    state.loading.push(env);
    drop(state);
    job();
    let mut state = lanes();
    if let Some(index) = state.loading.iter().position(|&other| other == env) {
        state.loading.swap_remove(index);
    }
    CALL_ENDED.notify_all();
}

/// Stops the scans of `env` and waits for them and for its scanners that load: the process
/// crashes if ONNX Runtime still runs while the process frees its data.
fn end(env: EnvId) {
    let mut state = lanes();
    state.waiting.retain(|call| call.env != env);
    state.loads.retain(|&(owner, _)| owner != env);
    let running = |state: &Lanes| state.controls.values().any(|&(owner, _)| owner == env);
    for (owner, control) in state.controls.values() {
        if *owner == env {
            control.cancel();
        }
    }
    let _ = CALL_ENDED.wait_timeout_while(state, END_WAIT, |state| {
        running(state) || state.loading.contains(&env)
    });
}

/// Runs [`end`] at `process.exit()` and when a worker thread of Node that uses the addon ends.
#[module_exports]
fn init(_exports: JsObject, mut env: Env) -> Result<()> {
    let id = id(&env);
    env.add_env_cleanup_hook(id, end)?;
    let process: JsObject = env.get_global()?.get_named_property("process")?;
    let on: JsFunction = process.get_named_property("on")?;
    let listener = env.create_function_from_closure("patronusEnd", move |_| {
        end(id);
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
    state.loads.push_back((id(env), job));
    drop(state);
    spawn(work_load);
    Ok(promise)
}

/// A promise of what `call` returns, a scan that runs in a lane; `long`: it may take long;
/// the control stops it. An error in place of the scan rejects the promise.
pub fn run<T: ToNapiValue + Send + 'static>(
    env: &Env,
    long: bool,
    scan: Result<(ScanControl, impl FnOnce() -> Result<T> + Send + 'static)>,
) -> Result<JsObject> {
    let (control, call) = match scan {
        Ok(scan) => scan,
        Err(error) => {
            let (reject, promise) = promise::<T>(env, || Err(error))?;
            reject();
            return Ok(promise);
        }
    };
    let (job, promise) = promise(env, call)?;
    let env = id(env);
    let mut state = lanes();
    state.waiting.push_back(Call {
        env,
        long,
        control,
        job,
    });
    if state.threads < state.limit() {
        state.threads += 1;
        drop(state);
        spawn(work);
    }
    Ok(promise)
}
