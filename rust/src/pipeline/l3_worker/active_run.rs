// SPDX-License-Identifier: AGPL-3.0-only
//! Request-bound cancellation for active Wolf jobs. Never cancel under the registry lock.
use super::{RequestRegistry, RequestRegistryState};
use crate::RequestId;
use patronus_ark_core::ScanControl;
use std::sync::Arc;

pub(super) struct ActiveRun {
    control: ScanControl,
}

#[derive(Debug)]
pub(super) enum Stopped {
    Inactive,
    /// A `cancel_l3` gate cancelled the job before it answered.
    Cancelled,
}

pub(super) struct ActiveRunGuard {
    requests: Arc<RequestRegistry>,
    request_id: RequestId,
    job_id: u64,
    control: ScanControl,
}

fn admission(
    registry: &RequestRegistryState,
    request_id: &str,
    job_id: u64,
) -> Result<(), Stopped> {
    let Some(request) = registry.requests.get(request_id).filter(|request| {
        request.completion.is_none() && request.pending_l3_job_ids.contains(&job_id)
    }) else {
        return Err(Stopped::Inactive);
    };
    if request.cancelled_jobs.contains(&job_id) {
        return Err(Stopped::Cancelled);
    }
    Ok(())
}

impl ActiveRunGuard {
    pub(super) fn check_request(
        requests: &RequestRegistry,
        request_id: &str,
        job_id: u64,
    ) -> Result<(), Stopped> {
        admission(
            &requests
                .state
                .lock()
                .expect("request registry mutex poisoned"),
            request_id,
            job_id,
        )
    }

    pub(super) fn register(
        requests: Arc<RequestRegistry>,
        request_id: &str,
        job_id: u64,
        control: ScanControl,
    ) -> Result<Self, Stopped> {
        {
            let mut registry = requests
                .state
                .lock()
                .expect("request registry mutex poisoned");
            admission(&registry, request_id, job_id)?;
            let key = (request_id.to_owned(), job_id);
            if registry.active_runs.contains_key(&key) {
                return Err(Stopped::Inactive);
            }
            registry.active_runs.insert(
                key,
                ActiveRun {
                    control: control.clone(),
                },
            );
        }
        Ok(Self {
            requests,
            request_id: request_id.to_owned(),
            job_id,
            control,
        })
    }

    pub(super) fn control(&self) -> &ScanControl {
        &self.control
    }

    /// Whether a `cancel_l3` gate cancelled this run's job.
    pub(super) fn cancelled(&self) -> bool {
        self.requests
            .state
            .lock()
            .expect("request registry mutex poisoned")
            .requests
            .get(&self.request_id)
            .is_some_and(|request| request.cancelled_jobs.contains(&self.job_id))
    }
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        self.requests
            .state
            .lock()
            .expect("request registry mutex poisoned")
            .active_runs
            .remove(&(self.request_id.clone(), self.job_id));
    }
}

impl RequestRegistry {
    /// Cancel the active runs of `request_id`'s jobs `job_ids`, which a
    /// `cancel_l3` gate cancelled.
    pub(super) fn cancel_runs(&self, request_id: &str, job_ids: &[u64]) {
        let controls = {
            let registry = self.state.lock().expect("request registry mutex poisoned");
            registry
                .active_runs
                .iter()
                .filter(|((id, job_id), _)| id == request_id && job_ids.contains(job_id))
                .map(|(_, run)| run.control.clone())
                .collect::<Vec<_>>()
        };
        for control in controls {
            control.cancel();
        }
    }

    pub(crate) fn cancel_finished_runs(&self, request_id: &str) {
        let controls = {
            let mut registry = self.state.lock().expect("request registry mutex poisoned");
            if registry
                .requests
                .get(request_id)
                .is_some_and(|request| request.completion.is_none())
            {
                return;
            }
            let mut controls = Vec::new();
            registry.active_runs.retain(|(id, _), run| {
                if id == request_id {
                    controls.push(run.control.clone());
                    false
                } else {
                    true
                }
            });
            controls
        };
        for control in controls {
            control.cancel();
        }
    }
}

#[cfg(test)]
mod tests;
