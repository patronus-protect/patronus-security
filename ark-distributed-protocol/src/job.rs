// SPDX-License-Identifier: AGPL-3.0-only
//! The public shape of an asynchronous job of the ark-api entrypoint (gateway) and of a
//! coordinator: the `202` entry of `POST /v1/scan` and the job that `GET /v1/scan/{job_id}`
//! answers. Each carries its id as `job_id` and, as the worker names it, as `request_id`.

use serde_json::{json, Value};

/// The `202` entry of one submitted job: its id under `job_id` and `request_id`, its `source`
/// and the `status_url` to poll.
pub fn submitted_job(id: &str, source: Value) -> Value {
    json!({
        "job_id": id,
        "request_id": id,
        "source": source,
        "status_url": format!("/v1/scan/{id}"),
    })
}

/// A stored job as `GET /v1/scan/{job_id}` answers it: without its owner's key hash, with its
/// `job_id` also as `request_id`, and with its text `decision` (`allow`, `review`, `block`) also
/// as `verdict`. The text `decision` stays as a deprecated alias of `verdict` until 0.3.0.
pub fn public_job(mut job: Value) -> Value {
    if let Some(fields) = job.as_object_mut() {
        fields.remove("owner_key_hash");
        if let Some(id) = fields.get("job_id").cloned() {
            fields.insert("request_id".into(), id);
        }
        if let Some(verdict) = fields.get("decision").filter(|d| d.is_string()).cloned() {
            fields.insert("verdict".into(), verdict);
        }
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_submitted_job_names_its_id_job_id_and_request_id() {
        let entry = submitted_job("job_1", json!("input-0"));
        assert_eq!(entry["job_id"], "job_1");
        assert_eq!(entry["request_id"], "job_1");
        assert_eq!(entry["source"], "input-0");
        assert_eq!(entry["status_url"], "/v1/scan/job_1");
    }

    #[test]
    fn a_public_job_adds_request_id_and_verdict_and_hides_the_owner() {
        let job = public_job(json!({
            "job_id": "job_1", "owner_key_hash": "abc", "worker_request_id": "rq-1",
            "status": "completed", "decision": "block",
        }));
        assert_eq!(job["request_id"], "job_1");
        assert_eq!(job["worker_request_id"], "rq-1");
        assert_eq!(job["verdict"], "block");
        assert_eq!(job["decision"], "block");
        assert!(job.get("owner_key_hash").is_none());
    }

    #[test]
    fn a_running_job_has_no_verdict_yet() {
        let job = public_job(json!({"job_id": "job_1", "status": "running"}));
        assert_eq!(job["request_id"], "job_1");
        assert!(job.get("verdict").is_none());
    }
}
