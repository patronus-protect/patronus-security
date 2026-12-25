//! JSON wire types of request completions (`docs/reference/result-schema.md`).
//!
//! Scan results go out as `patronus_ark`'s own `QueuedSecurityScanResult`;
//! completions spell failure stages and kinds as here.

use patronus_ark::{
    QueuedSecurityScanResult, SecurityFailure, SecurityRequestCompletion, SecurityScanResult,
};
use patronus_ark_core::cascade::ModuleDecision;
use patronus_ark_core::wolf::WolfResult;
use patronus_ark_core::ScanReport;
use serde::Serialize;

/// One job of a `/v1/scan/sync` answer: the library's scan report
/// ([`patronus_ark::scan_report`]) with its `native` results listed as
/// `results` under the job's request id, next to the job's completion. The
/// request id also goes out as `job_id`, the name gateway and coordinator use.
#[derive(Serialize)]
pub struct SyncJobDto {
    pub job_id: String,
    pub request_id: String,
    pub source: String,
    pub input_bytes: usize,
    pub results: Vec<QueuedSecurityScanResult>,
    pub wolf: Option<WolfResult>,
    pub decision: Vec<ModuleDecision>,
    pub completion: CompletionDto,
}

impl SyncJobDto {
    pub fn new(
        request_id: String,
        source: String,
        report: ScanReport<SecurityScanResult>,
        completion: CompletionDto,
    ) -> Self {
        let ScanReport {
            input_bytes,
            native,
            wolf,
            decision,
            ..
        } = report;
        Self {
            results: native
                .into_iter()
                .map(|result| QueuedSecurityScanResult {
                    request_id: request_id.clone(),
                    result,
                })
                .collect(),
            job_id: request_id.clone(),
            request_id,
            source,
            input_bytes,
            wolf,
            decision,
            completion,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CompletionDto {
    Complete,
    Degraded { failures: Vec<FailureDto> },
    Failed { failures: Vec<FailureDto> },
}

#[derive(Serialize)]
pub struct FailureDto {
    pub stage: String,
    pub level: Option<String>,
    pub detector_id: Option<String>,
    pub kind: String,
    pub retryable: bool,
    pub message: String,
}

impl From<SecurityRequestCompletion> for CompletionDto {
    fn from(completion: SecurityRequestCompletion) -> Self {
        match completion {
            SecurityRequestCompletion::Complete => Self::Complete,
            SecurityRequestCompletion::Degraded { failures } => Self::Degraded {
                failures: failures.into_iter().map(Into::into).collect(),
            },
            SecurityRequestCompletion::Failed { failures } => Self::Failed {
                failures: failures.into_iter().map(Into::into).collect(),
            },
        }
    }
}

impl From<SecurityFailure> for FailureDto {
    fn from(failure: SecurityFailure) -> Self {
        Self {
            stage: failure.stage.as_str().to_string(),
            level: failure.level.map(|level| format!("{level:?}")),
            detector_id: failure.detector_id,
            kind: failure.kind.as_str().to_string(),
            retryable: failure.retryable,
            message: failure.message,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A sync job carries the report's fields: its results under the job's
    /// request id, `input_bytes`, `wolf` and `decision`.
    #[test]
    fn sync_job_carries_the_report_fields() {
        let result: SecurityScanResult = serde_json::from_value(json!({
            "category": "injection", "class_name": "benign", "confidence": 0.9,
            "level": "L3", "model": "wolf-defender-edge", "duration_ms": 1.0,
            "evidence_spans": [], "label_scores": [], "layers": []
        }))
        .unwrap();
        let wolf: WolfResult = serde_json::from_value(json!({
            "document_logit": -3.0, "attack_probability": 0.05, "threshold": 0.5,
            "matched": false, "windows": 1, "model_id": "wolf-defender-edge",
            "revision": "r1", "precision": "fp32"
        }))
        .unwrap();
        let decision: ModuleDecision = serde_json::from_value(json!({
            "module": "injection", "outcome": "clear", "decided_by": "l3", "score": 0.05
        }))
        .unwrap();
        let report = ScanReport {
            input_bytes: 12,
            native: vec![result],
            wolf: Some(wolf),
            decision: vec![decision],
            routing: None,
        };
        let job = serde_json::to_value(SyncJobDto::new(
            "rq-1".to_string(),
            "text".to_string(),
            report,
            CompletionDto::Complete,
        ))
        .unwrap();
        assert_eq!(job["request_id"], "rq-1");
        assert_eq!(job["job_id"], "rq-1");
        assert_eq!(job["source"], "text");
        assert_eq!(job["input_bytes"], 12);
        assert_eq!(job["results"][0]["request_id"], "rq-1");
        assert_eq!(job["results"][0]["category"], "injection");
        assert_eq!(job["wolf"]["attack_probability"], 0.05);
        assert_eq!(job["decision"][0]["decided_by"], "l3");
        assert_eq!(job["completion"]["state"], "complete");
    }

    /// A failure's `stage` and `kind` go out in the documented snake case,
    /// as the Python binding spells them, not as Rust variant names.
    #[test]
    fn failure_stage_and_kind_are_snake_case() {
        let failure = SecurityFailure {
            stage: patronus_ark::SecurityFailureStage::Worker,
            level: None,
            detector_id: None,
            kind: patronus_ark::SecurityFailureKind::NotReady,
            retryable: true,
            message: "warming up".to_string(),
        };
        let completion =
            serde_json::to_value(CompletionDto::from(SecurityRequestCompletion::Degraded {
                failures: vec![failure],
            }))
            .unwrap();
        assert_eq!(completion["failures"][0]["stage"], "worker");
        assert_eq!(completion["failures"][0]["kind"], "not_ready");
    }
}
