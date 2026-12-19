//! The one error answer of the worker, the gateway and the coordinator:
//! `{"error": "<message>", "code": "<code>"}` (`docs/reference/http-api.md#error-codes`).
//! `error` is for people and may change; `code` is stable and for programs.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

/// The stable `code` of an error answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// A missing or wrong bearer key.
    Unauthorized,
    /// A key without `admin: true` on an admin route, or without the
    /// category of a verdict route.
    Forbidden,
    /// A submission fenced off by the worker's admission instance or epoch.
    StaleWorkerAdmission,
    /// A broken multipart body or field.
    InvalidMultipart,
    /// A second `config` field.
    DuplicateConfig,
    /// Invalid `config` JSON or a `config` the key may not use.
    InvalidConfig,
    /// A verdict body that is not valid JSON of the route, or invalid
    /// `prior_facts` or `call`.
    InvalidRequest,
    /// A verdict route whose category (`shell_command`, `tool_call`) this
    /// service does not run, or whose model the gates switch off.
    NotConfigured,
    /// A verdict input over the pipeline's `max_input_bytes`.
    InputTooLarge,
    /// An input that is not UTF-8 text.
    InvalidUtf8,
    /// No non-empty text or file input.
    EmptyInput,
    /// More than 64 inputs in one worker request.
    TooManyInputs,
    /// More inputs in one coordinator request than its admission capacity.
    AdmissionCapacityExceeded,
    /// Every slot and the waiting queue are taken.
    QueueFull,
    /// No worker became free within `gateway.worker_wait_secs`.
    WorkerWaitTimeout,
    /// The worker could not be reached.
    WorkerUnavailable,
    /// The worker sent an answer that could not be read.
    InvalidWorkerResponse,
    /// The worker refused the request without a JSON error answer.
    WorkerRejected,
    /// The job store (Redis) is unavailable.
    JobStoreUnavailable,
    /// An unknown or expired job or request id, or one of another key.
    NotFound,
    /// A policy reload refused at least one module or the config file.
    ReloadRefused,
    /// The policy reload task failed.
    ReloadFailed,
    /// An internal failure of the service.
    Internal,
}

/// An error answer with `status`, `code` and the human-readable `message`.
pub fn api_error(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": message.into(), "code": code })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_snake_case() {
        assert_eq!(
            serde_json::to_value(ErrorCode::AdmissionCapacityExceeded).unwrap(),
            "admission_capacity_exceeded"
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::StaleWorkerAdmission).unwrap(),
            "stale_worker_admission"
        );
    }

    #[test]
    fn api_error_keeps_the_status() {
        let response = api_error(StatusCode::CONFLICT, ErrorCode::StaleWorkerAdmission, "x");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "application/json"
        );
    }
}
