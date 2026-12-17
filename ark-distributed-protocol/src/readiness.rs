//! The `/readyz` answer of the gateway and the coordinator: `200` with `{"ready": true}` or `503`
//! with `{"ready": false}`. The worker answers with the same `ready` field and adds `onnx`.

use axum::http::StatusCode;
use axum::Json;

/// The `/readyz` status and body for `ready`.
pub fn readiness(ready: bool) -> (StatusCode, Json<serde_json::Value>) {
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(serde_json::json!({ "ready": ready })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_and_the_body_say_whether_the_service_is_ready() {
        let (status, Json(body)) = readiness(true);
        assert_eq!(
            (status, body),
            (StatusCode::OK, serde_json::json!({"ready": true}))
        );
        let (status, Json(body)) = readiness(false);
        assert_eq!(
            (status, body),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"ready": false})
            )
        );
    }
}
