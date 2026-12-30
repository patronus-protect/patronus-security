use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use patronus_ark::extensions::licence::{self, Licence, LicenceState};
use patronus_ark::SecurityLevelReadiness;
use serde_json::json;

use crate::state::AppState;

/// Liveness: `200` while the process runs, with the licence, the extension repositories in use
/// and a warning while the licence nears its end or once it has passed.
pub async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    let extensions = state.gateway.extensions();
    Json(licence_report(
        extensions.licence(),
        extensions.active_repos(),
        licence::today(),
    ))
}

fn licence_report(licence: Option<&Licence>, active: &[String], today: i64) -> serde_json::Value {
    let mut warnings = Vec::new();
    let licence = licence.map(|licence| {
        let state = licence.state(today);
        let days_left = licence.days_left(today);
        let expires = licence.expires.as_deref().unwrap_or_default();
        match state {
            LicenceState::Expiring => warnings.push(format!(
                "the licence of {} ends on {expires}: {} day(s) left",
                licence.customer,
                days_left.unwrap_or_default() + 1
            )),
            LicenceState::Expired => warnings.push(format!(
                "the licence of {} ended on {expires}: the licensed extensions are off, Ark's own \
                 modules run on",
                licence.customer
            )),
            LicenceState::Valid => {}
        }
        json!({
            "customer": licence.customer,
            "expires": licence.expires,
            "days_left": days_left,
            "state": state,
        })
    });
    json!({"licence": licence, "extensions": active, "warnings": warnings})
}

fn level_ready(readiness: &SecurityLevelReadiness) -> bool {
    !matches!(readiness, SecurityLevelReadiness::NotReady { .. })
}

pub async fn readyz(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let readiness = state.gateway.runtime_readiness();
    let ready =
        level_ready(&readiness.l1) && level_ready(&readiness.l2) && level_ready(&readiness.l3);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "ready": ready,
            "onnx": {
                "available_providers": patronus_ark_core::onnx::available_execution_providers(),
                "active_providers": patronus_ark_core::onnx::active_execution_providers(),
            }
        })),
    )
}

/// Only mounted behind service authentication; never exposed by the entrypoint.
pub async fn worker_status(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    status(&state, false)
}

pub async fn recover_worker(
    State(state): State<AppState>,
) -> (StatusCode, Json<serde_json::Value>) {
    status(&state, true)
}

fn status(state: &AppState, recover: bool) -> (StatusCode, Json<serde_json::Value>) {
    let readiness = state.gateway.runtime_readiness();
    let ready =
        level_ready(&readiness.l1) && level_ready(&readiness.l2) && level_ready(&readiness.l3);
    let mut admission = state.admission.lock().expect("admission mutex poisoned");
    let active_jobs = state.active_jobs();
    let (finished_requests, finished_bytes) = state.finished_events();
    let status = if !ready {
        StatusCode::SERVICE_UNAVAILABLE
    } else if recover && !admission.recover(active_jobs) {
        StatusCode::CONFLICT
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "instance_id": admission.instance_id,
            "epoch": admission.epoch,
            "ready": ready,
            "active_submissions": admission.active_submissions,
            "active_jobs": active_jobs,
            // Finished async requests whose events stay for a late subscriber, and their bytes.
            "finished_events": {"requests": finished_requests, "bytes": finished_bytes},
            // Documents this worker scans at once: the gateway's default submissions per worker.
            "l3_threads": state.gateway.l3_threads(),
        })),
    )
}

#[cfg(test)]
mod tests {
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use axum::routing::get;
    use axum::Router;
    use patronus_ark::extensions::{licence::write_test_licence, package};
    use patronus_ark::SecurityGateway;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tower::ServiceExt;

    use crate::config::Config;
    use crate::state::AppState;

    async fn healthz(state: AppState) -> serde_json::Value {
        let response = Router::new()
            .route("/healthz", get(super::healthz))
            .with_state(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap()
    }

    fn state(root: &std::path::Path, licence: Option<&std::path::Path>) -> AppState {
        let config = root.join("config.yaml");
        let mut pipeline = serde_json::json!({
            "categories": ["dlp"],
            "max_level": "L1",
            "download": "never",
            "cache_root": root,
        });
        if let Some(licence) = licence {
            pipeline["licence_file"] = serde_json::json!(licence);
        }
        let yaml = serde_json::json!({
            "server": {"bind": "127.0.0.1:0"},
            "auth": {"keys": [{"name": "app", "key_hash": "0".repeat(64)}]},
            "pipeline": pipeline,
        });
        std::fs::write(&config, serde_yaml::to_string(&yaml).unwrap()).unwrap();
        let config = Config::load(&config).unwrap();
        let mut gateway = SecurityGateway::new(config.gateway.clone()).unwrap();
        gateway.warmup().unwrap();
        AppState::new(config, gateway)
    }

    #[tokio::test]
    async fn healthz_reports_the_licence_and_null_without_one() {
        let root = std::env::temp_dir().join(format!("ark_api_healthz_{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        package::trust_test_key(pair.public_key().as_ref().try_into().unwrap());
        let licence = write_test_licence(&root, &pair, &["patronus-test/example"], None);

        let licensed = healthz(state(&root, Some(&licence))).await;
        assert_eq!(licensed["licence"]["customer"], "test-customer");
        assert_eq!(licensed["licence"]["state"], "valid");
        assert!(licensed["licence"]["expires"].is_null());
        assert_eq!(licensed["warnings"], serde_json::json!([]));
        let unlicensed = healthz(state(&root, None)).await;
        assert!(unlicensed["licence"].is_null());
        assert_eq!(unlicensed["extensions"], serde_json::json!([]));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_report_warns_before_the_end_and_says_extensions_are_off_after_it() {
        let licence = super::Licence {
            customer: "acme".into(),
            repos: vec!["o/a".into()],
            issued: "2026-12-20".into(),
            expires: Some("2027-01-31".into()),
        };
        let last = licence.days_left(0).unwrap();
        let active = ["o/a".to_string()];
        let valid = super::licence_report(Some(&licence), &active, last - 40);
        assert_eq!(valid["licence"]["state"], "valid");
        assert_eq!(valid["licence"]["days_left"], 40);
        assert_eq!(valid["extensions"], serde_json::json!(["o/a"]));
        assert_eq!(valid["warnings"], serde_json::json!([]));

        let ending = super::licence_report(Some(&licence), &active, last - 2);
        assert_eq!(ending["licence"]["state"], "expiring");
        let warning = ending["warnings"][0].as_str().unwrap();
        assert!(
            warning.contains("ends on 2027-01-31: 3 day(s) left"),
            "{warning}"
        );

        let ended = super::licence_report(Some(&licence), &[], last + 1);
        assert_eq!(ended["licence"]["state"], "expired");
        assert_eq!(ended["licence"]["days_left"], -1);
        assert_eq!(ended["extensions"], serde_json::json!([]));
        let warning = ended["warnings"][0].as_str().unwrap();
        assert!(warning.contains("extensions are off"), "{warning}");
    }
}
