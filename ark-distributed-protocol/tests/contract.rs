// SPDX-License-Identifier: AGPL-3.0-only
//! The protocol against its golden fixtures in `tests/fixtures/`, which the ark-api worker,
//! the entrypoint and the coordinator read in their own tests too.

use ark_distributed_protocol::{
    api_error, public_job, readiness, submitted_job, ErrorCode, RequestScanConfig,
};
use axum::http::StatusCode;
use serde_json::Value;

fn fixture(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn request_configs_are_accepted_or_refused_as_the_fixture_says() {
    let fixture = fixture(include_str!("fixtures/scan_request_configs.json"));
    let check = |request: &Value| {
        serde_json::from_value::<RequestScanConfig>(request.clone())
            .map_err(|error| error.to_string())
            .and_then(|request| request.validate())
    };
    for request in fixture["accepted"].as_array().unwrap() {
        assert_eq!(check(request), Ok(()), "{request}");
    }
    for request in fixture["refused"].as_array().unwrap() {
        assert!(check(request).is_err(), "{request} must be refused");
    }
}

#[test]
fn jobs_round_trip_to_the_fixture() {
    let fixture = fixture(include_str!("fixtures/jobs.json"));
    let submitted = &fixture["submitted"];
    assert_eq!(
        &submitted_job(
            submitted["job_id"].as_str().unwrap(),
            submitted["source"].clone()
        ),
        submitted
    );
    let public = public_job(fixture["stored"].clone());
    assert_eq!(public, fixture["public"]);
    // A public job read again stays as it is.
    assert_eq!(public_job(public.clone()), public);
}

#[tokio::test]
async fn the_error_body_and_readiness_match_the_fixtures() {
    let error = fixture(include_str!("fixtures/error_body.json"));
    let response = api_error(
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthorized,
        error["body"]["error"].as_str().unwrap(),
    );
    assert_eq!(response.status().as_u16(), error["status"]);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        error["body"]
    );

    let answers = fixture(include_str!("fixtures/readiness.json"));
    for (ready, answer) in [(true, &answers["ready"]), (false, &answers["not_ready"])] {
        let (status, axum::Json(body)) = readiness(ready);
        assert_eq!(status.as_u16(), answer["status"]);
        assert_eq!(&body, &answer["body"]);
    }
}
