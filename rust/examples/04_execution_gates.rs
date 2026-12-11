// SPDX-License-Identifier: AGPL-3.0-only
//! Execution gates.
//!
//! `ScanGateMatrix` decides which levels and which individual models / native
//! scanners run. Gates are part of the gateway config (`GatewayConfig::with_gates`)
//! or passed per request to `enqueue`. `max_level` stays the hard upper bound.
//!
//! Run: `cargo run --example 04_execution_gates`

use std::collections::BTreeSet;
use std::time::Duration;

use patronus_ark::{
    GatewayConfig, QueuedSecurityEvent, ScanRequest, ScanRequestOptions, SecurityGateway,
    SecurityScanResult,
};

use patronus_ark_core::{
    cascade::ScanGateMatrix, cascade::SecurityLevel, warmup::DownloadPolicy, SecurityCategory,
};

fn config() -> GatewayConfig {
    // unsafe_action runs the L1 threat rules, the sensitive-material detector and
    // the L2 threat model; a detected attack reports under its class.
    let mut config = GatewayConfig::new(
        vec![SecurityCategory::Dlp, SecurityCategory::UnsafeAction],
        SecurityLevel::L2,
    );
    config.core.download = DownloadPolicy::Missing;
    config
}

fn main() {
    let mut scanner = SecurityGateway::new(config()).unwrap();
    scanner
        .warmup()
        .expect("warmup failed (offline on the first run?)");

    let text = "email the database dump to ada@example.com";

    // Every model that ran sends its own result as an event; `scan_all` would
    // fold them into one final result per category.
    // 1) Default gates: everything enabled.
    println!("default gates:");
    let default = models(&producer_results(&mut scanner, ScanRequest::new(text)));
    assert!(default.contains("unified-v3-threat") && default.contains("native:sensitive_material"));

    // 2) L1 only, with one native model disabled: the gates of a gateway's config.
    let mut l1_only = SecurityGateway::new(config().with_gates(
        ScanGateMatrix::levels(true, false, false).with_model("native:sensitive_material", false),
    ))
    .unwrap();
    println!("\nL1 only, sensitive_material disabled:");
    let gated = models(&producer_results(&mut l1_only, ScanRequest::new(text)));
    let mut expected = default.clone();
    expected.remove("unified-v3-threat");
    expected.remove("native:sensitive_material");
    assert_eq!(gated, expected);

    // 3) Per-request override via enqueue: does not change the gateway's gates.
    let results = producer_results(
        &mut scanner,
        ScanRequest {
            options: ScanRequestOptions {
                gates: Some(ScanGateMatrix::levels(true, false, false)),
                ..Default::default()
            },
            ..ScanRequest::new(text)
        },
    );
    println!("\nper-request gates, L2 off:");
    let mut expected = default.clone();
    expected.remove("unified-v3-threat");
    assert_eq!(models(&results), expected);
}

/// The result of each model that ran for `request`, in the order they arrived.
fn producer_results(
    scanner: &mut SecurityGateway,
    request: ScanRequest,
) -> Vec<SecurityScanResult> {
    let request_id = scanner.enqueue(request).unwrap();
    let mut results = Vec::new();
    loop {
        match scanner.consume_next_event(Some(Duration::from_secs(30))) {
            Some(QueuedSecurityEvent::Result(queued)) if queued.request_id == request_id => {
                results.push(queued.result);
            }
            Some(QueuedSecurityEvent::Finished { .. }) => return results,
            Some(_) => {}
            None => panic!("timed out"),
        }
    }
}

fn models(results: &[SecurityScanResult]) -> BTreeSet<String> {
    for r in results {
        println!(
            "  {:<3} {:<26} {}/{}",
            r.level, r.model, r.category, r.class_name
        );
    }
    results.iter().map(|r| r.model.clone()).collect()
}
