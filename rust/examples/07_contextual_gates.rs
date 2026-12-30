// SPDX-License-Identifier: AGPL-3.0-only
//! Contextual L3 gates: request metadata and other pipelines' results decide
//! whether a pipeline reaches L3.
//!
//! The gate skips `dynamic-pii` (mGLiNERx) for source code, known from the request
//! metadata or from the `routing` classifier, so the Rust snippet below is never
//! sent to mGLiNERx.
//!
//! Run: `cargo run --example 07_contextual_gates`

use patronus_ark::GatewayConfig;
use patronus_ark::{ScanRequest, ScanRequestOptions};
use std::time::Duration;

use patronus_ark::{DynamicPiiConfig, QueuedSecurityEvent, SecurityGateway};

use patronus_ark_core::{
    cascade::ConditionalPipelineGate, cascade::GateAction, cascade::GateExpression,
    cascade::MetadataCondition, cascade::ResultCondition, cascade::ScanGateMatrix,
    cascade::SecurityLevel, warmup::DownloadPolicy, SecurityCategory,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut gateway = SecurityGateway::new({
        let mut config = GatewayConfig::new(
            vec![
                SecurityCategory::Injection,
                SecurityCategory::Routing,
                SecurityCategory::DynamicPii,
            ],
            SecurityLevel::L3,
        );
        config.core.download = DownloadPolicy::Missing;
        config
    })?;
    gateway.warmup()?;
    gateway.set_dynamic_pii_config(DynamicPiiConfig {
        labels: vec!["person".to_string(), "organization".to_string()],
        queue_timeout_ms: 3_000,
        timeout_ms: 5_000,
        timeout_per_chunk_ms: 500,
        max_timeout_ms: 60_000,
        ..DynamicPiiConfig::default()
    })?;

    let mut gates = ScanGateMatrix::all_enabled();
    gates.set_conditional(vec![ConditionalPipelineGate {
        level: SecurityLevel::L3,
        pipeline: Some("dynamic-pii".to_string()),
        when: GateExpression::Not(Box::new(GateExpression::Any(vec![
            GateExpression::Metadata(MetadataCondition {
                path: "content.format".to_string(),
                equals: Some(serde_json::json!("source_code")),
                in_values: None,
                exists: None,
            }),
            GateExpression::Result(ResultCondition {
                pipeline: "routing".to_string(),
                classes: vec!["code_development_request".to_string()],
                min_confidence: Some(0.9),
                level: None,
            }),
        ]))),
        action: GateAction::Allow,
        l3_policy: None,
    }])?;

    let request_id = gateway
        .enqueue(ScanRequest {
            options: ScanRequestOptions {
                gates: Some(gates),
                metadata: serde_json::json!({
                    "tool": {"name": "read_file", "action": "read"},
                    "content": {"format": "source_code", "mime_type": "text/x-rust"}
                }),
                ..Default::default()
            },
            ..ScanRequest::new("fn main() { println!(\"hello\"); }")
        })
        .unwrap();

    let mut categories = Vec::new();
    while let Some(event) = gateway.consume_next_event(Some(Duration::from_secs(30))) {
        match event {
            QueuedSecurityEvent::Result(queued) => {
                categories.push(queued.result.category.clone());
                println!(
                    "{} {} {} {}",
                    queued.request_id,
                    queued.result.level,
                    queued.result.category,
                    queued.result.class_name
                )
            }
            QueuedSecurityEvent::Progress(progress) => println!(
                "{} progress {}/{} chunks",
                progress.request_id, progress.completed_chunks, progress.total_chunks
            ),
            QueuedSecurityEvent::Provisional(queued) => println!(
                "{} provisional {} {}",
                queued.request_id, queued.result.category, queued.result.class_name
            ),
            QueuedSecurityEvent::Finished {
                request_id,
                completion,
            } => {
                println!("{request_id} finished: {completion:?}");
                break;
            }
        }
    }
    assert!(!gateway.has_request(&request_id));
    assert!(
        !categories.iter().any(|category| category == "dynamic-pii"),
        "the gate must keep source code away from mGLiNERx: {categories:?}"
    );
    Ok(())
}
