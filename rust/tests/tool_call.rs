//! `tool_call` wiring: the gateway loads Husky's block from the model cache
//! and assesses tool calls through Core's verdict path.

use patronus_ark::{GatewayConfig, SecurityGateway};
use patronus_ark_core::cascade::{ScanGateMatrix, SecurityLevel};
use patronus_ark_core::detectors::tool::{
    testing::write_synthetic_block, Decision, Json, ToolAssessor, ToolCall, ToolConfig, ToolFacts,
};
use patronus_ark_core::warmup::tool_block_path;
use patronus_ark_core::{ScanError, SecurityCategory};

const NO_SEND: &str = r#"@id("user.no_send") @decision("block")
forbid (principal, action == Action::"call", resource)
when { context.paw == "send" };"#;

/// The gateway's `tool_verdict` is Core's assessment on the loaded block with
/// earlier facts and known targets, under the gates it is given; without
/// Husky loaded, or with Husky gated off, it is refused.
#[test]
fn gateway_tool_verdict_takes_the_session_and_the_gates() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let model_dir = std::env::temp_dir().join(format!("patronus_tool_call_{nanos}"));
    let pin = write_synthetic_block(&tool_block_path(&model_dir)).unwrap();
    let mut config = GatewayConfig::new(vec![SecurityCategory::ToolCall], SecurityLevel::L1);
    config.core.cache_root = Some(model_dir.clone());
    config.core.tool = Some(ToolConfig {
        block_sha256: pin.clone(),
        policies: vec![NO_SEND.into()],
        ..ToolConfig::default()
    });
    let gates = config.core.gates.clone();
    let mut gateway = SecurityGateway::new(config).unwrap();
    let call = ToolCall::from_json(
        &Json::parse(r#"{"tool": "send", "arguments": {"to": "a@b.example"}}"#).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        gateway.tool_verdict(gates.clone(), &call, &[], &[]),
        Err(ScanError::Config(_))
    ));
    gateway.warmup().unwrap();

    let first = gateway
        .tool_verdict(gates.clone(), &call, &[], &[])
        .unwrap();
    assert_eq!(first.decision, Decision::Block);
    assert_eq!(first.hits[0].id, "user.no_send");
    let prior = [ToolFacts::from_json(&first.facts.to_json()).unwrap()];
    let known = ["a@b.example".to_string()];
    let assessor = ToolAssessor::from_config(&ToolConfig {
        block_path: Some(tool_block_path(&model_dir)),
        block_sha256: pin,
        policies: vec![NO_SEND.into()],
        ..ToolConfig::default()
    })
    .unwrap();
    assert_eq!(
        gateway
            .tool_verdict(gates.clone(), &call, &prior, &known)
            .unwrap()
            .to_json(),
        assessor
            .assess(&call, &prior, &known, |_| true)
            .unwrap()
            .to_json()
    );

    // The gates: a Husky policy is the rule `tool.<id>`; `l1: false` turns Husky off.
    let rule_off = gates.with_rule("tool.user.no_send", false);
    let gated = gateway.tool_verdict(rule_off, &call, &[], &[]).unwrap();
    assert!(gated.hits.iter().all(|h| h.id != "user.no_send"));
    let l1_off: ScanGateMatrix = serde_json::from_value(serde_json::json!({"l1": false})).unwrap();
    assert!(matches!(
        gateway.tool_verdict(l1_off, &call, &[], &[]),
        Err(ScanError::GatedOff { .. })
    ));
    std::fs::remove_dir_all(model_dir).ok();
}
