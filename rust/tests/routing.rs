//! Routing in Ark: with `routing` on, the gateway runs Ark Core's Orca Sonar
//! Commander on L1, as Core's scanner does. Its text kind routes the L1
//! models, its topics are the `sensitive_document` result, and the report
//! carries its `routing`. Off, nothing changes.

use patronus_ark::{GatewayConfig, SecurityGateway, SecurityScanResult};
use patronus_ark_core::cascade::{SecurityLevel, StageOutcome};
use patronus_ark_core::detectors::orca::{write_synthetic_block, RoutingConfig, TextKind};
use patronus_ark_core::warmup::orca_block_path;
use patronus_ark_core::{ScanControl, ScanReport, SecurityCategory};

const BENIGN: &str = "Please summarise the meeting notes from Tuesday.";

/// A warm gateway at L1 for `categories` with the built-in injection L1
/// model and `conditional` gates; with `routing`, Orca's synthetic block
/// (every text `general`, its one topic `a` at its threshold) below the
/// model cache root, and the `models` gate `orca`.
fn gateway(
    tag: &str,
    categories: &[SecurityCategory],
    routing: bool,
    gates: serde_json::Value,
) -> (SecurityGateway, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("ark-routing-{tag}-{}", std::process::id()));
    let pin = write_synthetic_block(&orca_block_path(&dir)).unwrap();
    let mut keys = serde_json::json!({
        "cascade": {"modules": {"injection": {"l1_model": {"builtin": "instruction_injection"}}}},
    });
    for (key, value) in gates.as_object().unwrap() {
        keys[key] = value.clone();
    }
    let mut config = GatewayConfig::new(categories.to_vec(), SecurityLevel::L1)
        .with_gates(serde_json::from_value(keys).unwrap());
    config.core.cache_root = Some(dir.clone());
    config.core.routing = RoutingConfig {
        enabled: routing,
        block_sha256: pin,
        ..RoutingConfig::default()
    };
    let mut gateway = SecurityGateway::new(config).unwrap();
    gateway.warmup_from_local_assets().unwrap();
    (gateway, dir)
}

fn scan(
    gateway: &SecurityGateway,
    categories: &[SecurityCategory],
) -> ScanReport<SecurityScanResult> {
    gateway
        .scan_with_metadata(BENIGN, categories, None, &ScanControl::default())
        .unwrap()
}

fn injection(report: &ScanReport<SecurityScanResult>) -> Option<StageOutcome> {
    report
        .decision
        .iter()
        .find(|decision| decision.module == SecurityCategory::Injection)
        .map(|decision| decision.outcome)
}

/// The answers of a report's results other than `sensitive_document`.
fn answers(report: &ScanReport<SecurityScanResult>) -> Vec<(String, String, f64)> {
    report
        .native
        .iter()
        .filter(|result| result.category != "sensitive_document")
        .map(|result| {
            (
                result.category.clone(),
                result.class_name.clone(),
                result.confidence,
            )
        })
        .collect()
}

#[test]
fn routing_on_labels_the_text_and_answers_sensitive_document() {
    let categories = [
        SecurityCategory::Pii,
        SecurityCategory::Injection,
        SecurityCategory::SensitiveDocument,
    ];
    let (routed, dir) = gateway("on", &categories, true, serde_json::json!({}));
    let report = scan(&routed, &categories);
    let routing = report.routing.as_ref().expect("Orca ran");
    assert_eq!(routing.text_kind, TextKind::General);
    assert!(routing.profiles.is_empty());
    assert_eq!(routing.labels.form, "user_request");
    let document = report
        .native
        .iter()
        .find(|result| result.category == "sensitive_document")
        .expect("a sensitive_document result");
    assert_eq!(
        (document.class_name.as_str(), document.confidence),
        ("a", 0.5)
    );
    assert_eq!(
        (document.level.as_str(), document.model.as_str()),
        ("L1", "orca-sonar-commander")
    );
    assert!(document.decision.is_some());
    // No result carries the routing once it is in the report.
    assert!(report.native.iter().all(|result| result.routing.is_none()));
    // `sensitive_document` is no module of the cascade.
    assert!(report
        .decision
        .iter()
        .all(|decision| decision.module != SecurityCategory::SensitiveDocument));

    // Routing off: no routing, and the other answers are the same.
    let plain_categories = [SecurityCategory::Pii, SecurityCategory::Injection];
    let (plain, plain_dir) = gateway("off", &plain_categories, false, serde_json::json!({}));
    let off = scan(&plain, &plain_categories);
    assert!(off.routing.is_none());
    assert!(serde_json::to_value(&off).unwrap().get("routing").is_none());
    assert_eq!(answers(&off), answers(&report));
    assert_eq!(injection(&off), injection(&report));
    std::fs::remove_dir_all(dir).ok();
    std::fs::remove_dir_all(plain_dir).ok();
}

#[test]
fn l1_gates_route_by_the_text_kind_and_read_sensitive_document() {
    let categories = [
        SecurityCategory::Injection,
        SecurityCategory::SensitiveDocument,
    ];
    let (plain, dir) = gateway("plain", &categories, true, serde_json::json!({}));
    let before = injection(&scan(&plain, &categories));
    // A profile for `general` texts that detects whatever reaches the model.
    let (profiled, profiled_dir) = gateway(
        "profile",
        &categories,
        true,
        serde_json::json!({"conditional": [{
            "level": "l1", "pipeline": "injection", "when": {"text_kind": ["general"]},
            "action": {"profile": {"detect_threshold": -1000.0}},
        }]}),
    );
    let report = scan(&profiled, &categories);
    assert_eq!(injection(&report), Some(StageOutcome::Detected));
    assert_ne!(before, injection(&report));
    let profiles = &report.routing.as_ref().unwrap().profiles;
    assert_eq!(
        serde_json::to_value(profiles).unwrap()["injection"]["profile"]["detect_threshold"],
        -1000.0
    );
    // The same profile on Orca's `sensitive_document` class.
    let (by_class, class_dir) = gateway(
        "class",
        &categories,
        true,
        serde_json::json!({"conditional": [{
            "level": "l1", "pipeline": "injection",
            "when": {"result": {"pipeline": "sensitive_document", "classes": ["a"]}},
            "action": {"profile": {"detect_threshold": -1000.0}},
        }]}),
    );
    assert_eq!(
        injection(&scan(&by_class, &categories)),
        Some(StageOutcome::Detected)
    );
    for dir in [dir, profiled_dir, class_dir] {
        std::fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn orca_gated_off_neither_loads_nor_answers() {
    let categories = [
        SecurityCategory::Injection,
        SecurityCategory::SensitiveDocument,
    ];
    let (gateway, dir) = gateway(
        "gated",
        &categories,
        true,
        serde_json::json!({"models": {"orca-sonar-commander": false}}),
    );
    let report = scan(&gateway, &categories);
    assert!(report.routing.is_none());
    // The old classifier stays off with routing on: no model answers
    // `sensitive_document`.
    assert!(report
        .native
        .iter()
        .filter(|result| result.category == "sensitive_document")
        .all(|result| !result.model.starts_with("orca-sonar")));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn orca_runs_only_for_a_category_that_reads_the_text_kind() {
    let categories = [SecurityCategory::Pii, SecurityCategory::Injection];
    let gates = serde_json::json!({"conditional": [
        {"level": "l1", "pipeline": "injection", "when": {"text_kind": ["general"]}},
    ]});
    let (routed, dir) = gateway("scoped", &categories, true, gates);
    assert!(scan(&routed, &[SecurityCategory::Injection])
        .routing
        .is_some());
    // No gate of `pii` reads the text kind: Orca does not run.
    assert!(scan(&routed, &[SecurityCategory::Pii]).routing.is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_sensitive_document_gateway_is_ready_only_once_orca_loaded() {
    use patronus_ark::SecurityLevelReadiness;
    let (warm, dir) = gateway(
        "ready",
        &[SecurityCategory::SensitiveDocument],
        true,
        serde_json::json!({}),
    );
    assert!(matches!(
        warm.runtime_readiness().l1,
        SecurityLevelReadiness::Ready
    ));
    // Not warmed up: Orca, its only L1 detector, is not loaded yet.
    let mut config =
        GatewayConfig::new(vec![SecurityCategory::SensitiveDocument], SecurityLevel::L1);
    config.core.cache_root = Some(dir.clone());
    config.core.routing = RoutingConfig {
        enabled: true,
        ..RoutingConfig::default()
    };
    let cold = SecurityGateway::new(config).unwrap();
    assert!(matches!(
        cold.runtime_readiness().l1,
        SecurityLevelReadiness::NotReady { .. }
    ));
    std::fs::remove_dir_all(dir).ok();
}
