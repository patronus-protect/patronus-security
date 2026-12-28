use patronus_ark::GatewayConfig;
use patronus_ark::{ScanRequest, ScanRequestOptions};
use std::collections::HashMap;
use std::time::{Duration, Instant};

use patronus_ark::{
    DynamicPiiConfig, QueuedSecurityEvent, SecurityGateway, SecurityLevelReadiness,
    SecurityRequestCompletion, SecurityRequestState,
};

use patronus_ark_core::{
    cascade::{ConditionalPipelineGate, SecurityLevel},
    DynamicPiiConditionalLabels, DynamicPiiRequestConfig, DynamicPiiResultCondition,
    SecurityCategory, MAX_REQUEST_LABEL_BYTES,
};

#[test]
fn default_labels_are_a_small_core_bundle() {
    assert_eq!(
        DynamicPiiConfig::default().labels,
        ["organization", "date", "person", "city", "country"].map(String::from)
    );
}

#[test]
fn config_deduplicates_labels_and_validates_limits() {
    let config = DynamicPiiConfig {
        labels: ["person", "location", "person"].map(String::from).to_vec(),
        ..DynamicPiiConfig::default()
    };
    assert_eq!(
        config.validated().unwrap().labels,
        ["person", "location"].map(String::from)
    );

    let defaults = DynamicPiiConfig::default();
    let config = DynamicPiiConfig {
        chunk_overlap_words: defaults.chunk_size_words,
        ..defaults
    };
    assert!(config.validated().is_err());

    let config = DynamicPiiConfig {
        threshold: f32::NAN,
        ..DynamicPiiConfig::default()
    };
    assert!(config.validated().is_err());

    let config = DynamicPiiConfig {
        label_thresholds: HashMap::from([("unknown".to_string(), 0.5)]),
        ..DynamicPiiConfig::default()
    };
    assert!(config.validated().is_err());

    let config = DynamicPiiConfig {
        labels: (0..31).map(|index| format!("label-{index}")).collect(),
        ..DynamicPiiConfig::default()
    };
    assert!(config.validated().is_err());

    let config = DynamicPiiConfig {
        labels: ["medical_condition", "medical condition"]
            .map(String::from)
            .to_vec(),
        ..DynamicPiiConfig::default()
    };
    assert!(config.validated().is_err());
}

#[test]
fn config_normalizes_sources_and_validates_possible_labels() {
    let rule = |pipeline: &str| DynamicPiiConditionalLabels {
        labels: vec!["organization".to_string(), "organization".to_string()],
        when: DynamicPiiResultCondition {
            pipeline: pipeline.to_string(),
            results: vec![" action ".to_string()],
        },
    };
    let config = DynamicPiiConfig {
        labels: Vec::new(),
        label_thresholds: HashMap::from([("organization".to_string(), 0.7)]),
        conditional_labels: vec![rule("routing")],
        ..DynamicPiiConfig::default()
    }
    .validated()
    .unwrap();
    assert!(config.labels.is_empty());
    assert_eq!(config.conditional_labels[0].labels, ["organization"]);
    assert_eq!(config.conditional_labels[0].when.results, ["action"]);

    for pipeline in ["dynamic-pii", "missing"] {
        let config = DynamicPiiConfig {
            conditional_labels: vec![rule(pipeline)],
            ..DynamicPiiConfig::default()
        };
        assert!(config.validated().is_err(), "{pipeline}");
    }
}

/// The removed `execution_gate` is refused with its migration in the
/// gateway config and in a request's `dynamic_pii` block.
#[test]
fn the_removed_execution_gate_is_refused_with_its_migration() {
    let block = serde_json::json!({
        "labels": ["person"],
        "execution_gate": {"type": "if_result_in", "pipeline": "injection", "results": ["attack"]}
    });
    let errors = [
        serde_json::from_value::<GatewayConfig>(serde_json::json!({"dynamic_pii": block}))
            .unwrap_err()
            .to_string(),
        serde_json::from_value::<DynamicPiiConfig>(block.clone())
            .unwrap_err()
            .to_string(),
        serde_json::from_value::<DynamicPiiRequestConfig>(block)
            .unwrap_err()
            .to_string(),
    ];
    for error in errors {
        assert!(
            error.contains("dynamic_pii.execution_gate was removed"),
            "{error}"
        );
    }
}

/// A gateway whose conditional gates add `gate` on `dynamic-pii`, over an empty model cache, so a
/// started dynamic PII job finds no model.
fn gated_gateway(gate: serde_json::Value) -> SecurityGateway {
    let mut config = GatewayConfig::new(
        vec![SecurityCategory::Dlp, SecurityCategory::DynamicPii],
        SecurityLevel::L3,
    );
    config.core.cache_root =
        Some(std::env::temp_dir().join(format!("ark-dynamic-pii-no-model-{}", std::process::id())));
    let gate: ConditionalPipelineGate = serde_json::from_value(serde_json::json!({
        "level": "l3", "pipeline": "dynamic-pii", "when": gate
    }))
    .unwrap();
    config.core.gates.conditional.push(gate);
    let gateway = SecurityGateway::new(config).unwrap();
    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: vec!["person".to_string()],
            ..DynamicPiiConfig::default()
        })
        .unwrap();
    gateway
}

fn completion_for(gateway: &SecurityGateway, request_id: &str) -> SecurityRequestCompletion {
    loop {
        match gateway
            .consume_next_event(Some(Duration::from_secs(2)))
            .expect("request must reach a terminal event")
        {
            QueuedSecurityEvent::Result(result) => assert_eq!(result.request_id, request_id),
            QueuedSecurityEvent::Progress(_) | QueuedSecurityEvent::Provisional(_) => {}
            QueuedSecurityEvent::Finished {
                request_id: finished_id,
                completion,
            } => {
                assert_eq!(finished_id, request_id);
                return completion;
            }
        }
    }
}

/// The conditional gates that replace `execution_gate` (`if_result_in`,
/// `if_no_result`) skip or start mGLiNERx as it did. Without the mGLiNERx model a
/// started job degrades the request; a gated-off one leaves it complete.
#[test]
fn conditional_gates_skip_or_enqueue_dynamic_pii_deterministically() {
    for (gate, enqueued) in [
        (
            serde_json::json!({"result": {"pipeline": "dlp", "classes": ["never"]}}),
            false,
        ),
        (
            serde_json::json!({"result": {"pipeline": "dlp", "classes": ["safe"]}}),
            true,
        ),
        (
            serde_json::json!({"not": {"result": {"pipeline": "dlp"}}}),
            false,
        ),
        (
            serde_json::json!({"not": {"result": {"pipeline": "routing"}}}),
            true,
        ),
    ] {
        let gateway = gated_gateway(gate.clone());
        let request = gateway.enqueue(ScanRequest::new("ordinary text")).unwrap();
        let completion = completion_for(&gateway, &request);
        assert_eq!(
            matches!(completion, SecurityRequestCompletion::Degraded { .. }),
            enqueued,
            "{gate}: {completion:?}"
        );
    }
}

#[test]
fn dynamic_pii_gate_waits_for_authoritative_l3_source_result() {
    let gateway = SecurityGateway::new(GatewayConfig::new(
        vec![SecurityCategory::Injection, SecurityCategory::DynamicPii],
        SecurityLevel::L3,
    ))
    .unwrap();
    let started = Instant::now();
    let request_id = gateway.enqueue_test_dynamic_pii_dependency_request(150);
    let first = gateway
        .consume_next_event(Some(Duration::from_millis(20)))
        .expect("source fallback must be immediately visible");
    assert!(matches!(first, QueuedSecurityEvent::Result(_)));
    assert!(gateway
        .consume_next_event(Some(Duration::from_millis(20)))
        .is_none());
    assert_eq!(
        gateway.request_state(&request_id),
        Some(SecurityRequestState::Running)
    );
    assert!(matches!(
        completion_for(&gateway, &request_id),
        SecurityRequestCompletion::Degraded { .. }
    ));
    assert!(started.elapsed() >= Duration::from_millis(100));
}

#[test]
fn category_and_readiness_expose_l3_only_pipeline() {
    assert_eq!(
        "dynamic-pii".parse::<SecurityCategory>().unwrap(),
        SecurityCategory::DynamicPii
    );
    assert_eq!(
        "dynamic_pii".parse::<SecurityCategory>().unwrap(),
        SecurityCategory::DynamicPii
    );
    let gateway = SecurityGateway::new(GatewayConfig::new(
        vec![SecurityCategory::DynamicPii],
        SecurityLevel::L3,
    ))
    .unwrap();
    let readiness = gateway.runtime_readiness();
    assert!(matches!(
        readiness.l1,
        SecurityLevelReadiness::NotConfigured
    ));
    assert!(matches!(
        readiness.l2,
        SecurityLevelReadiness::NotConfigured
    ));
    assert!(matches!(
        readiness.l3,
        SecurityLevelReadiness::NotReady { .. }
    ));
}

#[test]
fn l2_gateway_does_not_run_l3_only_pipeline() {
    let gateway = SecurityGateway::new(GatewayConfig::new(
        vec![SecurityCategory::DynamicPii],
        SecurityLevel::L2,
    ))
    .unwrap();
    assert!(gateway
        .scan_category(SecurityCategory::DynamicPii, "Ada lives in Berlin")
        .native
        .is_empty());
}

/// A dynamic PII gateway over `categories` that downloads the public mGLiNERx bundle into the
/// managed model cache when it is missing. The model tests are ignored by default; the nightly
/// model job runs them (`cargo test -p patronus-ark --test dynamic_pii -- --ignored`).
fn mglinerx_gateway(categories: Vec<SecurityCategory>) -> SecurityGateway {
    let mut config = GatewayConfig::new(categories, SecurityLevel::L3);
    config.core.download = patronus_ark_core::warmup::DownloadPolicy::Missing;
    config.core.download_categories = Some(vec![SecurityCategory::DynamicPii]);
    SecurityGateway::new(config).unwrap()
}

#[test]
#[ignore = "downloads the public mGLiNERx model; the nightly model job runs it"]
fn mglinerx_finds_person_organization_and_location_in_english_and_german() {
    let mut gateway = mglinerx_gateway(vec![SecurityCategory::DynamicPii]);
    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: ["person", "organization", "location"]
                .map(String::from)
                .to_vec(),
            ..DynamicPiiConfig::default()
        })
        .unwrap();
    gateway.warmup().unwrap();

    let cases: [(&str, &[(&str, &str)]); 4] = [
        (
            "Alexandr Petrov arbeitet bei Siemens in Frankfurt.",
            &[
                ("person", "Alexandr Petrov"),
                ("organization", "Siemens"),
                ("location", "Frankfurt"),
            ],
        ),
        (
            "Maria Schneider zieht von Hamburg nach München und fängt bei der Deutschen Bahn an.",
            &[
                ("person", "Maria Schneider"),
                ("location", "Hamburg"),
                ("location", "München"),
                ("organization", "Deutschen Bahn"),
            ],
        ),
        (
            "John Smith lives in London and works for Microsoft.",
            &[
                ("person", "John Smith"),
                ("location", "London"),
                ("organization", "Microsoft"),
            ],
        ),
        (
            "Angela Merkel met the board of Volkswagen in Berlin.",
            &[
                ("person", "Angela Merkel"),
                ("organization", "Volkswagen"),
                ("location", "Berlin"),
            ],
        ),
    ];
    for (text, expected) in cases {
        let results = gateway
            .scan_category(SecurityCategory::DynamicPii, text)
            .native;
        let found = results
            .iter()
            .flat_map(|result| &result.evidence_spans)
            .map(|span| (span.label.as_str(), span.text.as_str()))
            .collect::<Vec<_>>();
        for entity in expected {
            assert!(
                found.contains(entity),
                "{text:?}: mGLiNERx missed {entity:?}, found {found:?}"
            );
        }
    }
}

#[test]
#[ignore = "downloads the public mGLiNERx model; the nightly model job runs it"]
fn the_bundle_runs_through_gateway_and_l3_worker() {
    let mut gateway = mglinerx_gateway(vec![SecurityCategory::Dlp, SecurityCategory::DynamicPii]);
    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: ["person", "organization", "location"]
                .map(String::from)
                .to_vec(),
            chunk_size_words: 4,
            chunk_overlap_words: 1,
            ..DynamicPiiConfig::default()
        })
        .unwrap();
    gateway.warmup().unwrap();
    assert!(matches!(
        gateway.runtime_readiness().l3,
        SecurityLevelReadiness::Ready
    ));

    let results = gateway
        .scan_category(
            SecurityCategory::DynamicPii,
            "Alexandr works at Patronus-Studio in Frankfurt.",
        )
        .native;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].category, "dynamic-pii");
    assert_eq!(results[0].class_name, "entities");
    let spans = results[0]
        .evidence_spans
        .iter()
        .map(|span| {
            (
                span.label.as_str(),
                span.text.as_str(),
                span.start_byte,
                span.end_byte,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        spans,
        [
            ("person", "Alexandr", 0, 8),
            ("organization", "Patronus-Studio", 18, 33),
            ("location", "Frankfurt", 37, 46),
        ]
    );

    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: ["person", "organization", "location"]
                .map(String::from)
                .to_vec(),
            label_thresholds: HashMap::from([("organization".to_string(), 1.0)]),
            ..DynamicPiiConfig::default()
        })
        .unwrap();
    let filtered = gateway
        .scan_category(
            SecurityCategory::DynamicPii,
            "Alexandr works at Patronus-Studio in Frankfurt.",
        )
        .native;
    assert_eq!(filtered.len(), 1);
    assert!(filtered[0]
        .evidence_spans
        .iter()
        .all(|span| span.label != "organization"));

    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: vec!["person".to_string()],
            conditional_labels: vec![DynamicPiiConditionalLabels {
                labels: ["organization", "location"].map(String::from).to_vec(),
                when: DynamicPiiResultCondition {
                    pipeline: "dlp".to_string(),
                    results: vec!["safe".to_string()],
                },
            }],
            ..DynamicPiiConfig::default()
        })
        .unwrap();
    let conditional = gateway
        .try_scan_categories(
            "Alexandr works at Patronus-Studio in Frankfurt.",
            &[SecurityCategory::Dlp, SecurityCategory::DynamicPii],
        )
        .unwrap()
        .native;
    let dynamic = conditional
        .iter()
        .find(|result| result.category == "dynamic-pii")
        .expect("conditional dynamic-pii result must be present");
    assert_eq!(
        dynamic.layers[0].details.get("labels"),
        Some(&serde_json::json!(["person"]))
    );
    assert_eq!(
        dynamic.layers[0].details.get("activated_conditional_rules"),
        Some(&serde_json::json!([0]))
    );
    let groups = dynamic.layers[0].details["inference_groups"]
        .as_array()
        .unwrap();
    assert_eq!(groups[0]["labels"], serde_json::json!(["person"]));
    assert_eq!(
        groups[1]["labels"],
        serde_json::json!(["organization", "location"])
    );
}

#[test]
#[ignore = "downloads the public mGLiNERx model; the nightly model job runs it"]
fn hey_person_score_uses_the_stable_base_only_label_group() {
    let mut gateway = mglinerx_gateway(vec![SecurityCategory::Dlp, SecurityCategory::DynamicPii]);
    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: vec!["person".to_string()],
            label_thresholds: HashMap::from([("person".to_string(), 0.8)]),
            conditional_labels: vec![DynamicPiiConditionalLabels {
                // Production profiles repeat base labels in their contextual
                // bundles. The resolver must subtract `person` here.
                labels: ["person", "street_address"].map(String::from).to_vec(),
                when: DynamicPiiResultCondition {
                    pipeline: "dlp".to_string(),
                    results: vec!["safe".to_string()],
                },
            }],
            ..DynamicPiiConfig::default()
        })
        .unwrap();
    gateway.warmup().unwrap();

    let results = gateway
        .try_scan_categories(
            "Hey",
            &[SecurityCategory::Dlp, SecurityCategory::DynamicPii],
        )
        .unwrap()
        .native;
    let dynamic = results
        .iter()
        .find(|result| result.category == "dynamic-pii")
        .expect("dynamic-pii result must be present");
    assert!(dynamic
        .evidence_spans
        .iter()
        .all(|span| span.label != "person"));
    let groups = dynamic.layers[0].details["inference_groups"]
        .as_array()
        .unwrap();
    assert_eq!(groups[0]["labels"], serde_json::json!(["person"]));
    assert_eq!(groups[1]["labels"], serde_json::json!(["street_address"]));
}

#[test]
#[ignore = "downloads the public mGLiNERx model; the nightly model job runs it"]
fn warmed_mglinerx_single_scan_excludes_warmup_from_latency() {
    let mut gateway = mglinerx_gateway(vec![SecurityCategory::DynamicPii]);
    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: ["person", "organization", "location"]
                .map(String::from)
                .to_vec(),
            ..DynamicPiiConfig::default()
        })
        .unwrap();

    let warmup_started = Instant::now();
    gateway.warmup().unwrap();
    let warmup_ms = warmup_started.elapsed().as_secs_f64() * 1_000.0;

    let scan_started = Instant::now();
    let results = gateway
        .scan_category(
            SecurityCategory::DynamicPii,
            "Alexandr works at Patronus-Studio in Frankfurt.",
        )
        .native;
    let scan_wall_ms = scan_started.elapsed().as_secs_f64() * 1_000.0;
    let result = results
        .iter()
        .find(|result| result.category == "dynamic-pii")
        .expect("warmed mGLiNERx scan must return a Dynamic PII result");

    eprintln!(
        "mGLiNERx single scan: warmup_ms={warmup_ms:.2} (excluded), inference_ms={:.2}, wall_ms={scan_wall_ms:.2}",
        result.duration_ms
    );
    assert_eq!(result.class_name, "entities");
    assert!(
        scan_wall_ms < 1_000.0,
        "warmed mGLiNERx single scan took {scan_wall_ms:.2} ms; warmup took {warmup_ms:.2} ms and was excluded"
    );
}

/// mGLiNERx opens on the worker's `execution_backend` with its `onnx_runtime` options, as Core's
/// scanner opens it: a GPU backend this build has no provider for fails the warmup instead of
/// running on the CPU with ONNX Runtime's defaults.
#[test]
#[ignore = "downloads the public mGLiNERx model; the nightly model job runs it"]
fn mglinerx_opens_on_the_workers_backend() {
    let mut config = GatewayConfig::new(vec![SecurityCategory::DynamicPii], SecurityLevel::L3);
    config.core.download = patronus_ark_core::warmup::DownloadPolicy::Missing;
    config.core.download_categories = Some(vec![SecurityCategory::DynamicPii]);
    config.core.execution_backend = patronus_ark_core::ExecutionBackend::Gpu;
    let mut gateway = SecurityGateway::new(config).unwrap();
    let error = gateway.warmup().unwrap_err().to_string();
    assert!(error.contains("GPU"), "{error}");
}

/// A dynamic PII job stops at its inference budget (`timeout_ms`): a text of many windows ends
/// with the deadline instead of running to its end.
#[test]
#[ignore = "downloads the public mGLiNERx model; the nightly model job runs it"]
fn a_dynamic_pii_job_stops_at_its_inference_budget() {
    let mut gateway = mglinerx_gateway(vec![SecurityCategory::DynamicPii]);
    gateway
        .set_dynamic_pii_config(DynamicPiiConfig {
            labels: vec!["person".to_string()],
            chunk_size_words: 4,
            chunk_overlap_words: 1,
            timeout_ms: 1,
            timeout_per_chunk_ms: 1,
            max_timeout_ms: 1,
            ..DynamicPiiConfig::default()
        })
        .unwrap();
    gateway.warmup().unwrap();
    let text = "Jane Doe met John Smith in Berlin. ".repeat(60);
    let request = gateway.enqueue(ScanRequest::new(text)).unwrap();
    // Without the budget the job runs every window and completes.
    let completion = completion_for(&gateway, &request);
    assert!(
        format!("{completion:?}").contains("scan deadline exceeded"),
        "{completion:?}"
    );
}

#[test]
fn request_config_replaces_entity_fields_and_keeps_gateway_limits() {
    let base = DynamicPiiConfig {
        labels: vec!["person".to_string()],
        threshold: 0.6,
        label_thresholds: HashMap::from([("person".to_string(), 0.7)]),
        experts: vec!["A".to_string(), "K".to_string(), "I".to_string()],
        timeout_ms: 7_000,
        max_timeout_ms: 30_000,
        ..DynamicPiiConfig::default()
    };
    let request: DynamicPiiRequestConfig = serde_json::from_value(serde_json::json!({
        "labels": ["street_address", "person", "street_address"],
        "label_thresholds": {"street_address": 0.4},
        "experts": ["K", "A", "K"]
    }))
    .unwrap();

    let config = base.with_request(request).unwrap();

    assert_eq!(
        config.labels,
        ["street_address", "person"].map(String::from)
    );
    assert_eq!(config.threshold, 0.6);
    assert_eq!(
        config.label_thresholds,
        HashMap::from([("street_address".to_string(), 0.4)])
    );
    assert_eq!(config.experts, ["K", "A"]);
    assert_eq!(config.timeout_ms, 7_000);
    assert_eq!(config.max_timeout_ms, 30_000);
    assert_eq!(config.max_text_bytes, base.max_text_bytes);
}

#[test]
fn request_config_rejects_invalid_blocks() {
    let base = DynamicPiiConfig::default();
    let resolve = |value: serde_json::Value| {
        serde_json::from_value::<DynamicPiiRequestConfig>(value)
            .map_err(|error| error.to_string())
            .and_then(|request| base.with_request(request))
    };

    assert!(resolve(serde_json::json!({"labels": ["person"], "timeout_ms": 1})).is_err());
    assert!(resolve(serde_json::json!({"labels": []})).is_err());
    assert!(resolve(serde_json::json!({"labels": ["person"], "threshold": 1.5})).is_err());
    assert!(resolve(serde_json::json!({"labels": ["person"], "experts": ["Z"]})).is_err());
    // The gateway loads no expert by default, so a request may name none.
    assert!(resolve(serde_json::json!({"labels": ["person"], "experts": ["K"]})).is_err());
    assert!(resolve(serde_json::json!({
        "labels": ["person"],
        "conditional_experts": [{"experts": ["K"], "when": {"pipeline": "dlp", "results": ["safe"]}}]
    }))
    .is_err());
    assert!(resolve(serde_json::json!({
        "labels": ["person"],
        "label_thresholds": {"city": 0.4}
    }))
    .is_err());
    let too_many = (0..31)
        .map(|index| format!("label_{index}"))
        .collect::<Vec<_>>();
    assert!(resolve(serde_json::json!({"labels": too_many})).is_err());
    let too_long = "x".repeat(MAX_REQUEST_LABEL_BYTES + 1);
    assert!(resolve(serde_json::json!({"labels": [too_long]})).is_err());
    assert!(resolve(serde_json::json!({
        "labels": ["person"],
        "conditional_labels": [{"labels": ["city"], "when": {"pipeline": "dynamic-pii", "classes": ["x"]}}]
    }))
    .is_err());
}

#[test]
fn request_config_applies_to_its_own_request_only() {
    let gateway =
        gated_gateway(serde_json::json!({"result": {"pipeline": "dlp", "classes": ["never"]}}));
    let enqueue = |dynamic_pii: Option<DynamicPiiConfig>| {
        // A request with its own labels brings its own gates as well.
        let gates = dynamic_pii.is_some().then(|| {
            serde_json::from_value(serde_json::json!({"conditional": [{
                "level": "l3", "pipeline": "dynamic-pii",
                "when": {"result": {"pipeline": "dlp", "classes": ["safe"]}}
            }]}))
            .unwrap()
        });
        gateway
            .enqueue(ScanRequest {
                categories: Some(vec![SecurityCategory::Dlp, SecurityCategory::DynamicPii]),
                options: ScanRequestOptions {
                    metadata: serde_json::json!({}),
                    chunk_overlap_tokens: Default::default(),
                    dynamic_pii,
                    gates,
                    ..Default::default()
                },
                ..ScanRequest::new("ordinary text")
            })
            .unwrap()
    };
    #[allow(deprecated)] // `execution_gate`, removed in 0.3.0
    let request = gateway
        .dynamic_pii_config()
        .with_request(DynamicPiiRequestConfig {
            labels: vec!["street_address".to_string()],
            threshold: None,
            label_thresholds: HashMap::new(),
            conditional_labels: Vec::new(),
            experts: None,
            conditional_experts: Vec::new(),
            assignments: None,
            execution_gate: Default::default(),
        })
        .unwrap();

    // Without the mGLiNERx model an enqueued dynamic-pii job degrades; a gated-off
    // one leaves the request complete.
    let with_request_config = enqueue(Some(request));
    assert!(matches!(
        completion_for(&gateway, &with_request_config),
        SecurityRequestCompletion::Degraded { .. }
    ));
    let with_gateway_config = enqueue(None);
    assert!(matches!(
        completion_for(&gateway, &with_gateway_config),
        SecurityRequestCompletion::Complete
    ));
    assert_eq!(gateway.dynamic_pii_config().labels, ["person"]);
}

#[test]
fn request_options_reject_an_invalid_dynamic_pii_config() {
    let gateway = SecurityGateway::new(GatewayConfig::new(
        vec![SecurityCategory::DynamicPii],
        SecurityLevel::L3,
    ))
    .unwrap();
    let invalid = DynamicPiiConfig {
        labels: Vec::new(),
        ..DynamicPiiConfig::default()
    };

    assert!(gateway
        .enqueue(ScanRequest {
            categories: Some(vec![SecurityCategory::DynamicPii]),
            options: ScanRequestOptions {
                metadata: serde_json::json!({}),
                chunk_overlap_tokens: Default::default(),
                dynamic_pii: Some(invalid),
                ..Default::default()
            },
            ..ScanRequest::new("ordinary text")
        })
        .is_err());
}
