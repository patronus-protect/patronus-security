use super::*;
use crate::{native::ScoreMode, SecurityCategory};

fn gates(value: Value) -> Result<ScanGateMatrix, String> {
    serde_json::from_value(value).map_err(|error| error.to_string())
}

#[test]
fn one_gate_schema_reads_every_key() {
    let gates = gates(serde_json::json!({
        "rules": {"pii_email": false, "cat.core.remote_to_exec": false},
        "models": {"native:pii": false},
        "pii_mode": "recall",
        "dlp_mode": "balanced",
        "unsafe_action_mode": "recall",
        "explain": true,
        "l1": true,
        "l2": false,
        "l3": false,
        "conditional": [{
            "level": "l3",
            "pipeline": "injection",
            "when": {"metadata": {"path": "tenant", "equals": "a"}},
            "l3_policy": {"clustering": "representative"}
        }],
        "l3_policy": {
            "priority": ["routing"],
            "ttl_ms": {"routing": 1234},
            "estimated_cost_ms": {"routing": 30},
            "fairness_quantum_ms": 10,
            "max_wait_ms": 100,
            "early_exit": "disabled",
            "progress": "provisional",
            "clustering": "verify_representative",
            "representatives_per_cluster": 2,
            "verify_representatives_per_cluster": 2,
            "min_cluster_similarity": 0.8,
            "max_cluster_size": 4,
            "pipelines": {"injection": {
                "clustering": "representative",
                "aggregation": {"type": "any_positive_or_highest", "positive_class": "attack", "threshold": 0.93},
                "early_exit": "head_stable"
            }}
        }
    }))
    .unwrap();
    assert!(!gates.allows_rule("cat.core.remote_to_exec"));
    assert!(!gates.allows_model("native:pii"));
    assert_eq!(gates.pii_mode, ScoreMode::Recall);
    assert_eq!(
        gates.mode(SecurityCategory::UnsafeAction),
        ScoreMode::Recall
    );
    assert_eq!(gates.mode(SecurityCategory::Injection), ScoreMode::Strict);
    assert!(gates.explain);
    assert_eq!(
        (gates.l1, gates.l2, gates.l3),
        (Some(true), Some(false), Some(false))
    );
    assert_eq!(gates.conditional.len(), 1);
    let policy = &gates.l3_policy;
    assert_eq!(policy.priority, ["routing"]);
    // Core ships no model table: only the configured entries are present.
    assert_eq!(policy.ttl_ms, HashMap::from([("routing".into(), 1234)]));
    assert_eq!(policy.estimated_cost_ms["routing"], 30);
    assert_eq!(
        policy.clustering,
        L3ClusteringStrategy::VerifyRepresentative
    );
    assert_eq!(policy.max_cluster_size, 4);
    assert_eq!(
        policy.pipelines["injection"].clustering,
        Some(L3ClusteringStrategy::Representative)
    );
    let default = self::gates(serde_json::json!({})).unwrap();
    assert!(default.l3_policy.priority.is_empty());
    assert!(default.l3_policy.ttl_ms.is_empty());
    assert!(default.allows_rule("pii_email"));
}

#[test]
fn gate_schema_refuses_old_keys_and_bad_values() {
    for invalid in [
        serde_json::json!({"levels": {"l1": true}}),
        serde_json::json!({"model_areas": {"native:pii": false}}),
        serde_json::json!({"policy": {"enabled": true}}),
        serde_json::json!({"l3": {"enabled": true}}),
        serde_json::json!({"l3_policy": {"execution": "rank_only"}}),
        serde_json::json!({"l3_policy": {"min_similarity": 0.9}}),
        serde_json::json!({"l3_policy": {"pipelines": {"injection": {"execution": "representative"}}}}),
        serde_json::json!({"rules": {"pii_email": "no"}}),
        serde_json::json!({"l1": "yes"}),
        serde_json::json!({"pii_mode": "fast"}),
        serde_json::json!({"l3_policy": {"priority": "injection"}}),
        serde_json::json!({"l3_policy": {"ttl_ms": {"injection": "soon"}}}),
        serde_json::json!({"l3_policy": {"estimated_cost_ms": {"pii": 0}}}),
        serde_json::json!({"l3_policy": {"fairness_quantum_ms": 0}}),
        serde_json::json!({"l3_policy": {"max_wait_ms": -1}}),
        serde_json::json!({"l3_policy": {"min_cluster_similarity": 1.5}}),
        serde_json::json!({"l3_policy": {"early_exit": "sometimes"}}),
        serde_json::json!({"l3_policy": {"progress": "verbose"}}),
        serde_json::json!({"l3_policy": {"clustering": "aggressive"}}),
        serde_json::json!({"l3_policy": {"representatives_per_cluster": 0}}),
        serde_json::json!({"l3_policy": {"max_cluster_size": 0}}),
        serde_json::json!({"l3_policy": {"pipelines": {"": {}}}}),
        serde_json::json!({"l3_policy": {"pipelines": {"injection": {"max_cluster_size": 0}}}}),
        serde_json::json!({"l3_policy": {"pipelines": {"injection": {"min_cluster_similarity": 1.5}}}}),
        serde_json::json!({"l3_policy": {"pipelines": {"injection": {"aggregation": {"type": "any_positive_or_highest", "positive_class": " ", "threshold": 0.5}}}}}),
        serde_json::json!({"conditional": [{"level": "l1", "when": {"metadata": {"path": "a", "exists": true}}, "action": "cancel_l3"}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code"]}, "l3_policy": {"max_cluster_size": 2}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "when": {"text_kind": ["code"]}, "action": {"profile": {"detect_threshold": 1.0}}}]}),
        serde_json::json!({"conditional": [{"level": "l2", "pipeline": "injection", "when": {"text_kind": ["code"]}, "action": {"profile": {"detect_threshold": 1.0}}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code"]}, "action": {"profile": {}}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code"]}, "action": {"profile": {"detect_threshold": 1.0, "clear_threshold": 2.0}}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code"]}, "action": {"profile": {"detect": 1.0}}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code"]}, "action": {"profile": {"module": " "}}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code"]}, "action": {"profile": {"module": "code"}}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": []}}]}),
        serde_json::json!({"conditional": [{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["shell"]}}]}),
        serde_json::json!({"conditional": [{"level": "l3", "pipeline": "injection", "when": {"metadata": {"path": "a", "exists": true}}, "l3_policy": {"max_cluster_size": 0}}]}),
    ] {
        assert!(gates(invalid.clone()).is_err(), "{invalid} must be refused");
    }
}

/// Regression: a gate whose `all` asked one metadata path to exist and not
/// exist loaded, though it can never hold; it switched a pipeline's L3 off
/// in a deployed config instead of the config's L3 categories.
#[test]
fn an_all_that_asks_a_path_to_exist_and_not_exist_is_refused() {
    let gate = |items: Value| {
        serde_json::json!({"conditional": [{"level": "l3", "pipeline": "unsafe_action",
            "when": {"all": items}}]})
    };
    let error = gates(gate(serde_json::json!([
        {"metadata": {"path": "threat_l3", "exists": true}},
        {"metadata": {"path": "threat_l3", "exists": false}}
    ])))
    .unwrap_err();
    assert!(
        error.contains("threat_l3 to exist and not exist") && error.contains("never hold"),
        "{error}"
    );
    // Nested, and with the negative condition first.
    assert!(gates(gate(serde_json::json!([{"any": [{"all": [
        {"metadata": {"path": "a", "exists": false}},
        {"result": {"pipeline": "injection"}},
        {"metadata": {"path": "a", "exists": true}}
    ]}]}])))
    .is_err());
    // Different paths, or an `any` of both, can hold.
    gates(gate(serde_json::json!([
        {"metadata": {"path": "a", "exists": true}},
        {"metadata": {"path": "b", "exists": false}}
    ])))
    .unwrap();
    gates(
        serde_json::json!({"conditional": [{"level": "l3", "when": {"any": [
            {"metadata": {"path": "a", "exists": true}},
            {"metadata": {"path": "a", "exists": false}}
        ]}}]}),
    )
    .unwrap();
}

#[test]
fn the_removed_degraded_factor_is_refused_with_its_migration() {
    // Any value, `null` and an out-of-range one included.
    for value in [Value::from(0.75), Value::Null, Value::from(2.0)] {
        let error =
            gates(serde_json::json!({"l3_policy": {"degraded_factor": value}})).unwrap_err();
        assert!(
            error.contains("l3_policy.degraded_factor was removed")
                && error.contains("last layer that ran decides"),
            "{value}: {error}"
        );
    }
}

#[test]
fn removed_l3_policy_enabled_names_the_l3_switch() {
    // Any value, `null` included.
    for value in [Value::from(true), Value::from(false), Value::Null] {
        let config =
            serde_json::json!({"l3_policy": {"enabled": value, "priority": ["injection"]}});
        let error = gates(config).unwrap_err();
        assert!(
            error.contains("`l3_policy.enabled` was removed") && error.contains("`l3` switch"),
            "{error}"
        );
    }
}

#[test]
fn l3_pipeline_policy_overrides_request_defaults_by_category() {
    let mut policy = L3SchedulerPolicy {
        clustering: L3ClusteringStrategy::RankOnly,
        ..L3SchedulerPolicy::default()
    };
    policy.pipelines.insert(
        "injection".to_string(),
        L3PipelinePolicy {
            clustering: Some(L3ClusteringStrategy::VerifyRepresentative),
            representatives_per_cluster: Some(2),
            verify_representatives_per_cluster: Some(1),
            min_cluster_similarity: Some(0.96),
            max_cluster_size: Some(4),
            aggregation: Some(L3AggregationStrategy::AnyPositiveOrHighest {
                positive_class: "attack".to_string(),
                threshold: 0.9,
            }),
            early_exit: Some(L3PipelineEarlyExit::Disabled),
        },
    );

    let resolved = policy.pipeline_policy("injection", "model-a");

    assert_eq!(
        resolved.clustering,
        L3ClusteringStrategy::VerifyRepresentative
    );
    assert_eq!(resolved.representatives_per_cluster, 2);
    assert_eq!(resolved.min_cluster_similarity, 0.96);
    assert_eq!(resolved.max_cluster_size, 4);
    assert_eq!(resolved.early_exit, L3PipelineEarlyExit::Disabled);
}

#[test]
fn l3_pipeline_policy_uses_model_override_when_category_is_absent() {
    let mut policy = L3SchedulerPolicy::default();
    policy.pipelines.insert(
        "model-b".to_string(),
        L3PipelinePolicy {
            clustering: Some(L3ClusteringStrategy::Representative),
            ..L3PipelinePolicy::default()
        },
    );

    assert_eq!(
        policy.pipeline_policy("routing", "model-b").clustering,
        L3ClusteringStrategy::Representative
    );
}

#[test]
fn l3_inherited_early_exit_stops_only_the_pipeline() {
    let policy = L3SchedulerPolicy::default();
    assert_eq!(
        policy.pipeline_policy("injection", "m").early_exit,
        L3PipelineEarlyExit::HeadStable
    );
    let disabled = L3SchedulerPolicy {
        early_exit: L3EarlyExitMode::Disabled,
        ..L3SchedulerPolicy::default()
    };
    assert_eq!(
        disabled.pipeline_policy("injection", "m").early_exit,
        L3PipelineEarlyExit::Disabled
    );
}

#[test]
fn the_removed_request_wide_positive_early_exit_is_refused_with_its_migration() {
    let error = serde_json::from_value::<ScanGateMatrix>(serde_json::json!({
        "l3_policy": {"pipelines": {"injection": {"early_exit": "request_wide_positive"}}}
    }))
    .unwrap_err()
    .to_string();
    assert!(error.contains("request_wide_positive"), "{error}");
    assert!(error.contains("cancel_l3"), "{error}");
    assert!(error.contains("head_stable"), "{error}");
    let gate = serde_json::from_value::<ConditionalPipelineGate>(serde_json::json!({
        "level": "l3", "pipeline": "injection",
        "when": {"metadata": {"path": "a", "exists": true}},
        "l3_policy": {"early_exit": "request_wide_positive"}
    }));
    assert!(gate.is_err());
}

#[test]
fn a_result_condition_with_a_level_reads_only_that_levels_results() {
    let when: GateExpression = serde_json::from_value(serde_json::json!({
        "result": {"pipeline": "injection", "classes": ["attack"], "min_confidence": 0.93, "level": "l3"}
    }))
    .unwrap();
    let result = |level, confidence| GateResult {
        pipeline: "injection".to_string(),
        class_name: "attack".to_string(),
        confidence,
        level,
    };
    assert!(!when.matches(&Value::Null, &[result(SecurityLevel::L2, 0.99)]));
    assert!(!when.matches(&Value::Null, &[result(SecurityLevel::L3, 0.92)]));
    assert!(when.matches(&Value::Null, &[result(SecurityLevel::L3, 0.93)]));
    let any_level: GateExpression = serde_json::from_value(serde_json::json!({
        "result": {"pipeline": "injection", "classes": ["attack"]}
    }))
    .unwrap();
    assert!(any_level.matches(&Value::Null, &[result(SecurityLevel::L2, 0.99)]));
    assert_eq!(
        serde_json::to_value(&when).unwrap()["result"]["level"],
        "L3"
    );
    assert!(serde_json::to_value(&any_level).unwrap()["result"]
        .get("level")
        .is_none());
}

#[test]
fn security_level_serde_accepts_from_str_names_and_writes_canonical_names() {
    for (name, level) in [
        ("L1", SecurityLevel::L1),
        ("l2", SecurityLevel::L2),
        ("3", SecurityLevel::L3),
    ] {
        let parsed: SecurityLevel = serde_json::from_value(serde_json::json!(name)).unwrap();
        assert_eq!(parsed, level);
        assert_eq!(serde_json::to_value(level).unwrap(), level.as_str());
    }
    assert!(serde_json::from_value::<SecurityLevel>(serde_json::json!("L4")).is_err());
}

#[test]
fn evaluates_nested_metadata_and_result_conditions() {
    let mut gates = ScanGateMatrix::all_enabled();
    gates
        .set_conditional(vec![ConditionalPipelineGate {
            level: SecurityLevel::L3,
            pipeline: Some("pii".to_string()),
            when: GateExpression::All(vec![
                GateExpression::Metadata(MetadataCondition {
                    path: "tool.action".to_string(),
                    equals: Some(Value::String("list".to_string())),
                    in_values: None,
                    exists: None,
                }),
                GateExpression::Not(Box::new(GateExpression::Result(ResultCondition {
                    pipeline: "dlp".to_string(),
                    classes: vec!["source_code".to_string()],
                    min_confidence: Some(0.8),
                    level: None,
                }))),
            ]),
            action: GateAction::Allow,
            l3_policy: None,
        }])
        .unwrap();
    let metadata = serde_json::json!({"tool": {"action": "list"}});

    assert!(pipeline_allowed(
        &gates.conditional,
        SecurityLevel::L3,
        "pii",
        &metadata,
        &[]
    ));
    assert!(pipeline_allowed(
        &gates.conditional,
        SecurityLevel::L2,
        "pii",
        &Value::Null,
        &[]
    ));
    assert!(!pipeline_allowed(
        &gates.conditional,
        SecurityLevel::L3,
        "pii",
        &Value::Null,
        &[]
    ));
    assert!(!pipeline_allowed(
        &gates.conditional,
        SecurityLevel::L3,
        "pii",
        &metadata,
        &[GateResult {
            pipeline: "dlp".to_string(),
            class_name: "source_code".to_string(),
            confidence: 0.9,
            level: SecurityLevel::L2,
        }]
    ));
}

#[test]
fn metadata_in_and_exists_predicates() {
    let any = GateExpression::Any(vec![
        GateExpression::Metadata(MetadataCondition {
            path: "tenant".into(),
            equals: None,
            in_values: Some(vec![serde_json::json!("a"), serde_json::json!("b")]),
            exists: None,
        }),
        GateExpression::Metadata(MetadataCondition {
            path: "debug".into(),
            equals: None,
            in_values: None,
            exists: Some(true),
        }),
    ]);
    assert!(any.matches(&serde_json::json!({"tenant": "b"}), &[]));
    assert!(any.matches(&serde_json::json!({"debug": false}), &[]));
    assert!(!any.matches(&serde_json::json!({"tenant": "c"}), &[]));
}

#[test]
fn matching_policy_gate_overrides_l3_policy_without_suppressing_on_miss() {
    let mut gates = ScanGateMatrix::all_enabled();
    gates
        .set_conditional(vec![ConditionalPipelineGate {
            level: SecurityLevel::L3,
            pipeline: Some("injection".to_string()),
            when: GateExpression::Result(ResultCondition {
                pipeline: "dlp".to_string(),
                classes: vec!["source_code".to_string()],
                min_confidence: Some(0.8),
                level: None,
            }),
            action: GateAction::Allow,
            l3_policy: Some(L3PipelinePolicy {
                clustering: Some(L3ClusteringStrategy::Representative),
                early_exit: Some(L3PipelineEarlyExit::Disabled),
                ..L3PipelinePolicy::default()
            }),
        }])
        .unwrap();
    let source_code = GateResult {
        pipeline: "dlp".to_string(),
        class_name: "source_code".to_string(),
        confidence: 0.9,
        level: SecurityLevel::L2,
    };

    let mut matched = gates.clone();
    matched.apply_l3_policy_overrides(&Value::Null, &[source_code]);
    let matched_policy = matched.l3_policy.pipeline_policy("injection", "m");
    assert_eq!(
        matched_policy.clustering,
        L3ClusteringStrategy::Representative
    );
    assert_eq!(matched_policy.early_exit, L3PipelineEarlyExit::Disabled);

    let mut missed = gates;
    missed.apply_l3_policy_overrides(&Value::Null, &[]);
    assert!(pipeline_allowed(
        &missed.conditional,
        SecurityLevel::L3,
        "injection",
        &Value::Null,
        &[]
    ));
    assert_eq!(
        missed
            .l3_policy
            .pipeline_policy("injection", "m")
            .clustering,
        L3ClusteringStrategy::RankOnly
    );
}

#[test]
fn layer_execution_caps_levels_by_max_level_and_gates() {
    let mut execution =
        LayerExecution::with_gates(SecurityLevel::L2, ScanGateMatrix::levels(true, false, true));
    assert!(execution.allows_level(SecurityLevel::L1));
    assert!(!execution.allows_level(SecurityLevel::L2));
    assert!(!execution.allows_level(SecurityLevel::L3));
    // The cap is the minimum of every cap set: a request can only lower it.
    execution.limit_max_level(SecurityLevel::L3);
    assert_eq!(execution.max_level(), SecurityLevel::L2);
    assert!(!execution.allows_level(SecurityLevel::L3));
    execution.limit_max_level(SecurityLevel::L1);
    assert_eq!(execution.max_level(), SecurityLevel::L1);
    execution.limit_max_level(SecurityLevel::L2);
    assert_eq!(execution.max_level(), SecurityLevel::L1);
    let mut execution = LayerExecution::new(SecurityLevel::L3);
    assert!(execution.allows_level(SecurityLevel::L3));
    execution.gates_mut().set_level(SecurityLevel::L3, false);
    assert!(!execution.allows_level(SecurityLevel::L3));
    assert_eq!(execution.max_level(), SecurityLevel::L3);
}

#[test]
fn the_gate_cascade_always_runs_and_takes_only_its_settings() {
    // No key, the former opt-in `{}` and `null` all give the default cascade.
    for json in [
        serde_json::json!({}),
        serde_json::json!({"cascade": {}}),
        serde_json::json!({"cascade": null}),
    ] {
        let gates: ScanGateMatrix = serde_json::from_value(json).unwrap();
        assert_eq!(
            gates.cascade.config(),
            &crate::cascade::CascadeConfig::default()
        );
    }
    assert_eq!(
        ScanGateMatrix::default().cascade.config(),
        &crate::cascade::CascadeConfig::default()
    );
    let gates: ScanGateMatrix = serde_json::from_value(serde_json::json!({
        "l2": false,
        "cascade": {"modules": {"injection": {"detect_threshold": 0.9, "clear_threshold": 0.1}}}
    }))
    .unwrap();
    assert!(
        gates.cascade.config().modules[&SecurityCategory::Injection].detect_threshold == Some(0.9)
            && !gates.allows_level(SecurityLevel::L2)
    );
    for invalid in [
        serde_json::json!({"cascade": {"l2": false}}),
        serde_json::json!({"cascade": {"max_level": "l1"}}),
        serde_json::json!({"cascade": {"modules": {"injection": {"l1_model": {"bundle_dir": "m", "manifest_sha256": "ab"}}}}}),
        serde_json::json!({"cascade": {"modules": {"injection": {"clear_threshold": 2.0}}}}),
    ] {
        assert!(
            serde_json::from_value::<ScanGateMatrix>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn a_cancel_l3_gate_holds_on_results_and_never_suppresses_before_the_start() {
    let gates = gates(serde_json::json!({"conditional": [{
        "level": "l3",
        "action": "cancel_l3",
        "when": {"result": {"pipeline": "injection", "classes": ["attack"], "min_confidence": 0.93}}
    }, {
        "level": "l3",
        "pipeline": "toxic_language",
        "action": "cancel_l3",
        "when": {"metadata": {"path": "fast", "equals": true}}
    }]}))
    .unwrap();
    assert_eq!(gates.conditional[0].action, GateAction::CancelL3);
    let attack = |confidence| GateResult {
        pipeline: "injection".into(),
        class_name: "attack".into(),
        confidence,
        level: SecurityLevel::L3,
    };
    let conditional = &gates.conditional;
    let none = Value::Null;
    assert!(l3_cancelled(
        conditional,
        "jailbreak",
        &none,
        &[attack(0.95)]
    ));
    assert!(!l3_cancelled(
        conditional,
        "jailbreak",
        &none,
        &[attack(0.9)]
    ));
    assert!(!l3_cancelled(conditional, "jailbreak", &none, &[]));
    let fast = serde_json::json!({"fast": true});
    assert!(l3_cancelled(conditional, "toxic_language", &fast, &[]));
    assert!(!l3_cancelled(conditional, "jailbreak", &fast, &[]));
    // Not a stop gate: nothing is suppressed before it holds.
    assert!(pipeline_allowed(
        conditional,
        SecurityLevel::L3,
        "jailbreak",
        &none,
        &[]
    ));
    // The same through a request's execution, with the request's metadata.
    let execution = LayerExecution::with_gates(SecurityLevel::L3, gates.clone());
    assert!(!execution.l3_cancelled("toxic_language", &none, &[]));
    assert!(execution.l3_cancelled("toxic_language", &fast, &[]));
    assert!(execution.allows_pipeline(SecurityLevel::L3, "toxic_language", &fast, &[]));
    // Only the pipelines a cancel gate's `when` reads go first.
    assert!(execution.cancel_reads("injection"));
    assert!(!execution.cancel_reads("toxic_language"));
    // A normal gate is written without its default action.
    let allow = self::gates(serde_json::json!({"conditional": [{
        "level": "l2", "when": {"metadata": {"path": "a", "exists": true}}
    }]}))
    .unwrap();
    assert_eq!(allow.conditional[0].action, GateAction::Allow);
    assert!(serde_json::to_value(&allow.conditional[0])
        .unwrap()
        .get("action")
        .is_none());
    for invalid in [
        serde_json::json!({"conditional": [{"level": "l2", "action": "cancel_l3", "when": {"metadata": {"path": "a", "exists": true}}}]}),
        serde_json::json!({"conditional": [{"level": "l3", "pipeline": "injection", "action": "cancel_l3", "when": {"metadata": {"path": "a", "exists": true}}, "l3_policy": {"clustering": "disabled"}}]}),
        serde_json::json!({"conditional": [{"level": "l3", "action": "stop", "when": {"metadata": {"path": "a", "exists": true}}}]}),
    ] {
        assert!(
            self::gates(invalid.clone()).is_err(),
            "{invalid} must be refused"
        );
    }
}

#[test]
fn allows_pipeline_reads_levels_gates_and_the_requests_metadata() {
    let gates = gates(serde_json::json!({
        "l2": false,
        "conditional": [{"level": "l3", "pipeline": "injection", "when": {"metadata": {"path": "tenant", "equals": "a"}}}]
    }))
    .unwrap();
    let mut execution = LayerExecution::with_gates(SecurityLevel::L3, gates);
    let (none, tenant) = (Value::Null, serde_json::json!({"tenant": "a"}));
    assert!(!execution.allows_pipeline(SecurityLevel::L3, "injection", &none, &[]));
    assert!(execution.allows_pipeline(SecurityLevel::L3, "pii", &none, &[]));
    assert!(execution.allows_pipeline(SecurityLevel::L3, "injection", &tenant, &[]));
    assert!(!execution.allows_pipeline(SecurityLevel::L2, "injection", &tenant, &[]));
    execution.limit_max_level(SecurityLevel::L2);
    assert!(!execution.allows_pipeline(SecurityLevel::L3, "injection", &tenant, &[]));
}

/// The cuts for Wolf a host gives each request's gates: the injection L1
/// model runs at them unless the cascade names its own, and a request with
/// the same cascade shares the model already loaded instead of loading it
/// again.
#[cfg(feature = "wolf")]
#[test]
fn request_gates_take_the_wolf_cuts_on_the_loaded_model() {
    let parse = |model: Value| {
        gates(serde_json::json!({"cascade": {"modules": {"injection": {"l1_model": model}}}}))
            .unwrap()
    };
    let model = serde_json::json!({"builtin": "instruction_injection"});
    let mut host = parse(model.clone());
    assert!(!host.cascade.reads_chunks(SecurityCategory::Injection));
    host.l1_cuts_before_wolf().unwrap();
    let mut request = parse(model);
    request.l1_cuts_before_wolf().unwrap();
    let l1_model = |gates: &ScanGateMatrix| {
        let cascade = &gates.cascade;
        assert!(cascade.reads_chunks(SecurityCategory::Injection));
        cascade.l1_model(SecurityCategory::Injection).unwrap() as *const _
    };
    assert_eq!(l1_model(&host), l1_model(&request));
    // Cuts the cascade names stay.
    let mut own =
        parse(serde_json::json!({"builtin": "instruction_injection", "cuts": "calibrated"}));
    own.l1_cuts_before_wolf().unwrap();
    assert!(!own.cascade.reads_chunks(SecurityCategory::Injection));
    // Without an L1 model nothing changes.
    let mut none = ScanGateMatrix::default();
    none.l1_cuts_before_wolf().unwrap();
    assert_eq!(
        none.cascade.config(),
        &crate::cascade::CascadeConfig::default()
    );
}

#[test]
fn l3_pipeline_policy_prefers_the_model_override_over_the_category_override() {
    let mut policy = L3SchedulerPolicy::default();
    for (key, clustering) in [
        ("injection", L3ClusteringStrategy::Representative),
        ("model-a", L3ClusteringStrategy::VerifyRepresentative),
    ] {
        policy.pipelines.insert(
            key.to_string(),
            L3PipelinePolicy {
                clustering: Some(clustering),
                ..L3PipelinePolicy::default()
            },
        );
    }

    assert_eq!(
        policy.pipeline_policy("injection", "model-a").clustering,
        L3ClusteringStrategy::VerifyRepresentative
    );
    assert_eq!(
        policy.pipeline_policy("injection", "model-b").clustering,
        L3ClusteringStrategy::Representative
    );
}

#[test]
fn a_pipeline_is_decided_after_the_pipelines_its_gates_read() {
    let order = |gates: Value, pipelines: &[&str]| {
        LayerExecution::with_gates(SecurityLevel::L3, self::gates(gates).unwrap())
            .decision_order(pipelines)
    };
    let pipelines = ["jailbreak", "toxic_language", "injection"];
    // No gates: the pipelines keep their order.
    assert_eq!(order(serde_json::json!({}), &pipelines), [0, 1, 2]);
    // Jailbreak's L3 gate reads injection: injection goes before it, the
    // others keep their order.
    let reads_injection = serde_json::json!({"conditional": [{
        "level": "l3", "pipeline": "jailbreak",
        "when": {"result": {"pipeline": "injection", "classes": ["attack"]}}
    }]});
    assert_eq!(order(reads_injection, &pipelines), [1, 2, 0]);
    // An L2 gate reads too; a chain orders every link.
    let chain = serde_json::json!({"conditional": [
        {"level": "l2", "pipeline": "jailbreak",
         "when": {"result": {"pipeline": "toxic_language", "classes": ["toxic"]}}},
        {"level": "l3", "pipeline": "toxic_language",
         "when": {"result": {"pipeline": "injection", "classes": ["attack"]}}}
    ]});
    assert_eq!(order(chain, &pipelines), [2, 1, 0]);
    // A pipeline a cancel gate reads goes first among the ready ones.
    let cancel = serde_json::json!({"conditional": [{
        "level": "l3", "action": "cancel_l3",
        "when": {"result": {"pipeline": "injection", "classes": ["attack"]}}
    }]});
    assert_eq!(order(cancel, &pipelines), [2, 0, 1]);
    // Gates that read each other keep the order of their pipelines.
    let cycle = serde_json::json!({"conditional": [
        {"level": "l3", "pipeline": "jailbreak",
         "when": {"result": {"pipeline": "injection", "classes": ["attack"]}}},
        {"level": "l3", "pipeline": "injection",
         "when": {"result": {"pipeline": "jailbreak", "classes": ["attack"]}}}
    ]});
    assert_eq!(order(cycle, &["jailbreak", "injection"]), [0, 1]);
}

#[test]
fn gate_and_l3_policy_pipelines_are_read_as_canonical_category_names() {
    let gates = gates(serde_json::json!({
        "conditional": [{
            "level": "l3",
            "pipeline": "dynamic_pii",
            "when": {"not": {"result": {"pipeline": "Shell-Command", "classes": ["risky"]}}}
        }],
        "l3_policy": {
            "priority": ["dynamic_pii", "model-a"],
            "ttl_ms": {"dynamic_pii": 10, "model-a": 20},
            "estimated_cost_ms": {"tool-call": 30},
            "pipelines": {"dynamic_pii": {"clustering": "representative"}}
        }
    }))
    .unwrap();
    // Hosts name a pipeline by its category's `as_str`: the gate holds for it.
    let dynamic_pii = SecurityCategory::DynamicPii.as_str();
    let shell = GateResult {
        pipeline: SecurityCategory::ShellCommand.as_str().into(),
        class_name: "risky".into(),
        confidence: 0.9,
        level: SecurityLevel::L1,
    };
    let none = Value::Null;
    assert!(pipeline_allowed(
        &gates.conditional,
        SecurityLevel::L3,
        dynamic_pii,
        &none,
        &[]
    ));
    assert!(!pipeline_allowed(
        &gates.conditional,
        SecurityLevel::L3,
        dynamic_pii,
        &none,
        &[shell]
    ));
    let policy = &gates.l3_policy;
    assert_eq!(policy.priority, [dynamic_pii, "model-a"]);
    // Model names stay as written.
    assert_eq!(
        policy.ttl_ms,
        HashMap::from([(dynamic_pii.into(), 10), ("model-a".into(), 20)])
    );
    assert_eq!(policy.estimated_cost_ms["tool_call"], 30);
    assert_eq!(
        policy.pipeline_policy(dynamic_pii, "m").clustering,
        L3ClusteringStrategy::Representative
    );
    // Two names of one category are refused instead of one winning by chance.
    let twice = self::gates(serde_json::json!({
        "l3_policy": {"ttl_ms": {"dynamic_pii": 10, "dynamic-pii": 20}}
    }))
    .unwrap_err();
    assert!(twice.contains("l3_policy.ttl_ms names the pipeline dynamic-pii twice"));
}

/// An API key's gate keys are a ceiling on a request's: what the key turns
/// off stays off, what it turns on or leaves unset is the request's choice,
/// and the request can still turn more off.
#[test]
fn limit_gate_keys_keeps_off_what_the_ceiling_turns_off() {
    let object = |value: Value| value.as_object().unwrap().clone();
    let ceiling = object(serde_json::json!({
        "l2": true,
        "l3": false,
        "rules": {"pii_email": false, "dlp_mcp_policy": true},
        "models": {"native:pii": false},
        "pii_mode": "recall"
    }));
    let mut keys = object(serde_json::json!({
        "l1": false,
        "l3": true,
        "rules": {"pii_email": true, "pii_phone": false}
    }));
    limit_gate_keys(&mut keys, &ceiling);
    assert_eq!(
        Value::Object(keys),
        serde_json::json!({
            "l1": false,
            "l3": false,
            "rules": {"pii_email": false, "pii_phone": false},
            "models": {"native:pii": false}
        })
    );
    let mut unlimited = object(serde_json::json!({"l2": false}));
    limit_gate_keys(&mut unlimited, &serde_json::Map::new());
    assert_eq!(Value::Object(unlimited), serde_json::json!({"l2": false}));
}

/// The gates of the L1 routing tests: injection's L1 model runs on every
/// kind but terminal output, at its own cuts but on code; on code from the
/// tenant `a` its detect cut moves again.
fn l1_routing_gates() -> LayerExecution {
    LayerExecution::with_gates(
        SecurityLevel::L3,
        gates(serde_json::json!({
            "conditional": [
                {"level": "l1", "pipeline": "injection",
                 "when": {"not": {"text_kind": ["terminal"]}}},
                {"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code", "web"]},
                 "action": {"profile": {"detect_threshold": 3.0, "clear_threshold": -2.0}}},
                {"level": "l1", "pipeline": "injection",
                 "when": {"all": [{"text_kind": ["code"]},
                                  {"metadata": {"path": "tenant", "equals": "a"}}]},
                 "action": {"profile": {"detect_threshold": 5.0}}},
            ],
        }))
        .unwrap(),
    )
}

#[test]
fn l1_gates_route_the_l1_model_by_text_kind() {
    let execution = l1_routing_gates();
    let module = SecurityCategory::Injection;
    let kind = |kind| vec![text_kind_result(kind, 0.9)];
    let route =
        |metadata: Value, results: &[GateResult]| execution.l1_route(module, &metadata, results);
    // Terminal output: the model does not run.
    let terminal = route(Value::Null, &kind(TextKind::Terminal));
    assert!(!terminal.l1_model);
    assert!(terminal.profile.is_none());
    // Code: the profile's cuts; the tenant's gate comes later and wins its cut.
    assert_eq!(
        route(Value::Null, &kind(TextKind::Code)),
        L1Route {
            l1_model: true,
            profile: L1Profile {
                detect_threshold: Some(3.0),
                clear_threshold: Some(-2.0),
                module: None,
            },
        }
    );
    assert_eq!(
        route(serde_json::json!({"tenant": "a"}), &kind(TextKind::Code)).profile,
        L1Profile {
            detect_threshold: Some(5.0),
            clear_threshold: Some(-2.0),
            module: None,
        }
    );
    // General text, and no text kind at all (routing off): as without gates.
    assert!(route(Value::Null, &kind(TextKind::General)).is_default());
    assert!(route(Value::Null, &[]).is_default());
    // Without a text kind a gate that reads it does nothing, not even stop
    // the model; a metadata gate still holds.
    let only_code = LayerExecution::with_gates(
        SecurityLevel::L3,
        gates(serde_json::json!({"conditional": [
            {"level": "l1", "pipeline": "injection", "when": {"text_kind": ["code"]}},
            {"level": "l1", "pipeline": "jailbreak",
             "when": {"metadata": {"path": "tenant", "equals": "a"}}},
        ]}))
        .unwrap(),
    );
    assert!(only_code.l1_route(module, &Value::Null, &[]).l1_model);
    assert!(
        !only_code
            .l1_route(module, &Value::Null, &kind(TextKind::Web))
            .l1_model
    );
    assert!(
        !only_code
            .l1_route(SecurityCategory::Jailbreak, &Value::Null, &[])
            .l1_model
    );
    // Other modules are not gated.
    assert!(execution
        .l1_route(
            SecurityCategory::Jailbreak,
            &Value::Null,
            &kind(TextKind::Terminal)
        )
        .is_default());
    // The `models` gate switches one module's L1 model off.
    let off = LayerExecution::with_gates(
        SecurityLevel::L3,
        gates(serde_json::json!({"models": {"l1_model:jailbreak": false}})).unwrap(),
    );
    assert!(off.gates().routes_l1(&[SecurityCategory::Jailbreak]));
    assert!(!off.gates().routes_l1(&[SecurityCategory::Pii]));
    assert!(
        !off.l1_route(SecurityCategory::Jailbreak, &Value::Null, &[])
            .l1_model
    );
    assert!(off.l1_route(module, &Value::Null, &[]).is_default());
    assert!(!LayerExecution::default().gates().routes_l1(&[module]));
    assert!(execution.gates().routes_l1(&[module]));
    // A gate of one pipeline routes no other one.
    assert!(!only_code.gates().routes_l1(&[SecurityCategory::Pii]));
}

#[test]
fn l1_profile_modules_must_exist_for_their_text_kind_and_the_key_can_drop_them() {
    let file =
        crate::detectors::text::l1_model::test_model::injection_module("gates", "terminal", 7.0);
    let dir = file.path.parent().unwrap().to_path_buf();
    let cascade = serde_json::json!({"modules": {"injection": {"l1_model": {
        "builtin": "instruction_injection", "modules": {"terminal": file},
    }}}});
    let gate = |when: Value, module: &str| {
        serde_json::json!({"cascade": cascade, "conditional": [{
            "level": "l1", "pipeline": "injection", "when": when,
            "action": {"profile": {"module": module}},
        }]})
    };
    let terminal = serde_json::json!({"text_kind": ["terminal"]});
    let read = gates(gate(terminal.clone(), "terminal")).unwrap();
    assert_eq!(
        serde_json::to_value(&read).unwrap()["conditional"][0]["action"],
        serde_json::json!({"profile": {"module": "terminal"}})
    );
    // An `all` that needs the kind holds only for it too.
    let tenant = serde_json::json!({"metadata": {"path": "tenant", "exists": true}});
    assert!(gates(gate(
        serde_json::json!({"all": [terminal, tenant]}),
        "terminal"
    ))
    .is_ok());
    // Refused: a module the model lacks, and a `when` that can hold for
    // another kind than the module's.
    for (when, module) in [
        (terminal.clone(), "code"),
        (serde_json::json!({"text_kind": ["code"]}), "terminal"),
        (
            serde_json::json!({"text_kind": ["terminal", "code"]}),
            "terminal",
        ),
        (serde_json::json!({"any": [terminal, tenant]}), "terminal"),
        (
            serde_json::json!({"not": {"text_kind": ["code"]}}),
            "terminal",
        ),
        (tenant.clone(), "terminal"),
    ] {
        assert!(
            gates(gate(when.clone(), module)).is_err(),
            "{when} {module}"
        );
    }
    // `set_conditional` checks the same.
    let mut set = gates(serde_json::json!({"cascade": cascade})).unwrap();
    let wrong = read.conditional.iter().cloned().map(|mut gate| {
        gate.when = GateExpression::TextKind(vec![TextKind::Code]);
        gate
    });
    assert!(set.set_conditional(wrong.collect()).is_err());
    set.set_conditional(read.conditional.clone()).unwrap();
    // The route names the module for terminal text only, and not at all
    // without a text kind (routing off) or where the key drops modules.
    let module = SecurityCategory::Injection;
    let route = |gates: ScanGateMatrix, kind: Option<TextKind>| {
        let results: Vec<_> = kind
            .map(|kind| text_kind_result(kind, 0.9))
            .into_iter()
            .collect();
        LayerExecution::with_gates(SecurityLevel::L3, gates).l1_route(
            module,
            &Value::Null,
            &results,
        )
    };
    assert_eq!(
        route(read.clone(), Some(TextKind::Terminal))
            .profile
            .module
            .as_deref(),
        Some("terminal")
    );
    assert!(route(read.clone(), Some(TextKind::Code)).is_default());
    assert!(route(read.clone(), None).is_default());
    let dropped = read.clone().with_model("l1_module:injection", false);
    assert!(!dropped.allows_l1_module(module));
    assert!(dropped.allows_l1_module(SecurityCategory::Jailbreak));
    assert!(route(dropped, Some(TextKind::Terminal)).is_default());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn with_routing_the_default_gate_picks_the_builtin_module_of_the_kind() {
    use crate::detectors::text::{l1_model::tests::with_builtin_line_module, L1Cuts};
    let module = SecurityCategory::Injection;
    let model = std::sync::Arc::new(with_builtin_line_module(L1Cuts::Fast));
    let with_gates = |value: Value| {
        let mut gates = gates(value).unwrap();
        gates.cascade.set_l1_model(module, model.clone());
        LayerExecution::with_gates(SecurityLevel::L3, gates)
    };
    let route = |execution: &LayerExecution, kind: Option<TextKind>| {
        let results: Vec<_> = kind
            .map(|kind| text_kind_result(kind, 0.9))
            .into_iter()
            .collect();
        execution.l1_route(module, &Value::Null, &results)
    };
    let plain = with_gates(serde_json::json!({}));
    let terminal = route(&plain, Some(TextKind::Terminal));
    assert!(terminal.l1_model);
    assert_eq!(terminal.profile.module.as_deref(), Some("terminal"));
    // Routing off (no text kind) and kinds without a built-in module: as before.
    assert!(route(&plain, None).is_default());
    assert!(route(&plain, Some(TextKind::Code)).is_default());
    assert!(route(&plain, Some(TextKind::General)).is_default());
    // Profile gates apply over the default; the key's `l1_module` off drops it.
    let cut = with_gates(serde_json::json!({"conditional": [
        {"level": "l1", "pipeline": "injection", "when": {"text_kind": ["terminal"]},
         "action": {"profile": {"clear_threshold": -3.0}}},
    ]}));
    assert_eq!(
        route(&cut, Some(TextKind::Terminal)).profile,
        L1Profile {
            clear_threshold: Some(-3.0),
            module: Some("terminal".into()),
            ..L1Profile::NONE
        }
    );
    let dropped = with_gates(serde_json::json!({"models": {"l1_module:injection": false}}));
    assert!(route(&dropped, Some(TextKind::Terminal)).is_default());
}

#[test]
fn an_l1_profile_sets_only_its_cuts() {
    let model = L1Thresholds {
        detect_threshold: 4.0,
        clear_threshold: Some(-1.0),
    };
    let detect = L1Profile {
        detect_threshold: Some(2.0),
        clear_threshold: None,
        module: None,
    };
    assert_eq!(
        detect.apply(model),
        L1Thresholds {
            detect_threshold: 2.0,
            clear_threshold: Some(-1.0),
        }
    );
    // A model that never clears clears at the profile's clear cut.
    let clear = L1Profile {
        detect_threshold: None,
        clear_threshold: Some(-3.0),
        module: None,
    };
    let never_clears = L1Thresholds {
        clear_threshold: None,
        ..model
    };
    assert_eq!(clear.apply(never_clears).clear_threshold, Some(-3.0));
    assert_eq!(L1Profile::NONE.apply(model), model);
}

#[test]
fn text_kind_gates_read_and_write_back() {
    let written = serde_json::json!({"conditional": [
        {"level": "L1", "pipeline": "injection", "when": {"text_kind": ["terminal", "documents"]},
         "action": {"profile": {"detect_threshold": 1.5}}},
        {"level": "L3", "pipeline": "injection", "when": {"text_kind": ["general"]}},
    ]});
    let read = gates(written.clone()).unwrap();
    assert_eq!(
        read.conditional[0].action,
        GateAction::Profile(L1Profile {
            detect_threshold: Some(1.5),
            clear_threshold: None,
            module: None,
        })
    );
    let back = gates(serde_json::to_value(&read).unwrap()).unwrap();
    assert_eq!(back.conditional, read.conditional);
    assert_eq!(
        serde_json::to_value(&read).unwrap()["conditional"][0]["action"],
        written["conditional"][0]["action"]
    );
    // An L3 gate on the text kind reads the same gate result.
    let execution = LayerExecution::with_gates(SecurityLevel::L3, read);
    let general = [text_kind_result(TextKind::General, 0.4)];
    assert!(execution.allows_pipeline(SecurityLevel::L3, "injection", &Value::Null, &general));
    assert!(!execution.allows_pipeline(SecurityLevel::L3, "injection", &Value::Null, &[]));
    assert!(gate_reads(
        &execution.gates().conditional,
        SecurityLevel::L3,
        "injection",
        TEXT_KIND_PIPELINE
    ));
}
