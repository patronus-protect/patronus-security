// SPDX-License-Identifier: AGPL-3.0-only
//! NTDB L2 model configuration and result mapping for the gateway.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::{
    ml::ntdb_executor::{
        manifest::{parse_package_manifest, PackageManifest},
        L2ChunkOutput, NtdbDecision, NtdbPackageSpec,
    },
    pipeline::decision_thresholds::{arbitrate_l2, NtdbThresholds},
    pipeline::l3_pending_layer,
    EvaluationResult, LabelScore, LayerResult, ScanExecution, SecurityCategory, SecurityLevel,
    SecurityScanResult,
};

use super::scan_result;
use crate::assets::specs;
use patronus_ark_core::model_assets::ModelSpec;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NtdbL2ModelConfig {
    pub category: SecurityCategory,
    pub model_id: &'static str,
    pub public_model: &'static str,
    /// The pinned NTDB package; Core resolves its directory and environment override.
    pub package: ModelSpec,
    pub has_l3: bool,
}

pub fn ntdb_l2_model_configs_for_category(
    execution: &ScanExecution,
    category: SecurityCategory,
) -> Vec<NtdbL2ModelConfig> {
    if !execution.allows_level(SecurityLevel::L2) {
        return Vec::new();
    }

    classifier_model_configs_for_category(execution, category)
}

/// Classifier identities are independent of whether the L2 stage is enabled.
pub(super) fn classifier_model_configs_for_category(
    execution: &ScanExecution,
    category: SecurityCategory,
) -> Vec<NtdbL2ModelConfig> {
    match category {
        SecurityCategory::Injection => {
            if execution.gates().allows_model("injection")
                && execution.gates().allows_model(specs::WOLF_PIPELINE_MODEL)
            {
                vec![NtdbL2ModelConfig {
                    category,
                    model_id: "injection",
                    public_model: specs::WOLF_PIPELINE_MODEL,
                    // Lion keeps the injection package its promotion was tuned on.
                    package: match execution.l3_strategy() {
                        crate::L3Strategy::Dedicated => specs::NTDB_INJECTION.spec,
                        crate::L3Strategy::Multi => specs::NTDB_INJECTION_LION.spec,
                    },
                    has_l3: true,
                }]
            } else {
                Vec::new()
            }
        }
        // With routing on, Orca Sonar Commander's topics answer
        // `sensitive_document` on L1, as in Ark Core: the old classifier
        // (deprecated, [`OLD_SENSITIVE_DOCUMENT`]) does not run.
        SecurityCategory::SensitiveDocument => {
            if !execution.routing().enabled
                && execution.gates().allows_model("sensitive_document")
                && execution
                    .gates()
                    .allows_model("orca-sonar-document-classifier")
            {
                vec![NtdbL2ModelConfig {
                    category,
                    model_id: "sensitive_document",
                    public_model: "orca-sonar-document-classifier",
                    package: specs::NTDB_SENSITIVE_DOCUMENT.spec,
                    has_l3: true,
                }]
            } else {
                Vec::new()
            }
        }
        SecurityCategory::Routing => model_config(
            execution,
            category,
            "unified-v3-routing",
            specs::NTDB_ROUTING.spec,
        ),
        // The unified threat head; its labels map onto the attack classes in
        // `patronus_ark_core::attack_classes`.
        SecurityCategory::UnsafeAction => {
            if execution.gates().allows_model("unified-v3-threat") {
                vec![NtdbL2ModelConfig {
                    category,
                    model_id: "threat",
                    public_model: "unified-v3-threat",
                    package: specs::NTDB_THREAT.spec,
                    has_l3: true,
                }]
            } else {
                Vec::new()
            }
        }
        SecurityCategory::Dlp
        | SecurityCategory::Pii
        | SecurityCategory::DynamicPii
        | SecurityCategory::ShellCommand
        | SecurityCategory::ToolCall
        | SecurityCategory::Jailbreak
        | SecurityCategory::PromptExtraction
        | SecurityCategory::ToolPoisoning
        | SecurityCategory::AgentConfigTampering
        | SecurityCategory::MemoryPoisoning
        | SecurityCategory::Exfiltration
        | SecurityCategory::ResourceExhaustion
        | SecurityCategory::HarmfulContent
        | SecurityCategory::ToxicLanguage => Vec::new(),
    }
}

/// The old `sensitive_document` classifier: deprecated, removed in 0.3.0.
pub(super) const OLD_SENSITIVE_DOCUMENT: &str =
    "the sensitive_document classifier orca-sonar-document-classifier and its NTDB package \
     sensitive_document_current";

/// Its replacement: Orca Sonar Commander's topics on L1, as in Ark Core.
pub(super) const SENSITIVE_DOCUMENT_REPLACEMENT: &str =
    "routing: {\"enabled\": true}, which takes sensitive_document from Orca Sonar Commander's topics";

fn model_config(
    execution: &ScanExecution,
    category: SecurityCategory,
    public_model: &'static str,
    package: ModelSpec,
) -> Vec<NtdbL2ModelConfig> {
    if !execution.gates().allows_model(category.as_str())
        || !execution.gates().allows_model(public_model)
    {
        return Vec::new();
    }
    vec![NtdbL2ModelConfig {
        category,
        model_id: category.as_str(),
        public_model,
        package,
        has_l3: true,
    }]
}

#[cfg(feature = "test-util")]
pub fn ntdb_l2_model_config_for_id(model_id: &str) -> Option<NtdbL2ModelConfig> {
    let execution = ScanExecution::new(SecurityLevel::L2);
    [
        SecurityCategory::Injection,
        SecurityCategory::SensitiveDocument,
        SecurityCategory::Routing,
        SecurityCategory::UnsafeAction,
    ]
    .into_iter()
    .flat_map(|category| ntdb_l2_model_configs_for_category(&execution, category))
    .find(|config| config.model_id == model_id)
}

#[cfg(feature = "test-util")]
pub fn ntdb_l2_enabled_for_category(execution: &ScanExecution, category: SecurityCategory) -> bool {
    !ntdb_l2_model_configs_for_category(execution, category).is_empty()
}

pub(super) fn ntdb_l2_cache_namespace(model_id: &str, aggregator_id: &str) -> String {
    format!("ntdb_l2:{model_id}:{aggregator_id}")
}

/// Whether the package in `package_dir` is a layered-exit package (`layered_exit_v2`); such a
/// package must be valid.
#[cfg(feature = "l3-early-exit")]
pub(super) fn layered_package(
    package_dir: &std::path::Path,
) -> Result<bool, Box<dyn std::error::Error>> {
    let path = package_dir.join(crate::assets::NTDB_PACKAGE_MANIFEST);
    let json = std::fs::read_to_string(&path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    Ok(crate::ml::layered::manifest::layered_manifest(&json)
        .map_err(|error| error as Box<dyn std::error::Error>)?
        .is_some())
}

pub(super) fn ntdb_l2_error_scan_result(
    config: NtdbL2ModelConfig,
    error: impl Into<String>,
) -> SecurityScanResult {
    let result = EvaluationResult {
        class_name: "error".to_string(),
        confidence: 0.0,
        level: "L2".to_string(),
    };
    let layer = LayerResult {
        level: result.level.clone(),
        layer_type: "ntdb_error".to_string(),
        class_name: result.class_name.clone(),
        confidence: result.confidence,
        matched: true,
        duration_ms: 0.0,
        thresholds: HashMap::new(),
        details: HashMap::from([
            (
                "ntdb_model_id".to_string(),
                serde_json::json!(config.model_id),
            ),
            ("error".to_string(), serde_json::json!(error.into())),
        ]),
    };
    scan_result(config.category, config.public_model, result, vec![layer])
}

/// Whether an L2 result waits for L3: L2 sends it there (`route_to_l3`), an L3 runs after
/// that L2 (`allow_l3`), and the request defers L3 and runs that level.
pub(super) fn l3_pending(allow_l3: bool, route_to_l3: bool, execution: &ScanExecution) -> bool {
    allow_l3 && route_to_l3 && execution.defer_l3() && execution.allows_level(SecurityLevel::L3)
}

pub(super) fn ntdb_l2_result_parts(
    decision: &NtdbDecision,
    execution: &ScanExecution,
    duration_ms: f64,
    allow_l3: bool,
    source_pipeline: &str,
) -> (EvaluationResult, Vec<LayerResult>) {
    let raw_result = EvaluationResult {
        class_name: decision.fallback_label.clone(),
        confidence: decision.fallback_confidence,
        level: "L2".to_string(),
    };
    let l3_pending = l3_pending(allow_l3, decision.route_to_l3, execution);
    let (result, final_arbitration) = patronus_ark_core::cascade::threshold_l2_result(
        &NtdbThresholds::new(execution.ntdb_operating_point()),
        source_pipeline,
        raw_result.clone(),
    );
    let mut thresholds = HashMap::new();
    if let Some(threshold) = decision.promote_threshold {
        thresholds.insert("promote".to_string(), threshold);
    }
    let mut l3_candidates = decision.l3_candidates.clone();
    for candidate in &mut l3_candidates {
        candidate.source_pipeline = source_pipeline.to_string();
    }
    let public_l2_chunk_outputs =
        public_l2_chunk_outputs(&decision.l2_chunk_outputs, source_pipeline);
    let mut details = HashMap::from([
        (
            "ntdb_model_id".to_string(),
            serde_json::json!(decision.model_id),
        ),
        (
            "aggregator_id".to_string(),
            serde_json::json!(decision.aggregator_id),
        ),
        ("task".to_string(), serde_json::json!(decision.task)),
        (
            "route_to_l3".to_string(),
            serde_json::json!(decision.route_to_l3),
        ),
        ("chunks".to_string(), serde_json::json!(decision.chunks)),
        (
            "chunk_promote_scores".to_string(),
            serde_json::json!(decision.chunk_promote_scores),
        ),
        (
            "l3_candidates".to_string(),
            serde_json::json!(l3_candidates),
        ),
        (
            "l2_chunk_outputs".to_string(),
            serde_json::json!(public_l2_chunk_outputs),
        ),
        (
            "class_scores".to_string(),
            serde_json::json!(decision.class_scores),
        ),
        (
            "class_logits".to_string(),
            serde_json::json!(decision.class_logits),
        ),
        (
            "final_arbitration".to_string(),
            serde_json::json!(final_arbitration.as_str()),
        ),
    ]);
    if let Some(score) = decision.promote_score {
        details.insert("promote_score".to_string(), serde_json::json!(score));
    }
    if let Some(threshold) = decision.promote_threshold {
        details.insert(
            "promote_threshold".to_string(),
            serde_json::json!(threshold),
        );
    }

    let mut layers = vec![LayerResult {
        level: result.level.clone(),
        layer_type: "ntdb_l2".to_string(),
        class_name: result.class_name.clone(),
        confidence: result.confidence,
        matched: true,
        duration_ms,
        thresholds,
        details,
    }];

    if l3_pending {
        layers.push(l3_pending_layer(&result, execution));
    }

    (result, layers)
}

pub fn ntdb_l2_scan_result(
    config: NtdbL2ModelConfig,
    decision: &NtdbDecision,
    execution: &ScanExecution,
    duration_ms: f64,
) -> SecurityScanResult {
    let source_pipeline = config.category.as_str();
    let allow_l3 = config.has_l3
        && (execution.l3_strategy() == crate::L3Strategy::Dedicated
            || execution
                .gates()
                .allows_model(crate::ml::unified_onnx::UNIFIED_MODEL));
    let (result, layers) =
        ntdb_l2_result_parts(decision, execution, duration_ms, allow_l3, source_pipeline);
    let mut scan = scan_result(config.category, config.public_model, result, layers);
    scan.internal_l2_chunk_outputs = l2_chunk_outputs_with_source(decision, source_pipeline);
    scan.label_scores = decision
        .labels
        .iter()
        .zip(decision.class_scores.iter())
        .filter(|(label, _)| label.as_str() != "promote")
        .map(|(label, confidence)| LabelScore {
            label: label.clone(),
            confidence: f64::from(confidence.clamp(0.0, 1.0)),
            matched: decision
                .fallback_label
                .split(',')
                .any(|active| active == label),
        })
        .collect();
    let has_l3_pending = crate::pipeline::has_l3_pending(&scan);
    scan = arbitrate_l2(source_pipeline, scan, execution.ntdb_operating_point());
    if has_l3_pending {
        scan.decision = None;
    }
    scan
}

/// The public face of a threat-model result. The unified threat head runs under the
/// `unsafe_action` pipeline; once its result is final, the predicted model label becomes
/// its attack class in `category` and `class_name` (an `exfiltration_attempt` prediction
/// is an `exfiltration` result). Layers and `label_scores` keep the raw model labels that
/// calibrated arbitration and L3 decided on. An L2 result whose L3 is still pending is not
/// final: it stays under `unsafe_action`, where the L3 answer replaces it.
pub(crate) fn publish_threat_model_result(result: &mut SecurityScanResult) {
    if result.category != SecurityCategory::UnsafeAction.as_str()
        || crate::pipeline::has_l3_pending(result)
    {
        return;
    }
    if let Some(class) = result
        .class_name
        .split(',')
        .find_map(patronus_ark_core::attack_classes::model_label_class)
    {
        result.category = class.category.as_str().to_string();
        result.class_name = result.category.clone();
    }
}

/// Restore the L2 decision of a result whose deferred L3 pass never ran.
///
/// `ntdb_l2_scan_result` withholds the decision while L3 is pending. When L3 is
/// skipped (conditional gate, request-wide early exit), the L2 arbitration is
/// the final one, so it is recomputed from the L2 evidence the result still
/// carries; the L2 layer of a layered-exit package detects where its class does.
/// Results with a decision, or without an NTDB L2 layer, are returned
/// unchanged otherwise, except that a result no layer answered yet (dynamic PII, a
/// category without L2) becomes final as `skipped`
/// ([`crate::pipeline::settle_unanswered`]).
pub fn restore_l2_decision(
    mut result: SecurityScanResult,
    point: crate::NtdbOperatingPoint,
) -> SecurityScanResult {
    crate::pipeline::settle_unanswered(&mut result);
    // Ark's L2 on a layered-exit package decides by exit 0's class; a failed exit 0 detects
    // nothing.
    for layer in result
        .layers
        .iter_mut()
        .filter(|layer| layer.layer_type == crate::ml::layered::LAYERED_L2_LAYER)
    {
        layer.matched = crate::pipeline::is_detection_class(&layer.class_name);
    }
    if result.decision.is_some() {
        return result;
    }
    if !result
        .layers
        .iter()
        .any(|layer| layer.layer_type == "ntdb_l2")
    {
        return result;
    }
    let pipeline = result.category.clone();
    arbitrate_l2(&pipeline, result, point)
}

fn l2_chunk_outputs_with_source(
    decision: &NtdbDecision,
    source_pipeline: &str,
) -> Vec<L2ChunkOutput> {
    let mut outputs = decision.l2_chunk_outputs.clone();
    for output in &mut outputs {
        output.source_pipeline = source_pipeline.to_string();
    }
    outputs
}

fn public_l2_chunk_outputs(outputs: &[L2ChunkOutput], source_pipeline: &str) -> Vec<L2ChunkOutput> {
    outputs
        .iter()
        .map(|output| L2ChunkOutput {
            span: output.span,
            class_name: output.class_name.clone(),
            confidence: output.confidence,
            promoted: output.promoted,
            promote_score: output.promote_score,
            promote_threshold: output.promote_threshold,
            source_pipeline: source_pipeline.to_string(),
            source_model: output.source_model.clone(),
            embedding: Vec::new(),
            embedding_space: String::new(),
            token_ids: Vec::new(),
            tokenizer_family: String::new(),
            class_probabilities: Vec::new(),
            joint_v3_decision: None,
        })
        .collect()
}

pub(super) fn validate_ntdb_l2_package(
    config: NtdbL2ModelConfig,
    package_dir: PathBuf,
) -> Result<(NtdbPackageSpec, PackageManifest), Box<dyn std::error::Error>> {
    let manifest_path = package_dir.join("manifest.json");
    if !manifest_path.exists() {
        return Err(format!(
            "missing NTDB L2 export for {}/{} at {}",
            config.category.as_str(),
            config.public_model,
            manifest_path.display()
        )
        .into());
    }
    let manifest = parse_package_manifest(&std::fs::read_to_string(&manifest_path)?)?;
    manifest.validate().map_err(|err| {
        format!(
            "invalid NTDB L2 export for {}/{}: {err}",
            config.category.as_str(),
            config.public_model
        )
    })?;
    Ok((NtdbPackageSpec::new(config.model_id, package_dir), manifest))
}

/// Ark's L2 result of a layered-exit package from exit 0's `output`
/// ([`crate::ml::layered::engine::LayeredL2`]) and the escalation it hands to L3. When the
/// result waits for L3 ([`l3_pending`]) it carries a pending L3 layer, and the escalation goes
/// to L3 beside it. Otherwise exit 0 decides alone, as Core's cascade ends an escalation no
/// layer answers: it detects where its document does.
#[cfg(feature = "l3-early-exit")]
pub(super) fn layered_l2_result(
    config: NtdbL2ModelConfig,
    output: patronus_ark_core::cascade::LayerOutput,
    execution: &ScanExecution,
) -> (
    SecurityScanResult,
    Option<patronus_ark_core::cascade::EscalationSignal>,
) {
    let patronus_ark_core::cascade::LayerOutput {
        result: mut layer,
        mut escalation,
    } = output;
    if !l3_pending(config.has_l3, escalation.is_some(), execution) {
        if let Some(signal) = escalation.take() {
            layer.matched = signal.detected_alone;
        }
    }
    let evaluation = EvaluationResult {
        class_name: layer.class_name.clone(),
        confidence: layer.confidence,
        level: SecurityLevel::L2.as_str().to_string(),
    };
    let mut layers = vec![layer];
    if escalation.is_some() {
        layers.push(l3_pending_layer(&evaluation, execution));
    }
    (
        scan_result(config.category, config.public_model, evaluation, layers),
        escalation,
    )
}

/// Ark's L2 result of a layered-exit package whose exit 0 failed with `error`: where L3 runs
/// after it, the result waits for L3 without an escalation, so Wolf answers alone (the
/// layered L2 layer names the error); otherwise the L2 failure.
#[cfg(feature = "l3-early-exit")]
pub(super) fn layered_l2_failure(
    config: NtdbL2ModelConfig,
    error: String,
    execution: &ScanExecution,
) -> SecurityScanResult {
    if !l3_pending(config.has_l3, true, execution) {
        return ntdb_l2_error_scan_result(config, error);
    }
    let evaluation = EvaluationResult {
        class_name: "error".to_string(),
        confidence: 0.0,
        level: SecurityLevel::L2.as_str().to_string(),
    };
    let layer = LayerResult {
        level: evaluation.level.clone(),
        layer_type: crate::ml::layered::LAYERED_L2_LAYER.to_string(),
        class_name: evaluation.class_name.clone(),
        confidence: 0.0,
        matched: false,
        duration_ms: 0.0,
        thresholds: HashMap::new(),
        details: HashMap::from([
            (
                "ntdb_model_id".to_string(),
                serde_json::json!(config.model_id),
            ),
            ("error".to_string(), serde_json::json!(error)),
        ]),
    };
    let pending = l3_pending_layer(&evaluation, execution);
    scan_result(
        config.category,
        config.public_model,
        evaluation,
        vec![layer, pending],
    )
}

#[cfg(feature = "l3-early-exit")]
impl super::SecurityGateway {
    /// Ark's L2 of the NTDB models whose package is a layered-exit package (`layered`, each
    /// with its exit 0): exit 0 on `text` ([`crate::ml::layered::engine::LayeredL2`]) at the
    /// package's point for the request's `ntdb_operating_point`, in batches of the request's
    /// Wolf batch size, under the request's `control`; with the escalations for L3. An exit 0
    /// that reads with L1's chunk tokenizer windows the L1 cut's `tokens` of the text.
    pub(super) fn layered_l2_results(
        &self,
        layered: &[(NtdbL2ModelConfig, &crate::ml::layered::engine::LayeredExit0)],
        text: &str,
        tokens: Option<(&[u32], &[std::ops::Range<usize>])>,
        execution: &ScanExecution,
        control: &patronus_ark_core::ScanControl,
    ) -> (Vec<SecurityScanResult>, super::L2Escalations) {
        use patronus_ark_core::cascade::LayerModel;
        let point = execution.ntdb_operating_point().as_str();
        let mut escalations = super::L2Escalations::new();
        let results = layered
            .iter()
            .map(|(config, exit_0)| {
                let mut model = crate::ml::layered::engine::LayeredL2 {
                    exit_0,
                    operating_point: point,
                    batch_size: execution.wolf().execution.batch_size,
                    model_id: config.model_id,
                    tokens: tokens.filter(|_| {
                        self.chunk_tokenizer
                            .get()
                            .is_some_and(|tokenizer| exit_0.reads_with(tokenizer))
                    }),
                };
                match model.infer(text, control) {
                    Ok(output) => {
                        let (result, escalation) = layered_l2_result(*config, output, execution);
                        if let Some(signal) = escalation {
                            escalations.insert(config.category, signal);
                        }
                        result
                    }
                    Err(error) => layered_l2_failure(*config, error.to_string(), execution),
                }
            })
            .collect();
        (results, escalations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ml::ntdb_executor::{ByteSpan, NtdbDecision},
        NtdbOperatingPoint,
    };

    #[cfg(feature = "l3-early-exit")]
    #[test]
    fn a_layered_package_is_told_by_its_contract_and_must_be_valid() {
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l3_early_exit");
        assert!(layered_package(&fixtures.join("package")).unwrap());
        let dir = std::env::temp_dir().join(format!("ark-layered-contract-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join(crate::assets::NTDB_PACKAGE_MANIFEST);
        std::fs::write(&manifest, r#"{"runtime_contract":"ntdb_l2_v4"}"#).unwrap();
        assert!(!layered_package(&dir).unwrap());
        std::fs::write(&manifest, r#"{"runtime_contract":"layered_exit_v1"}"#).unwrap();
        assert!(layered_package(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(layered_package(&dir).is_err());
    }

    /// With routing on, Orca's topics answer `sensitive_document`: the old
    /// classifier (L2 package and L3 model) has no config, and the other
    /// classifiers keep theirs.
    #[test]
    fn routing_turns_the_old_sensitive_document_classifier_off() {
        let execution = |enabled: bool| {
            ScanExecution::from_core(std::sync::Arc::new(patronus_ark_core::ScannerConfig {
                max_level: SecurityLevel::L3,
                routing: patronus_ark_core::detectors::orca::RoutingConfig {
                    enabled,
                    ..Default::default()
                },
                ..Default::default()
            }))
        };
        let models = |execution: &ScanExecution, category| {
            classifier_model_configs_for_category(execution, category)
                .into_iter()
                .map(|config| config.public_model)
                .collect::<Vec<_>>()
        };
        let (off, on) = (execution(false), execution(true));
        assert_eq!(
            models(&off, SecurityCategory::SensitiveDocument),
            ["orca-sonar-document-classifier"]
        );
        assert!(models(&on, SecurityCategory::SensitiveDocument).is_empty());
        assert!(
            ntdb_l2_model_configs_for_category(&on, SecurityCategory::SensitiveDocument).is_empty()
        );
        for category in [SecurityCategory::Injection, SecurityCategory::UnsafeAction] {
            assert_eq!(models(&on, category), models(&off, category));
        }
        assert!(OLD_SENSITIVE_DOCUMENT.contains("sensitive_document_current"));
        assert!(SENSITIVE_DOCUMENT_REPLACEMENT.contains("routing"));
    }

    #[test]
    fn injection_l2_package_follows_wolf_small_and_lion_keeps_v2_1() {
        // The dedicated Wolf L3 reads the injection package at Wolf Small's
        // pin; the unified Lion Warden keeps the v2.1 package, in its own
        // directory, so moving Wolf Small never moves Lion's L2.
        let wolf_small = patronus_ark_core::wolf::WolfModel::Small.spec();
        for (strategy, package, revision, dir) in [
            (
                crate::L3Strategy::Dedicated,
                specs::NTDB_INJECTION.spec,
                wolf_small.revision,
                "injection/l2_ntdb/injection_current",
            ),
            (
                crate::L3Strategy::Multi,
                specs::NTDB_INJECTION_LION.spec,
                "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07",
                "injection/l2_ntdb/injection_lion",
            ),
        ] {
            let mut execution = ScanExecution::new(SecurityLevel::L3);
            execution.set_l3_strategy(strategy);
            let configs =
                ntdb_l2_model_configs_for_category(&execution, SecurityCategory::Injection);
            let [config] = configs.as_slice() else {
                panic!("{strategy:?}: one injection L2 package expected, got {configs:?}");
            };
            assert_eq!(config.package, package, "{strategy:?}");
            assert_eq!(
                (config.package.repository, config.package.revision),
                (wolf_small.repository, revision),
                "{strategy:?}"
            );
            assert_eq!(config.package.cache_subdir, dir, "{strategy:?}");
        }
    }

    #[test]
    fn promoted_l2_fallback_still_obeys_decision_thresholds() {
        let decision = NtdbDecision {
            model_id: "threat".to_string(),
            aggregator_id: "test".to_string(),
            task: "multiclass".to_string(),
            labels: vec![
                "benign".to_string(),
                "instruction_override".to_string(),
                "promote".to_string(),
            ],
            fallback_label: "instruction_override".to_string(),
            fallback_confidence: 0.5640919208526611,
            route_to_l3: true,
            promote_score: Some(0.9),
            promote_threshold: Some(0.8),
            class_scores: vec![0.1, 0.5640919, 0.9],
            class_logits: Vec::new(),
            chunks: 1,
            chunk_promote_scores: vec![Some(0.9)],
            l3_candidate_spans: Vec::new(),
            l3_candidates: Vec::new(),
            l2_chunk_outputs: Vec::new(),
        };
        let mut execution = ScanExecution::new(SecurityLevel::L3);
        execution.set_defer_l3(true);
        execution.set_ntdb_operating_point(NtdbOperatingPoint::BestF1);

        let (result, layers) = ntdb_l2_result_parts(&decision, &execution, 1.0, true, "threat");

        assert_eq!(result.class_name, "benign");
        assert_eq!(result.confidence, 0.0);
        assert!(layers.iter().any(|layer| {
            layer.layer_type == "ntdb_l2"
                && layer.details.get("final_arbitration") == Some(&serde_json::json!("default"))
                && !layer.details.contains_key("arbitration_l2_raw_class_name")
                && !layer.details.contains_key("arbitration_l2_raw_confidence")
        }));
        assert!(layers.iter().any(|layer| {
            layer.level == "L3"
                && layer.layer_type == "l3_pending"
                && layer.details.get("fallback_class") == Some(&serde_json::json!("benign"))
        }));
    }

    #[test]
    fn l2_pending_result_has_no_authoritative_decision() {
        let decision = NtdbDecision {
            model_id: "threat".to_string(),
            aggregator_id: "test".to_string(),
            task: "multiclass".to_string(),
            labels: vec![
                "benign".to_string(),
                "instruction_override".to_string(),
                "promote".to_string(),
            ],
            fallback_label: "instruction_override".to_string(),
            fallback_confidence: 0.91,
            route_to_l3: true,
            promote_score: Some(0.9),
            promote_threshold: Some(0.8),
            class_scores: vec![0.1, 0.91, 0.9],
            class_logits: Vec::new(),
            chunks: 1,
            chunk_promote_scores: vec![Some(0.9)],
            l3_candidate_spans: Vec::new(),
            l3_candidates: Vec::new(),
            l2_chunk_outputs: Vec::new(),
        };
        let mut execution = ScanExecution::new(SecurityLevel::L3);
        execution.set_defer_l3(true);

        let result = ntdb_l2_scan_result(
            NtdbL2ModelConfig {
                category: SecurityCategory::UnsafeAction,
                model_id: "threat",
                public_model: "unified-v3-threat",
                package: specs::NTDB_THREAT.spec,
                has_l3: true,
            },
            &decision,
            &execution,
            1.0,
        );

        assert!(result
            .layers
            .iter()
            .any(|layer| layer.layer_type == "l3_pending"));
        assert!(result.decision.is_none());
    }

    #[test]
    fn threat_model_labels_are_published_as_their_attack_class() {
        let decision = |label: &str| NtdbDecision {
            model_id: "threat".to_string(),
            aggregator_id: "test".to_string(),
            task: "multiclass".to_string(),
            labels: vec!["benign".to_string(), "exfiltration_attempt".to_string()],
            fallback_label: label.to_string(),
            fallback_confidence: 0.99,
            route_to_l3: false,
            promote_score: None,
            promote_threshold: None,
            class_scores: if label == "benign" {
                vec![0.99, 0.01]
            } else {
                vec![0.01, 0.99]
            },
            class_logits: Vec::new(),
            chunks: 1,
            chunk_promote_scores: vec![None],
            l3_candidate_spans: Vec::new(),
            l3_candidates: Vec::new(),
            l2_chunk_outputs: Vec::new(),
        };
        let config = NtdbL2ModelConfig {
            category: SecurityCategory::UnsafeAction,
            model_id: "threat",
            public_model: "unified-v3-threat",
            package: specs::NTDB_THREAT.spec,
            has_l3: false,
        };
        let execution = ScanExecution::new(SecurityLevel::L2);

        let mut result =
            ntdb_l2_scan_result(config, &decision("exfiltration_attempt"), &execution, 1.0);
        // Arbitration runs on the raw model label under the model's pipeline.
        assert_eq!(result.category, "unsafe_action");
        assert_eq!(result.class_name, "exfiltration_attempt");
        publish_threat_model_result(&mut result);
        assert_eq!(result.category, "exfiltration");
        assert_eq!(result.class_name, "exfiltration");
        assert!(result
            .label_scores
            .iter()
            .any(|score| score.label == "exfiltration_attempt" && score.matched));

        let mut benign = ntdb_l2_scan_result(config, &decision("benign"), &execution, 1.0);
        publish_threat_model_result(&mut benign);
        assert_eq!(
            (benign.category.as_str(), benign.class_name.as_str()),
            ("unsafe_action", "benign")
        );

        // An L2 answer whose L3 is pending is not final: it stays under the
        // threat head's pipeline, where the L3 answer replaces it, instead of
        // joining the attack class's own results.
        let mut pending =
            ntdb_l2_scan_result(config, &decision("exfiltration_attempt"), &execution, 1.0);
        let class_name = pending.class_name.clone();
        pending.layers.push(LayerResult {
            level: "L3".to_string(),
            layer_type: "l3_pending".to_string(),
            class_name,
            confidence: 0.0,
            matched: false,
            duration_ms: 0.0,
            thresholds: HashMap::new(),
            details: HashMap::new(),
        });
        publish_threat_model_result(&mut pending);
        assert_eq!(
            (pending.category.as_str(), pending.class_name.as_str()),
            ("unsafe_action", "exfiltration_attempt")
        );

        // Same label names outside the threat head's pipeline stay untouched.
        let mut injection = benign.clone();
        injection.category = "injection".to_string();
        injection.class_name = "instruction_override".to_string();
        publish_threat_model_result(&mut injection);
        assert_eq!(injection.category, "injection");
        assert_eq!(injection.class_name, "instruction_override");
    }

    #[test]
    fn l2_embeddings_stay_internal_and_are_not_serialized_into_layer_details() {
        let decision = NtdbDecision {
            model_id: "threat".to_string(),
            aggregator_id: "test".to_string(),
            task: "multiclass".to_string(),
            labels: vec!["benign".to_string(), "attack".to_string()],
            fallback_label: "attack".to_string(),
            fallback_confidence: 0.9,
            route_to_l3: true,
            promote_score: Some(0.9),
            promote_threshold: Some(0.8),
            class_scores: vec![0.1, 0.9],
            class_logits: Vec::new(),
            chunks: 1,
            chunk_promote_scores: vec![Some(0.9)],
            l3_candidate_spans: Vec::new(),
            l3_candidates: Vec::new(),
            l2_chunk_outputs: vec![L2ChunkOutput {
                span: ByteSpan { start: 0, end: 10 },
                class_name: "attack".to_string(),
                confidence: 0.9,
                promoted: true,
                promote_score: Some(0.9),
                promote_threshold: Some(0.8),
                source_pipeline: String::new(),
                source_model: "threat".to_string(),
                embedding: vec![1.0, 2.0, 3.0],
                embedding_space: "minilm-test".to_string(),
                token_ids: Vec::new(),
                tokenizer_family: String::new(),
                class_probabilities: Vec::new(),
                joint_v3_decision: None,
            }],
        };

        let result = ntdb_l2_scan_result(
            NtdbL2ModelConfig {
                category: SecurityCategory::UnsafeAction,
                model_id: "threat",
                public_model: "unified-v3-threat",
                package: specs::NTDB_THREAT.spec,
                has_l3: true,
            },
            &decision,
            &ScanExecution::new(SecurityLevel::L3),
            1.0,
        );

        assert_eq!(
            result.internal_l2_chunk_outputs[0].embedding,
            vec![1.0, 2.0, 3.0]
        );
        assert_eq!(
            result.internal_l2_chunk_outputs[0].embedding_space,
            "minilm-test"
        );
        let layer = result
            .layers
            .iter()
            .find(|layer| layer.layer_type == "ntdb_l2")
            .unwrap();
        let public_outputs: Vec<L2ChunkOutput> =
            serde_json::from_value(layer.details["l2_chunk_outputs"].clone()).unwrap();
        assert!(public_outputs[0].embedding.is_empty());
        assert!(public_outputs[0].embedding_space.is_empty());
    }

    #[test]
    fn ntdb_l2_default_result_uses_decision_envelope_not_raw_detail_keys() {
        let decision = NtdbDecision {
            model_id: "threat".to_string(),
            aggregator_id: "test".to_string(),
            task: "multiclass".to_string(),
            labels: vec![
                "benign".to_string(),
                "instruction_override".to_string(),
                "promote".to_string(),
            ],
            fallback_label: "instruction_override".to_string(),
            fallback_confidence: 0.5640919208526611,
            route_to_l3: false,
            promote_score: Some(0.1),
            promote_threshold: Some(0.8),
            class_scores: vec![0.1, 0.5640919, 0.1],
            class_logits: Vec::new(),
            chunks: 1,
            chunk_promote_scores: vec![Some(0.1)],
            l3_candidate_spans: Vec::new(),
            l3_candidates: Vec::new(),
            l2_chunk_outputs: Vec::new(),
        };
        let execution = ScanExecution::new(SecurityLevel::L2);
        let result = ntdb_l2_scan_result(
            NtdbL2ModelConfig {
                category: SecurityCategory::UnsafeAction,
                model_id: "threat",
                public_model: "unified-v3-threat",
                package: specs::NTDB_THREAT.spec,
                has_l3: true,
            },
            &decision,
            &execution,
            1.0,
        );

        let envelope = result
            .decision
            .clone()
            .expect("NTDB L2 result should carry decision envelope");
        let candidate = envelope
            .decision_candidate
            .expect("default NTDB L2 result should carry rejected candidate");
        assert_eq!(candidate.source, "l2");
        assert_eq!(candidate.class_name, "instruction_override");
        assert_eq!(candidate.acceptance_threshold, 0.86471);
        assert!(!candidate.accepted);
        assert!(!result.layers[0]
            .details
            .contains_key("arbitration_l2_raw_class_name"));
        assert!(!result.layers[0]
            .details
            .contains_key("arbitration_l2_raw_confidence"));
    }
}
