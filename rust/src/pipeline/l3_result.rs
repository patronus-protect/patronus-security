// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::HashMap;

use crate::{EvaluationResult, LayerResult, ScanExecution, SecurityScanResult};

/// The class of a result that waits for its first answer, from L3 (dynamic
/// PII, a category whose L2 is switched off). It never reaches a final result:
/// see [`settle_unanswered`].
pub(crate) const PENDING_CLASS: &str = "pending";

/// Make a result that still waits for its first answer final: its L3 will not
/// answer (an early exit or a gate skipped it, or it timed out or failed), so
/// it reports Core's [`patronus_ark_core::SKIPPED_CLASS`] at confidence `0.0`
/// instead of [`PENDING_CLASS`]; its layers say why. A result with an
/// earlier answer keeps it.
pub(crate) fn settle_unanswered(result: &mut SecurityScanResult) {
    if result.class_name == PENDING_CLASS {
        result.class_name = patronus_ark_core::SKIPPED_CLASS.to_string();
        result.confidence = 0.0;
    }
}

fn mark_decision_degraded(result: &mut SecurityScanResult, reason: &str) {
    if let Some(decision) = &mut result.native.decision {
        decision.final_result.class_name = result.native.class_name.clone();
        decision.final_result.confidence = result.native.confidence;
        decision.terminality.completion = "degraded".to_string();
        decision.terminality.degraded = true;
        decision.terminality.degradation_reason = Some(reason.to_string());
    }
}

pub fn l3_pending_layer(result: &EvaluationResult, execution: &ScanExecution) -> LayerResult {
    #[allow(deprecated)]
    let batch_mode = execution.onnx_batch_mode().as_str();
    LayerResult {
        level: "L3".to_string(),
        layer_type: "l3_pending".to_string(),
        class_name: result.class_name.clone(),
        confidence: 0.0,
        matched: false,
        duration_ms: 0.0,
        thresholds: HashMap::new(),
        details: HashMap::from([
            ("queued".to_string(), serde_json::json!(true)),
            (
                "fallback_level".to_string(),
                serde_json::json!(result.level.clone()),
            ),
            (
                "fallback_class".to_string(),
                serde_json::json!(result.class_name.clone()),
            ),
            (
                "fallback_confidence".to_string(),
                serde_json::json!(result.confidence),
            ),
            ("batch_mode".to_string(), serde_json::json!(batch_mode)),
            (
                "backend".to_string(),
                serde_json::json!(execution.backend().as_str()),
            ),
        ]),
    }
}

pub fn has_l3_pending(result: &SecurityScanResult) -> bool {
    result
        .layers
        .iter()
        .any(|layer| layer.level == "L3" && layer.layer_type == "l3_pending")
}

/// Whether `class_name` is a benign answer (`safe` or `benign`).
pub(crate) fn is_benign_class(class_name: &str) -> bool {
    matches!(class_name, "safe" | "benign")
}

/// Whether a layer's answer of `class_name` detects: neither benign nor `error` (a layer that
/// failed answered nothing, so it never detects).
pub(crate) fn is_detection_class(class_name: &str) -> bool {
    !is_benign_class(class_name) && class_name != "error"
}

/// The `degraded_reason` of an L3 job that timed out.
pub const L3_TIMEOUT: &str = "l3_timeout";
/// The `degraded_reason` of an L3 job that failed.
pub const L3_ERROR: &str = "l3_error";

/// The result of an L3 job that did not answer, for `reason` ([`L3_TIMEOUT`],
/// [`L3_ERROR`]): its `fallback`, where the last
/// layer that ran answers at its own cuts (an L2 answer's decision at `point`
/// restored), final and marked degraded. That layer's `matched` follows its
/// class and its details carry `degraded_reason`; the decision envelope's
/// terminality says `degraded`; the pending L3 layer becomes `l3_skipped`;
/// `layer` (the timeout's or the error's, [`timeout_layer`], [`error_layer`])
/// is appended.
pub fn degraded_result(
    fallback: SecurityScanResult,
    point: crate::NtdbOperatingPoint,
    reason: &str,
    layer: Option<LayerResult>,
) -> SecurityScanResult {
    let mut result = crate::pipeline::security::restore_l2_decision(fallback, point);
    let level = result.native.level.clone();
    for layer in &mut result.native.layers {
        if layer.layer_type == "l3_pending" {
            layer.layer_type = "l3_skipped".to_string();
            layer.class_name = "skipped".to_string();
            layer
                .details
                .insert("skip_reason".to_string(), serde_json::json!(reason));
        } else if layer.level == level {
            layer.matched = !is_benign_class(&layer.class_name);
            layer
                .details
                .insert("degraded".to_string(), serde_json::json!(true));
            layer
                .details
                .insert("degraded_reason".to_string(), serde_json::json!(reason));
        }
    }
    mark_decision_degraded(&mut result, reason);
    result.layers.extend(layer);
    result.duration_ms = result.layers.iter().map(|layer| layer.duration_ms).sum();
    result
}

/// The layer [`degraded_result`] appends for an L3 job that timed out after
/// `queued_ms` with budget `ttl_ms`.
pub fn timeout_layer(queued_ms: f64, ttl_ms: u64) -> LayerResult {
    degraded_layer(
        "degraded_timeout",
        "timeout",
        [
            (
                "fallback_due_to_timeout".to_string(),
                serde_json::json!(true),
            ),
            ("queued_ms".to_string(), serde_json::json!(queued_ms)),
            ("ttl_ms".to_string(), serde_json::json!(ttl_ms)),
        ],
    )
}

/// The layer [`degraded_result`] appends for an L3 job that failed with
/// `error` after `queued_ms` with budget `ttl_ms`.
pub fn error_layer(queued_ms: f64, ttl_ms: u64, error: String) -> LayerResult {
    degraded_layer(
        "degraded_error",
        "error",
        [
            ("fallback_due_to_error".to_string(), serde_json::json!(true)),
            ("error".to_string(), serde_json::json!(error)),
            ("queued_ms".to_string(), serde_json::json!(queued_ms)),
            ("ttl_ms".to_string(), serde_json::json!(ttl_ms)),
        ],
    )
}

fn degraded_layer(
    layer_type: &str,
    class_name: &str,
    details: impl IntoIterator<Item = (String, serde_json::Value)>,
) -> LayerResult {
    let mut details = details.into_iter().collect::<HashMap<_, _>>();
    details.insert("degraded".to_string(), serde_json::json!(true));
    LayerResult {
        level: "L3".to_string(),
        layer_type: layer_type.to_string(),
        class_name: class_name.to_string(),
        confidence: 0.0,
        matched: false,
        duration_ms: 0.0,
        thresholds: HashMap::new(),
        details,
    }
}

pub fn l3_metadata_layer(
    class_name: &str,
    model: &str,
    confidence: f64,
    duration_ms: f64,
) -> LayerResult {
    LayerResult {
        level: "L3".to_string(),
        layer_type: "onnx".to_string(),
        class_name: class_name.to_string(),
        confidence,
        matched: true,
        duration_ms,
        thresholds: HashMap::new(),
        details: HashMap::from([("model".to_string(), serde_json::json!(model))]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DecisionCandidate, DecisionEnvelope, DecisionProvenance, DecisionRecommendation,
        DecisionResult, DecisionTerminality,
    };

    #[test]
    fn degraded_timeout_marks_decision_terminality_degraded() {
        let result = SecurityScanResult {
            native: patronus_ark_core::NativeResult {
                category: "threat".to_string(),
                class_name: "benign".to_string(),
                confidence: 0.8,
                level: "L2".to_string(),
                model: "unified-v3-threat".to_string(),
                duration_ms: 1.0,
                layers: vec![LayerResult {
                    level: "L2".to_string(),
                    layer_type: "ntdb_l2".to_string(),
                    class_name: "benign".to_string(),
                    confidence: 0.8,
                    matched: true,
                    duration_ms: 1.0,
                    thresholds: HashMap::new(),
                    details: HashMap::new(),
                }],
                evidence_spans: Vec::new(),
                label_scores: Vec::new(),
                decision: Some(DecisionEnvelope {
                    schema_version: "ark.decision.v1".to_string(),
                    final_result: DecisionResult {
                        class_name: "benign".to_string(),
                        confidence: 0.8,
                        source: "l2".to_string(),
                    },
                    decision_candidate: Some(DecisionCandidate {
                        source: "l2".to_string(),
                        class_name: "instruction_override".to_string(),
                        confidence: 0.9,
                        acceptance_threshold: 0.86471,
                        accepted: true,
                        evidence: None,
                        chunk_evidence: None,
                    }),
                    recommendation: DecisionRecommendation {
                        accepted: true,
                        final_arbitration: "l2".to_string(),
                        operating_point: "best_f1".to_string(),
                        acceptance_threshold: Some(0.86471),
                    },
                    candidates: Vec::new(),
                    terminality: DecisionTerminality {
                        completion: "complete".to_string(),
                        degraded: false,
                        degradation_reason: None,
                    },
                    provenance: DecisionProvenance {
                        ark_version: "test".to_string(),
                        schema_version: "ark.decision.v1".to_string(),
                        model: "unified-v3-threat".to_string(),
                    },
                }),
            },
            internal_l2_chunk_outputs: Vec::new(),
            module_decision: None,
            routing: None,
        };

        let degraded = degraded_result(
            result,
            crate::NtdbOperatingPoint::default(),
            L3_TIMEOUT,
            Some(timeout_layer(100.0, 50)),
        );
        // The last layer that ran answers at its own cuts: no scaled score.
        assert_eq!(
            (degraded.class_name.as_str(), degraded.confidence),
            ("benign", 0.8)
        );
        // Its layer says why, once, and matches as its class says.
        let l2 = &degraded.layers[0];
        assert!(!l2.matched);
        assert_eq!(l2.details["degraded_reason"], "l3_timeout");
        assert_eq!(degraded.layers[1].layer_type, "degraded_timeout");
        let terminality = &degraded.native.decision.unwrap().terminality;

        assert_eq!(terminality.completion, "degraded");
        assert!(terminality.degraded);
        assert_eq!(
            terminality.degradation_reason.as_deref(),
            Some("l3_timeout")
        );
    }
}
