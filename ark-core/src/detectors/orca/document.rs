// SPDX-License-Identifier: MIT OR Apache-2.0
//! `sensitive_document` from Orca's topics: which kind of document a text is
//! (`legal`, `hr`, `finance`, ...), in the result shape Ark's
//! `sensitive_document` classifiers report.

use std::collections::HashMap;

use super::model::{OrcaBlock, OrcaProbabilities};
use crate::{
    DecisionCandidate, DecisionEnvelope, DecisionProvenance, DecisionRecommendation,
    DecisionResult, DecisionTerminality, LabelScore, LayerResult, NativeResult, SecurityCategory,
};

/// The class of a text none of whose topics reaches its threshold: the
/// default class of `sensitive_document`, as in Ark.
pub const DEFAULT_CLASS: &str = "other";

/// The layer type of the result's one layer.
pub const LAYER_TYPE: &str = "orca";

impl OrcaBlock {
    /// The `sensitive_document` result of Orca's probabilities `p`
    /// ([`Self::assess`]), which took `duration_ms`:
    /// - `class_name`: the most likely topic whose probability reaches its
    ///   threshold in the block, at that probability; with no such topic,
    ///   [`DEFAULT_CLASS`] at its probability;
    /// - `label_scores`: every topic, `matched` where it reaches its
    ///   threshold, so a text can carry several topics;
    /// - one L1 layer of type [`LAYER_TYPE`] whose details carry the topics
    ///   that reach their thresholds and `contains_document` (at the block's
    ///   document threshold);
    /// - the `decision` envelope: source `l1` when a topic was accepted,
    ///   `default` otherwise.
    pub fn sensitive_document(&self, p: &OrcaProbabilities, duration_ms: f64) -> NativeResult {
        let accepted = |index: usize| p.topics[index] >= self.topic_thr[index];
        let best = (0..self.topics.len())
            .filter(|&index| accepted(index))
            .fold(None, |best: Option<usize>, index| match best {
                Some(kept) if p.topics[kept] >= p.topics[index] => Some(kept),
                _ => Some(index),
            });
        let default = self.topics.iter().position(|topic| topic == DEFAULT_CLASS);
        let (class_name, confidence) = match best.or(default) {
            Some(index) => (self.topics[index].clone(), p.topics[index]),
            None => (DEFAULT_CLASS.to_string(), 0.0),
        };
        let source = if best.is_some() { "l1" } else { "default" };
        let candidate = best.map(|index| DecisionCandidate {
            source: "l1".to_string(),
            class_name: class_name.clone(),
            confidence,
            acceptance_threshold: self.topic_thr[index],
            accepted: true,
            evidence: None,
            chunk_evidence: None,
        });
        let topics: Vec<&str> = (0..self.topics.len())
            .filter(|&index| accepted(index))
            .map(|index| self.topics[index].as_str())
            .collect();
        let mut thresholds = HashMap::from([("contains_document".to_string(), self.doc_thr)]);
        if let Some(index) = best {
            thresholds.insert("topic".to_string(), self.topic_thr[index]);
        }
        let layer = LayerResult {
            level: "L1".to_string(),
            layer_type: LAYER_TYPE.to_string(),
            class_name: class_name.clone(),
            confidence,
            matched: true,
            duration_ms,
            thresholds,
            details: HashMap::from([
                ("topics".to_string(), serde_json::json!(topics)),
                (
                    "contains_document".to_string(),
                    serde_json::json!(p.contains_document >= self.doc_thr),
                ),
                (
                    "contains_document_score".to_string(),
                    serde_json::json!(p.contains_document),
                ),
            ]),
        };
        let decision = DecisionEnvelope {
            schema_version: "ark.decision.v1".to_string(),
            final_result: DecisionResult {
                class_name: class_name.clone(),
                confidence,
                source: source.to_string(),
            },
            decision_candidate: candidate.clone(),
            recommendation: DecisionRecommendation {
                accepted: best.is_some(),
                final_arbitration: source.to_string(),
                operating_point: "block".to_string(),
                acceptance_threshold: candidate.as_ref().map(|c| c.acceptance_threshold),
            },
            candidates: candidate.into_iter().collect(),
            terminality: DecisionTerminality {
                completion: "complete".to_string(),
                degraded: false,
                degradation_reason: None,
            },
            provenance: DecisionProvenance {
                ark_version: env!("CARGO_PKG_VERSION").to_string(),
                schema_version: "ark.decision.v1".to_string(),
                model: crate::warmup::ORCA_MODEL.to_string(),
            },
        };
        NativeResult {
            category: SecurityCategory::SensitiveDocument.as_str().to_string(),
            class_name,
            confidence,
            level: "L1".to_string(),
            model: crate::warmup::ORCA_MODEL.to_string(),
            duration_ms,
            layers: vec![layer],
            evidence_spans: Vec::new(),
            label_scores: self
                .topics
                .iter()
                .zip(&p.topics)
                .enumerate()
                .map(|(index, (topic, &confidence))| LabelScore {
                    label: topic.clone(),
                    confidence,
                    matched: accepted(index),
                })
                .collect(),
            decision: Some(decision),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::facts_common::block::BlockFile;

    /// The synthetic block (one topic `a` at threshold 0.5) with `topics`
    /// and `topic_thr` replaced.
    fn block(topics: &[&str], thresholds: &[f64]) -> OrcaBlock {
        let bytes = crate::detectors::orca::synthetic_block();
        let mut orca = OrcaBlock::read(&BlockFile::from_bytes(&bytes, "orca").unwrap()).unwrap();
        orca.topics = topics.iter().map(|t| t.to_string()).collect();
        orca.topic_thr = thresholds.to_vec();
        orca
    }

    fn probabilities(topics: &[f64], contains_document: f64) -> OrcaProbabilities {
        OrcaProbabilities {
            topics: topics.to_vec(),
            form: Vec::new(),
            contains_document,
            format: Vec::new(),
            surface: Vec::new(),
        }
    }

    #[test]
    fn the_class_is_the_most_likely_topic_at_its_threshold() {
        let orca = block(&["legal", "hr", "finance", "other"], &[0.5, 0.9, 0.3, 0.5]);
        // `hr` is the most likely but below its threshold; `legal` and
        // `finance` reach theirs, `legal` is the more likely.
        let result = orca.sensitive_document(&probabilities(&[0.6, 0.8, 0.4, 0.1], 0.7), 1.5);
        assert_eq!(result.category, "sensitive_document");
        assert_eq!(
            (result.class_name.as_str(), result.confidence),
            ("legal", 0.6)
        );
        assert_eq!(
            (result.level.as_str(), result.model.as_str()),
            ("L1", "orca-sonar-commander")
        );
        assert_eq!(result.duration_ms, 1.5);
        let matched: Vec<_> = result
            .label_scores
            .iter()
            .map(|score| (score.label.as_str(), score.confidence, score.matched))
            .collect();
        assert_eq!(
            matched,
            [
                ("legal", 0.6, true),
                ("hr", 0.8, false),
                ("finance", 0.4, true),
                ("other", 0.1, false)
            ]
        );
        let layer = &result.layers[0];
        assert_eq!((layer.layer_type.as_str(), layer.matched), ("orca", true));
        assert_eq!(layer.thresholds["topic"], 0.5);
        assert_eq!(
            layer.details["topics"],
            serde_json::json!(["legal", "finance"])
        );
        assert_eq!(layer.details["contains_document"], true);
        let decision = result.decision.as_ref().unwrap();
        assert_eq!(decision.final_result.source, "l1");
        assert!(decision.recommendation.accepted);
        assert_eq!(decision.recommendation.acceptance_threshold, Some(0.5));
        assert_eq!(decision.candidates.len(), 1);
        assert_eq!(decision.provenance.model, "orca-sonar-commander");
    }

    #[test]
    fn no_topic_at_its_threshold_is_the_default_class() {
        let orca = block(&["legal", "other"], &[0.5, 0.5]);
        let result = orca.sensitive_document(&probabilities(&[0.4, 0.2], 0.1), 0.0);
        assert_eq!(
            (result.class_name.as_str(), result.confidence),
            ("other", 0.2)
        );
        assert!(result.label_scores.iter().all(|score| !score.matched));
        let layer = &result.layers[0];
        assert!(!layer.thresholds.contains_key("topic"));
        assert_eq!(layer.details["topics"], serde_json::json!([]));
        assert_eq!(layer.details["contains_document"], false);
        let decision = result.decision.as_ref().unwrap();
        assert_eq!(decision.final_result.source, "default");
        assert!(!decision.recommendation.accepted && decision.candidates.is_empty());
        // A block without an `other` topic: the default class at 0.
        let orca = block(&["legal"], &[0.5]);
        let result = orca.sensitive_document(&probabilities(&[0.4], 0.1), 0.0);
        assert_eq!(
            (result.class_name.as_str(), result.confidence),
            ("other", 0.0)
        );
    }

    #[test]
    fn equal_topics_keep_the_first() {
        let orca = block(&["legal", "hr"], &[0.5, 0.5]);
        let result = orca.sensitive_document(&probabilities(&[0.7, 0.7], 0.0), 0.0);
        assert_eq!(result.class_name, "legal");
    }
}
