// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's built-in L3 chunk aggregation per category or model; a configured
//! `l3_policy` aggregation replaces it.
use crate::L3AggregationStrategy;

///
/// Deprecated for injection: Wolf's profile here (256-token chunks, any chunk at 0.93) belongs to
/// the old NTDB path. A layered-exit package (`layered_exit_v1`) runs Wolf on its own windows
/// and pools them as its model card does; this branch stays until the old path is removed.
pub(crate) fn chunk_aggregation(category: &str, model: &str) -> L3AggregationStrategy {
    match (category, model) {
        ("injection", _) | (_, crate::assets::WOLF_PIPELINE_MODEL) => {
            L3AggregationStrategy::AnyPositiveOrHighest {
                positive_class: "attack".to_string(),
                threshold: 0.93,
            }
        }
        ("sensitive_document", _) | (_, "orca-sonar-document-classifier") | ("routing", _) => {
            L3AggregationStrategy::MajorityVoteOrHighest
        }
        _ => L3AggregationStrategy::HighestRiskAboveThresholdOrConfidence { threshold: 0.93 },
    }
}
