// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's built-in L3 chunk aggregation per category or model; a configured
//! `l3_policy` aggregation replaces it.
use crate::L3AggregationStrategy;

/// The built-in chunk aggregation of an L3 model on the old NTDB path. Wolf (injection's L3) is not here: it runs Core's L3 executor and pools its windows as its
/// model card says, at `wolf.threshold`.
pub(crate) fn chunk_aggregation(category: &str, model: &str) -> L3AggregationStrategy {
    match (category, model) {
        ("sensitive_document", _) | (_, "orca-sonar-document-classifier") | ("routing", _) => {
            L3AggregationStrategy::MajorityVoteOrHighest
        }
        _ => L3AggregationStrategy::HighestRiskAboveThresholdOrConfidence { threshold: 0.93 },
    }
}
