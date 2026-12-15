// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's L3 model table: priority, timeout and cost defaults per category or
//! model. A configured `l3_policy` entry for the model, then for the category,
//! wins over the table.
use crate::assets::WOLF_PIPELINE_MODEL;
use crate::{EffectiveL3PipelinePolicy, L3SchedulerPolicy};
use std::collections::HashMap;

/// Default L3 order when the policy configures none.
const DEFAULT_PRIORITY: &[&str] = &[
    "injection",
    WOLF_PIPELINE_MODEL,
    "unsafe_action",
    "unified-v3-threat",
    "dynamic-pii",
    "gliner_small-v2.5-edge",
    "sensitive_document",
    "orca-sonar-document-classifier",
    "routing",
    "unified-multitask-model-augmented-v3",
];

/// Unified-model heads and their legacy category names.
const UNIFIED_HEADS: &[&str] = &[
    "routing",
    "unsafe_action",
    "unified-v3-routing",
    "unified-v3-threat",
];

/// `(timeout ms, initial cost estimate ms)` of a known category or model.
fn default_ttl_and_cost(name: &str) -> Option<(u64, u64)> {
    match name {
        "injection" | WOLF_PIPELINE_MODEL => Some((15_000, 200)),
        "dynamic-pii" | "gliner_small-v2.5-edge" => Some((12_000, 240)),
        "sensitive_document" | "orca-sonar-document-classifier" => Some((12_000, 150)),
        "unified-multitask-model-augmented-v3" => Some((15_000, 200)),
        name if UNIFIED_HEADS.contains(&name) => Some((10_500, 150)),
        _ => None,
    }
}

pub fn priority_index(policy: &L3SchedulerPolicy, category: &str, model: &str) -> usize {
    let matches = |item: &str| item == category || item == model;
    if policy.priority.is_empty() {
        DEFAULT_PRIORITY
            .iter()
            .position(|item| matches(item))
            .unwrap_or(DEFAULT_PRIORITY.len())
    } else {
        policy
            .priority
            .iter()
            .position(|item| matches(item))
            .unwrap_or(policy.priority.len())
    }
}

/// Resolve one per-pipeline value in Ark's single order: a configured model
/// key, a configured category key, the built-in default of the model (then of
/// the category), and finally `global`.
fn resolve_per_pipeline(
    configured: &HashMap<String, u64>,
    builtin: fn((u64, u64)) -> u64,
    category: &str,
    model: &str,
    global: u64,
) -> u64 {
    configured
        .get(model)
        .or_else(|| configured.get(category))
        .copied()
        .or_else(|| default_ttl_and_cost(model).map(builtin))
        .or_else(|| default_ttl_and_cost(category).map(builtin))
        .unwrap_or(global)
}

pub fn ttl_ms(policy: &L3SchedulerPolicy, category: &str, model: &str) -> u64 {
    resolve_per_pipeline(&policy.ttl_ms, |(ttl, _)| ttl, category, model, 7_500)
}

pub fn estimated_cost_ms(policy: &L3SchedulerPolicy, category: &str, model: &str) -> u64 {
    resolve_per_pipeline(
        &policy.estimated_cost_ms,
        |(_, cost)| cost,
        category,
        model,
        40,
    )
    .max(1)
}

/// The resolved L3 policy of one pipeline. Attack detectors (`injection`,
/// `unsafe_action`, Wolf and the unified threat head) stop the whole request
/// on a stable positive.
pub fn pipeline_policy(
    policy: &L3SchedulerPolicy,
    category: &str,
    model: &str,
) -> EffectiveL3PipelinePolicy {
    let request_wide_positive = matches!(category, "injection" | "unsafe_action")
        || matches!(model, WOLF_PIPELINE_MODEL | "unified-v3-threat");
    policy.pipeline_policy(category, model, request_wide_positive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{L3ClusteringStrategy, L3PipelineEarlyExit};

    #[test]
    fn model_table_fills_what_the_policy_leaves_open() {
        let mut policy = L3SchedulerPolicy::default();
        assert_eq!(ttl_ms(&policy, "injection", WOLF_PIPELINE_MODEL), 15_000);
        assert_eq!(ttl_ms(&policy, "routing", "unified-v3-routing"), 10_500);
        assert_eq!(ttl_ms(&policy, "other", "other"), 7_500);
        assert_eq!(estimated_cost_ms(&policy, "dynamic-pii", "x"), 240);
        assert_eq!(estimated_cost_ms(&policy, "other", "other"), 40);
        assert_eq!(priority_index(&policy, "injection", "x"), 0);
        assert_eq!(priority_index(&policy, "x", "routing"), 8);
        assert_eq!(priority_index(&policy, "x", "y"), DEFAULT_PRIORITY.len());

        policy.priority = vec!["routing".into()];
        assert_eq!(priority_index(&policy, "routing", "x"), 0);
        assert_eq!(priority_index(&policy, "injection", "x"), 1);
    }

    #[test]
    fn timeout_order_is_model_key_category_key_model_default_global() {
        let mut policy = L3SchedulerPolicy::default();
        // Global default.
        assert_eq!(ttl_ms(&policy, "other", "other-model"), 7_500);
        // Built-in category default beats the global default.
        assert_eq!(ttl_ms(&policy, "dynamic-pii", "other-model"), 12_000);
        // Built-in model default beats the built-in category default.
        assert_eq!(ttl_ms(&policy, "dynamic-pii", WOLF_PIPELINE_MODEL), 15_000);
        // A configured category key beats the built-in model default.
        policy.ttl_ms.insert("injection".into(), 99);
        assert_eq!(ttl_ms(&policy, "injection", WOLF_PIPELINE_MODEL), 99);
        assert_eq!(ttl_ms(&policy, "injection", "other-model"), 99);
        // A configured model key beats the configured category key.
        policy.ttl_ms.insert(WOLF_PIPELINE_MODEL.into(), 7);
        assert_eq!(ttl_ms(&policy, "injection", WOLF_PIPELINE_MODEL), 7);
        // A key configured for another pipeline changes nothing here.
        assert_eq!(ttl_ms(&policy, "routing", "unified-v3-routing"), 10_500);
    }

    #[test]
    fn cost_order_is_model_key_category_key_model_default_global() {
        let mut policy = L3SchedulerPolicy::default();
        assert_eq!(estimated_cost_ms(&policy, "other", "other-model"), 40);
        assert_eq!(
            estimated_cost_ms(&policy, "dynamic-pii", "other-model"),
            240
        );
        assert_eq!(
            estimated_cost_ms(&policy, "dynamic-pii", WOLF_PIPELINE_MODEL),
            200
        );
        policy.estimated_cost_ms.insert("injection".into(), 90);
        assert_eq!(
            estimated_cost_ms(&policy, "injection", WOLF_PIPELINE_MODEL),
            90
        );
        policy
            .estimated_cost_ms
            .insert(WOLF_PIPELINE_MODEL.into(), 9);
        assert_eq!(
            estimated_cost_ms(&policy, "injection", WOLF_PIPELINE_MODEL),
            9
        );
    }

    #[test]
    fn pipeline_overrides_prefer_the_model_key_over_the_category_key() {
        let mut policy = L3SchedulerPolicy::default();
        let override_with = |clustering| patronus_ark_core::cascade::L3PipelinePolicy {
            clustering: Some(clustering),
            ..Default::default()
        };
        policy.pipelines.insert(
            "injection".into(),
            override_with(L3ClusteringStrategy::Representative),
        );
        assert_eq!(
            pipeline_policy(&policy, "injection", WOLF_PIPELINE_MODEL).clustering,
            L3ClusteringStrategy::Representative
        );
        policy.pipelines.insert(
            WOLF_PIPELINE_MODEL.into(),
            override_with(L3ClusteringStrategy::VerifyRepresentative),
        );
        assert_eq!(
            pipeline_policy(&policy, "injection", WOLF_PIPELINE_MODEL).clustering,
            L3ClusteringStrategy::VerifyRepresentative
        );
        assert_eq!(
            pipeline_policy(&policy, "routing", "unified-v3-routing").clustering,
            policy.clustering
        );
    }

    #[test]
    fn attack_pipelines_stop_the_request_on_a_stable_positive() {
        let policy = L3SchedulerPolicy::default();
        assert_eq!(
            pipeline_policy(&policy, "threat", "unified-v3-threat").early_exit,
            L3PipelineEarlyExit::RequestWidePositive
        );
        assert_eq!(
            pipeline_policy(&policy, "injection", "x").early_exit,
            L3PipelineEarlyExit::RequestWidePositive
        );
        assert_eq!(
            pipeline_policy(&policy, "routing", "unified-v3-routing").early_exit,
            L3PipelineEarlyExit::HeadStable
        );
    }
}
