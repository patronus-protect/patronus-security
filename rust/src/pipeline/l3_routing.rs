// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's L3 model table: priority, timeout and cost defaults per category or
//! model. A configured `l3_policy` entry for the model, then for the category,
//! wins over the table.
use crate::assets::WOLF_PIPELINE_MODEL;
use crate::L3SchedulerPolicy;
use patronus_ark_core::cascade::LayerExecution;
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
        "injection" | WOLF_PIPELINE_MODEL => Some((180_000, 200)),
        "dynamic-pii" | "gliner_small-v2.5-edge" => Some((12_000, 240)),
        "sensitive_document" | "orca-sonar-document-classifier" => Some((12_000, 150)),
        "unified-multitask-model-augmented-v3" => Some((180_000, 200)),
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

/// The scheduler priority of the L3 jobs of a pipeline a `cancel_l3` gate
/// reads ([`job_priority`]).
pub(crate) const CANCEL_READ_PRIORITY: usize = 0;

/// The scheduler priority of an L3 job of `category` on `model` (lower runs
/// first): a pipeline a `cancel_l3` gate of `execution` reads comes first, as
/// Core decides it first, then the policy's order ([`priority_index`]).
pub(crate) fn job_priority(execution: &LayerExecution, category: &str, model: &str) -> usize {
    if execution.cancel_reads(category) {
        CANCEL_READ_PRIORITY
    } else {
        1 + priority_index(execution.l3_policy(), category, model)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::L3ClusteringStrategy;

    #[test]
    fn model_table_fills_what_the_policy_leaves_open() {
        let mut policy = L3SchedulerPolicy::default();
        assert_eq!(ttl_ms(&policy, "injection", WOLF_PIPELINE_MODEL), 180_000);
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

    /// Wolf reads a 100 KiB document in well over 15 s on a CPU, so the
    /// injection and unified-model budget is 180 s by default; a 15 s budget
    /// made such documents fall back to L1 (`degraded_timeout`).
    #[test]
    fn injection_and_unified_model_budget_is_180_seconds_by_default() {
        let policy = L3SchedulerPolicy::default();
        assert_eq!(ttl_ms(&policy, "injection", "other-model"), 180_000);
        assert_eq!(ttl_ms(&policy, "other", WOLF_PIPELINE_MODEL), 180_000);
        assert_eq!(
            ttl_ms(&policy, "other", "unified-multitask-model-augmented-v3"),
            180_000
        );
    }

    /// A pipeline a `cancel_l3` gate reads runs first, even one the policy
    /// puts last; the others keep the policy's order behind it.
    #[test]
    fn the_pipelines_a_cancel_gate_reads_run_first() {
        let mut execution = LayerExecution::new(patronus_ark_core::cascade::SecurityLevel::L3);
        let plain = |execution: &LayerExecution| {
            ["injection", "routing"].map(|category| job_priority(execution, category, "x"))
        };
        assert_eq!(plain(&execution), [1, 9]);
        execution.gates_mut().conditional = vec![serde_json::from_value(serde_json::json!({
            "level": "l3", "action": "cancel_l3",
            "when": {"result": {"pipeline": "routing", "classes": ["office_request"]}}
        }))
        .unwrap()];
        assert_eq!(plain(&execution), [1, CANCEL_READ_PRIORITY]);
    }

    #[test]
    fn timeout_order_is_model_key_category_key_model_default_global() {
        let mut policy = L3SchedulerPolicy::default();
        // Global default.
        assert_eq!(ttl_ms(&policy, "other", "other-model"), 7_500);
        // Built-in category default beats the global default.
        assert_eq!(ttl_ms(&policy, "dynamic-pii", "other-model"), 12_000);
        // Built-in model default beats the built-in category default.
        assert_eq!(ttl_ms(&policy, "dynamic-pii", WOLF_PIPELINE_MODEL), 180_000);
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
            policy
                .pipeline_policy("injection", WOLF_PIPELINE_MODEL)
                .clustering,
            L3ClusteringStrategy::Representative
        );
        policy.pipelines.insert(
            WOLF_PIPELINE_MODEL.into(),
            override_with(L3ClusteringStrategy::VerifyRepresentative),
        );
        assert_eq!(
            policy
                .pipeline_policy("injection", WOLF_PIPELINE_MODEL)
                .clustering,
            L3ClusteringStrategy::VerifyRepresentative
        );
        assert_eq!(
            policy
                .pipeline_policy("routing", "unified-v3-routing")
                .clustering,
            policy.clustering
        );
    }
}
