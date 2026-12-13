// SPDX-License-Identifier: AGPL-3.0-only
mod decision_cache;
mod decision_thresholds;
mod l3_engine;
mod l3_result;
mod l3_routing;
mod l3_schedule;
mod l3_worker;
mod security;
mod strategy;

pub use l3_result::{
    degraded_error_result, degraded_timeout_result, has_l3_pending, l3_metadata_layer,
    l3_pending_layer,
};
pub use l3_routing::{estimated_cost_ms, priority_index, ttl_ms};
pub use l3_worker::DistributedL3ChunkInference;
pub use security::{
    final_results, scan_report, DistributedL2Pipeline, DistributedL2Plan, DistributedL3Plan,
    ScanRequest, ScanRequestOptions, SecurityGateway,
};

pub(crate) use l3_result::{
    is_benign_class, mark_decision_degraded, settle_unanswered, PENDING_CLASS,
};
#[cfg(test)]
pub(crate) use l3_worker::decide_module;
pub(crate) use l3_worker::{
    failure_from_scan_result, finish_request_if_ready, l3_answer, L3JobSpec, L3Worker,
    PendingDynamicPii, RequestCascade, RequestRegistry, RequestState,
};

/// Internal items re-exported for the integration test suite. Not public API.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod test_util {
    pub use super::decision_cache::{CachedScanParts, DecisionCache, DecisionCacheConfig};
    pub use super::l3_worker::{
        aggregate_unified_head_for_test, public_unified_class_for_test,
        replace_unified_pending_layer_for_test, selected_l3_chunks_for_test,
        unified_coalescing_snapshot, unified_metadata_details_for_test,
        unified_outputs_have_same_classes_for_heads_for_test, UnifiedCoalescingSnapshot,
    };
    pub use super::security::{
        ntdb_l2_enabled_for_category, ntdb_l2_model_config_for_id,
        ntdb_l2_model_configs_for_category, ntdb_l2_scan_result, restore_l2_decision,
        NtdbL2ModelConfig,
    };
}
