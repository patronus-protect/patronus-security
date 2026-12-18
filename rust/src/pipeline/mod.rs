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

#[doc(hidden)]
pub use l3_result::{
    degraded_result, error_layer, has_l3_pending, l3_metadata_layer, l3_pending_layer,
    timeout_layer, L3_ERROR, L3_TIMEOUT,
};
#[doc(hidden)]
pub use l3_routing::priority_index;
pub use l3_routing::{estimated_cost_ms, ttl_ms};
pub(crate) use l3_routing::{job_priority, CANCEL_READ_PRIORITY};
pub use security::{final_results, scan_report, ScanRequest, ScanRequestOptions, SecurityGateway};

pub(crate) use l3_result::{is_benign_class, is_detection_class, settle_unanswered, PENDING_CLASS};
#[cfg(all(test, feature = "l3-early-exit"))]
pub(crate) use l3_worker::layered_test_slot;
pub(crate) use l3_worker::{
    cancel_l3_jobs, failure_from_scan_result, finish_request_if_ready, L3JobSpec, L3Worker,
    PendingDynamicPii, RequestRegistry, RequestState,
};
#[cfg(test)]
pub(crate) use l3_worker::{decide_module, l3_answer};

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
    #[cfg(feature = "l3-early-exit")]
    pub use super::security::install_layered_injection;
    pub use super::security::{
        ntdb_l2_enabled_for_category, ntdb_l2_model_config_for_id,
        ntdb_l2_model_configs_for_category, ntdb_l2_scan_result, restore_l2_decision,
        NtdbL2ModelConfig,
    };
}
