// SPDX-License-Identifier: AGPL-3.0-only
//! Contract shared by an ARK coordinator, the ark-api entrypoint and their inference workers:
//! request scan configuration, configured API key hashes and the blocking rule for results.

mod key_hash;
mod scan_request;
pub use key_hash::parse_key_hash;
pub use scan_request::{require_dynamic_pii_category, RequestScanConfig};

/// Whether one category result of a finished job is a finding that blocks it. With a cascade the
/// result's `module_decision` answers (`outcome == "detected"`), because an L1 detection at a lowered
/// cut keeps `class_name` at `safe`; without one, an accepted recommendation or any class other
/// than `safe`/`benign` blocks. Worker and coordinator decide with this one rule.
pub fn category_blocks(result: &serde_json::Value) -> bool {
    if let Some(outcome) = result
        .get("module_decision")
        .and_then(|decision| decision.get("outcome"))
        .and_then(serde_json::Value::as_str)
    {
        return outcome == "detected";
    }
    result.get("accepted").and_then(serde_json::Value::as_bool) == Some(true)
        || !matches!(
            result.get("class_name").and_then(serde_json::Value::as_str),
            Some("safe" | "benign")
        )
}

#[cfg(test)]
mod category_blocks_tests {
    use super::category_blocks;
    use serde_json::json;

    #[test]
    fn the_cascade_answer_wins_over_the_class() {
        let lowered_cut = json!({"class_name": "safe", "accepted": false,
            "module_decision": {"outcome": "detected", "decided_by": "l1_model"}});
        assert!(category_blocks(&lowered_cut));
        let cleared = json!({"class_name": "malicious", "accepted": true,
            "module_decision": {"outcome": "clear", "decided_by": "l3"}});
        assert!(!category_blocks(&cleared));
    }

    #[test]
    fn without_a_cascade_an_accepted_or_unsafe_result_blocks() {
        assert!(!category_blocks(
            &json!({"class_name": "benign", "accepted": false})
        ));
        assert!(category_blocks(
            &json!({"class_name": "malicious", "accepted": true})
        ));
        assert!(category_blocks(
            &json!({"class_name": "malicious", "accepted": false})
        ));
    }
}
