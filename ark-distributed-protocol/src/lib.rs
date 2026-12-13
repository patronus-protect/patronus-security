// SPDX-License-Identifier: AGPL-3.0-only
//! Contract shared by an ARK coordinator, the ark-api entrypoint and their inference workers:
//! request scan configuration, configured API key hashes and how results are read with Core's
//! decision (a category result's outcome, the document decision over chunks, the job decision).

mod key_hash;
mod scan_request;
pub use key_hash::parse_key_hash;
pub use scan_request::{require_dynamic_pii_category, RequestScanConfig};

use patronus_ark_core::cascade::{decisive_chunk, StageOutcome};
use serde::Deserialize;

/// One category result's answer as Core's chunk rule reads it: its `module_decision`'s outcome
/// (an L1 detection at a lowered cut keeps `class_name` at `safe`), else detected when its
/// recommendation was accepted or its class is not `safe`/`benign`; with its `confidence`.
fn category_answer(result: &serde_json::Value) -> (StageOutcome, f64) {
    let confidence = result
        .get("confidence")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    let decided = result
        .get("module_decision")
        .and_then(|decision| decision.get("outcome"))
        .and_then(|outcome| StageOutcome::deserialize(outcome).ok());
    let outcome = decided.unwrap_or_else(|| {
        let detected = result.get("accepted").and_then(serde_json::Value::as_bool) == Some(true)
            || !matches!(
                result.get("class_name").and_then(serde_json::Value::as_str),
                Some("safe" | "benign")
            );
        if detected {
            StageOutcome::Detected
        } else {
            StageOutcome::Clear
        }
    });
    (outcome, confidence)
}

/// Whether one category result of a finished job is a finding: Core's outcome
/// ([`category_answer`]). Worker and coordinator read results with this one rule.
pub fn category_blocks(result: &serde_json::Value) -> bool {
    category_answer(result).0 == StageOutcome::Detected
}

/// The result that decides one category of a text the coordinator split into chunks, among
/// the chunks' results of that category (in chunk order): Core's document decision over them
/// ([`decisive_chunk`]), so the text is a finding when any chunk is. `None` for no results.
pub fn decisive_result(results: &[serde_json::Value]) -> Option<usize> {
    decisive_chunk(results.iter().map(category_answer))
}

/// A finished job's `decision` from its final category results: `block` when Core found any
/// category, else `review` when the job is not `complete` (partial coverage never allows),
/// else `allow`. The worker's entrypoint and the coordinator answer with this one rule.
pub fn job_decision<'a>(
    categories: impl IntoIterator<Item = &'a serde_json::Value>,
    complete: bool,
) -> &'static str {
    if categories.into_iter().any(category_blocks) {
        "block"
    } else if complete {
        "allow"
    } else {
        "review"
    }
}

#[cfg(test)]
mod decision_tests {
    use super::*;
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
    fn without_a_module_decision_an_accepted_or_unsafe_result_blocks() {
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

    /// A document's category is decided by Core's chunk rule: any detected chunk decides,
    /// whatever its confidence; among clear chunks the more confident one.
    #[test]
    fn a_documents_category_is_decided_by_cores_chunk_rule() {
        let clear = |confidence: f64| json!({"class_name": "safe", "confidence": confidence});
        let detected = json!({"class_name": "safe", "confidence": 0.6,
            "module_decision": {"outcome": "detected", "decided_by": "l1_model"}});
        assert_eq!(
            decisive_result(&[clear(0.99), detected.clone(), clear(0.5)]),
            Some(1)
        );
        assert_eq!(decisive_result(&[clear(0.7), clear(0.99)]), Some(1));
        assert_eq!(decisive_result(&[]), None);
    }

    #[test]
    fn the_job_decision_blocks_on_a_finding_and_never_allows_partial_coverage() {
        let safe = json!({"class_name": "safe"});
        let risky = json!({"class_name": "malicious"});
        assert_eq!(job_decision([&safe], true), "allow");
        assert_eq!(job_decision([&safe], false), "review");
        assert_eq!(job_decision([&safe, &risky], true), "block");
        // Core found it: a finding blocks also when coverage is partial.
        assert_eq!(job_decision([&risky], false), "block");
    }
}
