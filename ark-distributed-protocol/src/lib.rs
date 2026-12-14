// SPDX-License-Identifier: AGPL-3.0-only
//! Contract shared by an ARK coordinator, the ark-api entrypoint and their inference workers:
//! request scan configuration, configured API key hashes and how results are read with Core's
//! decision (a category result's outcome, the document decision over chunks, the job decision).

mod key_hash;
mod scan_request;
pub use key_hash::parse_key_hash;
pub use scan_request::{require_dynamic_pii_category, RequestScanConfig};

use patronus_ark_core::aggregation::PooledWindows;
use patronus_ark_core::cascade::{
    document_decision, is_safe_label, DocumentAnswer, PartAnswer, Stage, StageOutcome,
};
use serde::Deserialize;

/// One category result's answer as Core gives it: its `module_decision`'s
/// outcome (an L1 detection at a lowered cut keeps `class_name` at `safe`); a
/// result without one (it never reached a decision) is detected when its
/// recommendation was accepted or its class is not a safe label
/// ([`is_safe_label`]); with its `confidence`.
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
            || !result
                .get("class_name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|class_name| is_safe_label(class_name, "safe"));
        if detected {
            StageOutcome::Detected
        } else {
            StageOutcome::Clear
        }
    });
    (outcome, confidence)
}

/// The windows the layer that decided `result` pooled, when an L2 or L3 layer
/// decided it reading the text as a whole: the last layer of its
/// `module_decision`, its `details.pooled_windows`, unless that layer read one
/// of several spans (`details.window`).
fn pooled_windows(result: &serde_json::Value) -> Option<PooledWindows> {
    let decision = result.get("module_decision")?;
    let decided_by = Stage::deserialize(decision.get("decided_by")?).ok()?;
    if !matches!(decided_by, Stage::L2 | Stage::L3) {
        return None;
    }
    let details = decision.get("layers")?.as_array()?.last()?.get("details")?;
    if details.get("window").is_some() {
        return None;
    }
    PooledWindows::deserialize(details.get(PooledWindows::DETAIL)?).ok()
}

/// Whether one category result of a finished job is a finding: Core's outcome
/// ([`category_answer`]). Worker and coordinator read results with this one rule.
pub fn category_blocks(result: &serde_json::Value) -> bool {
    category_answer(result).0 == StageOutcome::Detected
}

/// How one category of a text the coordinator split into chunks is decided,
/// from the chunks' results of that category (in chunk order): Core's
/// document decision ([`document_decision`]), as Core decides the text read at
/// once. `index` is the result that answers; `pooled`, when the chunks'
/// pooled windows answer together, that answer (outcome, attack probability),
/// which the coordinator writes into that result's `module_decision`.
#[derive(Debug, Clone, PartialEq)]
pub struct DocumentResult {
    pub index: usize,
    pub pooled: Option<(StageOutcome, f64)>,
}

/// [`DocumentResult`] of `results`; `None` for no results.
pub fn document_result(results: &[serde_json::Value]) -> Option<DocumentResult> {
    let pooled: Vec<Option<PooledWindows>> = results.iter().map(pooled_windows).collect();
    let parts: Vec<PartAnswer<'_>> = results
        .iter()
        .zip(&pooled)
        .map(|(result, pooled)| {
            let (outcome, score) = category_answer(result);
            PartAnswer {
                outcome,
                score,
                pooled: pooled.as_ref(),
            }
        })
        .collect();
    Some(match document_decision(&parts)? {
        DocumentAnswer::Part(index) => DocumentResult {
            index,
            pooled: None,
        },
        DocumentAnswer::Pooled {
            parts: pooled_parts,
            outcome,
            probability,
        } => DocumentResult {
            // A pooled chunk with the pooled outcome stands for them, the most confident.
            index: pooled_parts
                .into_iter()
                .max_by(|&left, &right| {
                    let key = |index: usize| (parts[index].outcome == outcome, parts[index].score);
                    let ((left_same, left_score), (right_same, right_score)) =
                        (key(left), key(right));
                    left_same
                        .cmp(&right_same)
                        .then(left_score.total_cmp(&right_score))
                })
                .expect("a pool has parts"),
            pooled: Some((outcome, probability)),
        },
    })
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
        let index = |results: &[serde_json::Value]| document_result(results).map(|r| r.index);
        assert_eq!(index(&[clear(0.99), detected.clone(), clear(0.5)]), Some(1));
        assert_eq!(index(&[clear(0.7), clear(0.99)]), Some(1));
        assert_eq!(index(&[]), None);
    }

    /// Regression: the coordinator decided a split text by its chunks'
    /// separate answers, so a chunk Wolf detected alone blocked the text
    /// although Wolf, reading the text at once, pools all windows and clears
    /// it. The chunks' pooled windows now pool again with Core's smoothmax.
    #[test]
    fn a_split_texts_pooled_windows_decide_as_one_text() {
        let wolf = |outcome: &str, confidence: f64, logits: serde_json::Value| {
            json!({"class_name": if outcome == "detected" {"attack"} else {"benign"},
                "confidence": confidence,
                "module_decision": {"outcome": outcome, "decided_by": "l3", "score": confidence,
                    "layers": [{"level": "L3", "layer_type": "wolf", "details": {
                        "pooled_windows": {"temperature": 0.1, "threshold": 0.7,
                            "strict": false, "logits": logits}}}]}})
        };
        let attack = wolf("detected", 0.82, json!([[0.0, 1.5]]));
        let benign = wolf("clear", 0.98, json!([[2.0, -2.0]]));
        let decided = document_result(&[attack.clone(), benign.clone()]).unwrap();
        // The cleared chunk stands for the pooled clear answer.
        assert_eq!(decided.index, 1);
        let (outcome, probability) = decided.pooled.unwrap();
        assert_eq!(outcome, StageOutcome::Clear);
        assert!((probability - 0.3775).abs() < 1e-3, "{probability}");
        // Spans Wolf read one by one keep their own answers: any detected one decides.
        let mut span = attack.clone();
        span["module_decision"]["layers"][0]["details"]["window"] = json!([0, 10]);
        assert_eq!(
            document_result(&[span, benign]).unwrap(),
            DocumentResult {
                index: 0,
                pooled: None
            }
        );
    }

    /// The cascade decision is final: a result whose class is not safe but
    /// which Core cleared does not block (it did without a decision).
    #[test]
    fn a_cleared_result_with_an_unsafe_class_allows() {
        let cleared = json!({"class_name": "instruction_override", "accepted": false,
            "module_decision": {"outcome": "clear", "decided_by": "heuristic", "score": 0.4}});
        assert_eq!(job_decision([&cleared], true), "allow");
        let undecided = json!({"class_name": "instruction_override", "accepted": false});
        assert_eq!(job_decision([&undecided], true), "block");
        assert_eq!(
            job_decision([&json!({"class_name": "none"})], true),
            "allow"
        );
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
