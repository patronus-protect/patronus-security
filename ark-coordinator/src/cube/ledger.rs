use crate::cube::batching::TextChunk;
use patronus_ark_core::cascade::StageOutcome;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct TextLedger {
    chunks: BTreeMap<usize, (TextChunk, Value)>,
}
impl TextLedger {
    pub fn insert(&mut self, chunk: TextChunk, job: Value) -> Result<(), &'static str> {
        if self.chunks.contains_key(&chunk.index) {
            return Err("duplicate_chunk_result");
        }
        self.chunks.insert(chunk.index, (chunk, job));
        Ok(())
    }
    pub fn finish(
        self,
        id: &str,
        source: &str,
        expected: usize,
        elapsed_ms: f64,
        errors: Vec<String>,
        requested_categories: Option<&BTreeSet<String>>,
    ) -> Value {
        let timed_out = errors.iter().any(|code| code.contains("deadline"));
        // Each category's chunk results, in chunk order, with whole-text offsets.
        let mut chunk_results = BTreeMap::<String, Vec<Value>>::new();
        let mut next_global_chunk_id = 0u64;
        let mut failures: Vec<Value> = errors
            .into_iter()
            .map(|code| json!({"code":code}))
            .collect();
        let mut expected_categories: Option<BTreeSet<String>> = None;
        let (mut queue_wait_ms, mut worker_submit_ms, mut worker_ms, mut l2_ms) =
            (0.0, 0.0, 0.0, 0.0);
        for (chunk, job) in self.chunks.values() {
            if job.get("status").and_then(Value::as_str) != Some("completed") {
                failures.push(json!({"code":"cube_job_incomplete","chunk_index":chunk.index}));
            }
            if let Some(values) = job
                .pointer("/completion/failures")
                .and_then(Value::as_array)
            {
                failures.extend(values.iter().cloned());
            }
            if job.pointer("/completion/state").and_then(Value::as_str) != Some("complete") {
                failures.push(json!({"code":"cube_completion_degraded","chunk_index":chunk.index}));
            }
            queue_wait_ms += timing(job, "queue_wait_ms");
            worker_submit_ms += timing(job, "worker_submit_ms");
            worker_ms += timing(job, "worker_ms");
            l2_ms += timing(job, "l2_ms");
            if let Some(values) = job.get("categories").and_then(Value::as_object) {
                let keys = values.keys().cloned().collect::<BTreeSet<_>>();
                if requested_categories.is_some_and(|requested| !requested.is_subset(&keys)) {
                    failures.push(
                        json!({"code":"incomplete_category_coverage","chunk_index":chunk.index}),
                    );
                }
                if expected_categories
                    .as_ref()
                    .is_some_and(|expected| expected != &keys)
                {
                    failures.push(
                        json!({"code":"incomplete_category_coverage","chunk_index":chunk.index}),
                    );
                }
                expected_categories.get_or_insert(keys);
                for (name, category) in values {
                    let mut corrected = category.clone();
                    shift_evidence(&mut corrected, chunk.start, chunk.start_char, false);
                    // Each Cube scan restarts local chunk numbering. Scope the
                    // remapping to this independent category result, while every
                    // repeated reference inside that result uses the same ID.
                    remap_chunk_ids(
                        &mut corrected,
                        &mut BTreeMap::new(),
                        &mut next_global_chunk_id,
                    );
                    chunk_results
                        .entry(name.clone())
                        .or_default()
                        .push(corrected);
                }
            } else {
                failures.push(json!({"code":"cube_categories_missing","chunk_index":chunk.index}));
            }
        }
        if self.chunks.len() != expected {
            failures.push(json!({"code":"incomplete_chunk_coverage"}));
        }
        let failed = self.chunks.is_empty() && !timed_out;
        let degraded = failed || !failures.is_empty();
        // The coordinator decides nothing: Core's document decision picks each
        // category's result, and the job decision reads them.
        let categories = chunk_results
            .into_iter()
            .filter_map(|(name, results)| Some((name, merge_chunks(results)?)))
            .collect::<Map<_, _>>();
        let decision = ark_distributed_protocol::job_decision(categories.values(), !degraded);
        let mut completion =
            json!({"state":if failed {"failed"} else if degraded {"degraded"} else {"complete"}});
        if !failures.is_empty() {
            completion["failures"] = json!(failures);
        }
        let mut job = json!({"job_id":id,"source":source,"status":if failed {"failed"} else {"completed"},
            "worker":"coordinator","worker_request_id":id,"progress":{},"categories":categories,
            "completion":completion,"decision":decision,
            "timings":{"queue_wait_ms":queue_wait_ms,"worker_submit_ms":worker_submit_ms,"worker_ms":worker_ms,"total_ms":elapsed_ms,"l2_ms":l2_ms,"l2_cache_hit":null}});
        // With routing on, Orca labels each chunk on its own; the text's
        // routing is its first chunk's (index 0), the start of the text, and
        // none when that chunk has no result.
        if let Some(routing) = self
            .chunks
            .get(&0)
            .and_then(|(_, chunk_job)| chunk_job.get("routing"))
            .filter(|routing| !routing.is_null())
        {
            job["routing"] = routing.clone();
        }
        job
    }
}
fn timing(job: &Value, key: &str) -> f64 {
    job.get("timings")
        .and_then(|t| t.get(key))
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
}
/// One category's result of the whole text from its chunk results: the result
/// Core's document decision picks ([`ark_distributed_protocol::document_result`]),
/// with the pooled answer of the chunks' windows written into it when they
/// answer together ([`ark_distributed_protocol::write_pooled_answer`]), and the
/// summed `duration_ms` of every chunk. The evidence spans of every chunk stay
/// (where rules found something, as Core keeps them on a text it cleared);
/// decision evidence comes only from the chunks that answered as the text
/// does, since it explains that answer. Nested decision-evidence structures
/// merge. `None` for no results.
fn merge_chunks(mut results: Vec<Value>) -> Option<Value> {
    let decided = ark_distributed_protocol::document_result(&results)?;
    let mut chosen = results.remove(decided.index);
    if let Some(pooled) = &decided.pooled {
        ark_distributed_protocol::write_pooled_answer(&mut chosen, pooled);
    }
    let detected = decided.outcome == StageOutcome::Detected;
    let mut duration = chosen.get("duration_ms").and_then(Value::as_f64);
    for other in &results {
        let keys: &[&str] = if ark_distributed_protocol::category_blocks(other) == detected {
            &["evidence_spans", "decision_evidence"]
        } else {
            &["evidence_spans"]
        };
        for key in keys {
            if let Some(extra) = other.get(*key) {
                if let Some(base) = chosen.get_mut(*key) {
                    merge_evidence(base, extra);
                } else {
                    chosen[*key] = extra.clone();
                }
            }
        }
        if let Some(ms) = other.get("duration_ms").and_then(Value::as_f64) {
            duration = Some(duration.unwrap_or(0.0) + ms);
        }
    }
    if let Some(duration) = duration {
        chosen["duration_ms"] = json!(duration);
    }
    Some(chosen)
}
fn merge_evidence(base: &mut Value, extra: &Value) {
    match (base, extra) {
        (Value::Array(values), Value::Array(more)) => {
            for value in more {
                if !values.contains(value) {
                    values.push(value.clone());
                }
            }
        }
        (Value::Object(values), Value::Object(more)) => {
            for (key, value) in more {
                if let Some(existing) = values.get_mut(key) {
                    merge_evidence(existing, value);
                } else {
                    values.insert(key.clone(), value.clone());
                }
            }
        }
        (base @ Value::Null, extra) => *base = extra.clone(),
        _ => (),
    }
}
fn remap_chunk_ids(value: &mut Value, ids: &mut BTreeMap<String, u64>, next: &mut u64) {
    fn remap(value: &mut Value, ids: &mut BTreeMap<String, u64>, next: &mut u64) {
        if value.is_null() {
            return;
        }
        let local = value.to_string();
        let global = ids.entry(local).or_insert_with(|| {
            let id = *next;
            *next += 1;
            id
        });
        *value = json!(*global);
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if matches!(key.as_str(), "chunk_id" | "decisive_chunk_id") {
                    remap(child, ids, next);
                } else if matches!(key.as_str(), "chunk_ids" | "decisive_chunk_ids") {
                    if let Some(values) = child.as_array_mut() {
                        for value in values {
                            remap(value, ids, next);
                        }
                    }
                } else {
                    remap_chunk_ids(child, ids, next);
                }
            }
        }
        Value::Array(values) => {
            for child in values {
                remap_chunk_ids(child, ids, next);
            }
        }
        _ => (),
    }
}
fn shift_evidence(value: &mut Value, byte_offset: usize, char_offset: usize, span: bool) {
    match value {
        Value::Object(map) => {
            if span {
                for (keys, offset) in [
                    (&["start", "end", "start_byte", "end_byte"][..], byte_offset),
                    (&["start_char", "end_char"][..], char_offset),
                ] {
                    for key in keys {
                        if let Some(position) = map.get_mut(*key) {
                            if let Some(n) = position.as_u64() {
                                *position = json!(n.saturating_add(offset as u64));
                            }
                        }
                    }
                }
            }
            for (name, child) in map.iter_mut() {
                shift_evidence(
                    child,
                    byte_offset,
                    char_offset,
                    span || matches!(
                        name.as_str(),
                        "span"
                            | "byte_span"
                            | "evidence_spans"
                            | "decision_evidence"
                            | "chunk_evidence"
                            | "spans"
                    ),
                );
            }
        }
        Value::Array(values) => {
            for child in values {
                shift_evidence(child, byte_offset, char_offset, span);
            }
        }
        _ => (),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cube::batching::split_text;
    use std::sync::Arc;
    fn benign() -> Value {
        json!({"status":"completed","decision":"allow","completion":{"state":"complete"},"categories":{"threat":{"accepted":false,"class_name":"safe","confidence":0.99}},"timings":{"queue_wait_ms":5.0,"worker_submit_ms":10.0,"worker_ms":3.0,"l2_ms":2.0}})
    }
    /// With routing on, a split text's routing is its first chunk's; without
    /// it the job has no `routing`.
    #[test]
    fn the_routing_is_the_first_chunks() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        let routed = |kind: &str| {
            let mut job = benign();
            job["routing"] = json!({"text_kind": kind});
            job
        };
        ledger.insert(chunks[1].clone(), routed("code")).unwrap();
        ledger.insert(chunks[0].clone(), routed("general")).unwrap();
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        assert_eq!(result["routing"]["text_kind"], "general");
        // Without the first chunk's result (its batch failed) the text has
        // no routing, not a later chunk's.
        let mut partial = TextLedger::default();
        partial.insert(chunks[1].clone(), routed("code")).unwrap();
        assert!(partial
            .finish("p", "text", 2, 1.0, vec![], None)
            .get("routing")
            .is_none());
        let mut plain = TextLedger::default();
        plain.insert(chunks[0].clone(), benign()).unwrap();
        assert!(plain
            .finish("p", "text", 1, 1.0, vec![], None)
            .get("routing")
            .is_none());
    }
    #[test]
    fn a_cascade_detection_with_a_safe_class_blocks_and_wins_the_merge() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        ledger.insert(chunks[0].clone(), benign()).unwrap();
        let mut detected = benign();
        detected["categories"]["threat"]["confidence"] = json!(0.6);
        detected["categories"]["threat"]["module_decision"] =
            json!({"module":"threat","outcome":"detected","decided_by":"l1_model","score":4.7});
        ledger.insert(chunks[1].clone(), detected).unwrap();
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        assert_eq!(result["decision"], "block");
        assert_eq!(
            result["categories"]["threat"]["module_decision"]["outcome"],
            "detected"
        );
    }
    /// Regression: the coordinator decided a split text itself, blocking it
    /// when any chunk job said `block` and ranking chunk results by its own
    /// strength. A multi-chunk document is decided by Core's document
    /// decision over the chunks' category results: a chunk job's own
    /// `decision` does not decide, and a detected chunk wins over a more
    /// confident clear one.
    #[test]
    fn a_multi_chunk_document_is_decided_by_cores_document_decision() {
        let chunks = split_text("p", Arc::from("abcdefghijkl"), 4);
        assert_eq!(chunks.len(), 3);
        let mut ledger = TextLedger::default();
        let mut says_block = benign();
        says_block["decision"] = json!("block");
        ledger.insert(chunks[0].clone(), says_block).unwrap();
        ledger.insert(chunks[1].clone(), benign()).unwrap();
        ledger.insert(chunks[2].clone(), benign()).unwrap();
        let result = ledger.finish("p", "text", 3, 1.0, vec![], None);
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["completion"]["state"], "complete");

        let mut ledger = TextLedger::default();
        let mut detected = benign();
        detected["categories"]["threat"] = json!({"class_name":"safe","confidence":0.55,
            "module_decision":{"module":"threat","outcome":"detected","decided_by":"l3"}});
        let mut cleared = benign();
        cleared["categories"]["threat"] = json!({"class_name":"attack","confidence":0.95,
            "module_decision":{"module":"threat","outcome":"clear","decided_by":"l3"}});
        ledger.insert(chunks[0].clone(), cleared).unwrap();
        ledger.insert(chunks[1].clone(), detected).unwrap();
        ledger.insert(chunks[2].clone(), benign()).unwrap();
        let result = ledger.finish("p", "text", 3, 1.0, vec![], None);
        assert_eq!(result["decision"], "block");
        assert_eq!(result["categories"]["threat"]["confidence"], 0.55);
        assert_eq!(
            result["categories"]["threat"]["module_decision"]["outcome"],
            "detected"
        );
    }
    /// Regression: a chunk job whose own `decision` was neither `block` nor
    /// `allow` degraded the text, and chunks Wolf decided alone kept their
    /// separate answers. The job's `decision` is not read; the chunks'
    /// pooled windows pool again as Wolf pools the text read at once.
    #[test]
    fn a_split_text_is_decided_by_cores_smoothmax_over_all_windows() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let wolf = |outcome: &str, confidence: f64, logits: Value| {
            let mut job = benign();
            job["decision"] = json!("review");
            job["categories"]["injection"] = json!({"class_name":
                if outcome == "detected" {"attack"} else {"benign"}, "confidence": confidence,
                "module_decision": {"module": "injection", "outcome": outcome,
                    "decided_by": "l3", "score": confidence,
                    "layers": [{"level": "L3", "layer_type": "wolf", "details": {
                        "pooled_windows": {"temperature": 0.1, "threshold": 0.7,
                            "strict": false, "logits": logits,
                            "classes": ["benign", "attack"]}}}]}});
            job["categories"].as_object_mut().unwrap().remove("threat");
            job
        };
        let mut ledger = TextLedger::default();
        // Alone the first chunk's window detects (0.82); with the second
        // chunk's benign window the text is clear (0.38), as one text's.
        ledger
            .insert(
                chunks[0].clone(),
                wolf("detected", 0.82, json!([[0.0, 1.5]])),
            )
            .unwrap();
        ledger
            .insert(chunks[1].clone(), wolf("clear", 0.98, json!([[2.0, -2.0]])))
            .unwrap();
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        assert_eq!(result["completion"]["state"], "complete", "{result}");
        assert_eq!(result["decision"], "allow", "{result}");
        let decision = &result["categories"]["injection"]["module_decision"];
        assert_eq!(decision["outcome"], "clear");
        assert!((decision["score"].as_f64().unwrap() - 0.3775).abs() < 1e-3);
    }
    /// Regression: a pooled answer rewrote only the merged result's
    /// `module_decision`; its confidence, label scores, `accepted`, final
    /// result and the decision evidence of a chunk that answered otherwise
    /// still said what the standing chunk had said alone. Both ways: a chunk
    /// detected alone that the text's other window clears, and a chunk
    /// cleared alone that the text's other window detects with it.
    #[test]
    fn a_pooled_answer_makes_the_whole_merged_result_agree() {
        use patronus_ark_core::aggregation::{class_confidence, sigmoid};
        let wolf = |detected: bool, window: [f64; 2]| {
            let probability = sigmoid(window[1] - window[0]);
            let confidence = class_confidence(detected, probability);
            let class = if detected { "attack" } else { "benign" };
            let mut job = benign();
            job["categories"] = json!({"injection": {"class_name": class,
                "confidence": confidence, "accepted": detected,
                "final_result": {"class_name": class, "confidence": confidence, "source": "l3"},
                "decision": {"recommendation": {"accepted": detected}},
                "label_scores": [
                    {"label": "attack", "confidence": probability, "matched": detected},
                    {"label": "benign", "confidence": 1.0 - probability, "matched": !detected}],
                "evidence_spans": [{"start": 0, "end": 2}],
                "decision_evidence": {"spans": [{"span": {"start": 0, "end": 2}}]},
                "module_decision": {"module": "injection",
                    "outcome": if detected {"detected"} else {"clear"},
                    "decided_by": "l3", "score": probability,
                    "layers": [{"level": "L3", "layer_type": "wolf", "details": {
                        "pooled_windows": {"temperature": 0.1, "threshold": 0.7,
                            "strict": false, "logits": [window],
                            "classes": ["benign", "attack"]}}}]}}});
            job
        };
        let merged = |first: Value, second: Value| {
            let chunks = split_text("p", Arc::from("abcdefgh"), 4);
            let mut ledger = TextLedger::default();
            ledger.insert(chunks[0].clone(), first).unwrap();
            ledger.insert(chunks[1].clone(), second).unwrap();
            let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
            result["categories"]["injection"].clone()
        };
        let close = |value: &Value, expected: f64| {
            assert!(
                (value.as_f64().unwrap() - expected).abs() < 1e-3,
                "{value} != {expected}"
            );
        };
        let agrees = |result: &Value, detected: bool, probability: f64, kept_evidence: u64| {
            let confidence = class_confidence(detected, probability);
            let class = if detected { "attack" } else { "benign" };
            let decision = &result["module_decision"];
            assert_eq!(
                decision["outcome"],
                if detected { "detected" } else { "clear" }
            );
            close(&decision["score"], probability);
            assert_eq!(result["class_name"], class);
            close(&result["confidence"], confidence);
            assert_eq!(result["accepted"], detected);
            assert_eq!(result["decision"]["recommendation"]["accepted"], detected);
            assert_eq!(result["final_result"]["class_name"], class);
            close(&result["final_result"]["confidence"], confidence);
            for score in result["label_scores"].as_array().unwrap() {
                let own = score["label"] == class;
                assert_eq!(score["matched"], own, "{score}");
                close(
                    &score["confidence"],
                    if own { confidence } else { 1.0 - confidence },
                );
            }
            // Every chunk's rule spans stay; only the agreeing chunk's decision evidence.
            assert_eq!(result["evidence_spans"].as_array().unwrap().len(), 2);
            let evidence = result["decision_evidence"]["spans"].as_array().unwrap();
            assert_eq!(evidence.len(), 1, "{result}");
            assert_eq!(evidence[0]["span"]["start"], kept_evidence);
        };
        // Alone the first chunk detects (0.82); with the second chunk's
        // benign window the text is clear (0.38), as one text's.
        let cleared = merged(wolf(true, [0.0, 1.5]), wolf(false, [2.0, -2.0]));
        agrees(&cleared, false, 0.3775, 4);
        // Alone the first chunk is clear (0.62); with the second chunk's
        // attack window the text is detected (0.95).
        let detected = merged(wolf(false, [0.0, 0.5]), wolf(true, [0.0, 3.0]));
        agrees(&detected, true, 0.9492, 4);
    }
    /// Regression: the merged result kept the class of the chunk that stands
    /// for the pool, so a pooled detection whose chunks each answered clear
    /// (here a gate cleared both, as their own class says) was still named
    /// `safe`. Its class is now the pooling layer's class of the pooled
    /// outcome, in that layer's names (Tiger Guard: `safe` / `unsafe`).
    #[test]
    fn a_pooled_answer_is_named_by_its_outcome_in_the_layers_classes() {
        let tiger = |window: [f64; 2]| {
            let mut job = benign();
            job["categories"] = json!({"toxic_language": {"class_name": "safe",
                "confidence": 0.9, "accepted": false,
                "final_result": {"class_name": "safe", "confidence": 0.9, "source": "l3"},
                "label_scores": [
                    {"label": "unsafe", "confidence": 0.1, "matched": false},
                    {"label": "safe", "confidence": 0.9, "matched": true}],
                "module_decision": {"module": "toxic_language", "outcome": "clear",
                    "decided_by": "l3", "score": 0.1,
                    "layers": [{"level": "L3", "layer_type": "tiger_guard", "details": {
                        "pooled_windows": {"temperature": 0.1, "threshold": 0.7,
                            "strict": false, "logits": [window],
                            "classes": ["safe", "unsafe"]}}}]}}});
            job
        };
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        ledger.insert(chunks[0].clone(), tiger([0.0, 1.5])).unwrap();
        ledger.insert(chunks[1].clone(), tiger([0.0, 1.4])).unwrap();
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        let merged = &result["categories"]["toxic_language"];
        assert_eq!(merged["module_decision"]["outcome"], "detected", "{merged}");
        let probability = merged["module_decision"]["score"].as_f64().unwrap();
        assert!(probability > 0.7, "{probability}");
        assert_eq!(merged["class_name"], "unsafe", "{merged}");
        assert_eq!(merged["final_result"]["class_name"], "unsafe", "{merged}");
        assert_eq!(merged["accepted"], true);
        for score in merged["label_scores"].as_array().unwrap() {
            let unsafe_label = score["label"] == "unsafe";
            assert_eq!(score["matched"], unsafe_label, "{score}");
            let expected = if unsafe_label {
                probability
            } else {
                1.0 - probability
            };
            assert!((score["confidence"].as_f64().unwrap() - expected).abs() < 1e-9);
        }
    }
    /// The decision envelope follows the winning chunk, with the offsets of
    /// its chunk evidence moved into the whole text.
    #[test]
    fn the_decision_envelope_follows_the_winner_with_whole_text_offsets() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        ledger.insert(chunks[0].clone(), benign()).unwrap();
        let mut detected = benign();
        detected["categories"]["threat"] = json!({"accepted":true,"class_name":"attack",
            "confidence":0.9,"decision":{"recommendation":{"accepted":true},
            "decision_candidate":{"chunk_evidence":{"start_byte":1,"end_byte":3,
            "features":[{"start_byte":1,"end_byte":2}]}}}});
        ledger.insert(chunks[1].clone(), detected).unwrap();
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        let decision = &result["categories"]["threat"]["decision"];
        assert_eq!(decision["recommendation"]["accepted"], true);
        let evidence = &decision["decision_candidate"]["chunk_evidence"];
        assert_eq!(
            (&evidence["start_byte"], &evidence["end_byte"]),
            (&json!(5), &json!(7))
        );
        assert_eq!(evidence["features"][0]["start_byte"], 5);
    }
    /// The merge ranks chunk results by the shared blocking rule: a cascade
    /// that cleared a chunk does not outrank a more confident chunk because
    /// its class name is not `safe`.
    #[test]
    fn a_cleared_cascade_result_does_not_win_the_merge_by_class_name() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        let mut cleared = benign();
        cleared["categories"]["threat"] = json!({"accepted":false,"class_name":"attack",
            "confidence":0.7,"module_decision":{"module":"threat","outcome":"clear","decided_by":"l1"}});
        ledger.insert(chunks[0].clone(), cleared).unwrap();
        ledger.insert(chunks[1].clone(), benign()).unwrap();
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["categories"]["threat"]["class_name"], "safe");
        assert_eq!(result["categories"]["threat"]["confidence"], 0.99);
    }
    #[test]
    fn single_chunk_is_parent_normalized_and_degraded_results_never_allow() {
        let chunk = split_text("parent", Arc::from("hello"), 4096)
            .into_iter()
            .next()
            .unwrap();
        let mut ledger = TextLedger::default();
        ledger
            .insert(
                chunk,
                json!({
                    "job_id":"cube-job",
                    "source":"chunk-0.txt",
                    "status":"completed",
                    "worker":"cube-worker",
                    "worker_request_id":"cube-request",
                    "decision":"allow",
                    "completion":{"state":"degraded"},
                    "categories":{"threat":{"accepted":false,"class_name":"safe","confidence":0.99}},
                    "timings":{}
                }),
            )
            .unwrap();
        let result = ledger.finish("parent", "input.txt", 1, 4.0, vec![], None);
        assert_eq!(result["job_id"], "parent");
        assert_eq!(result["source"], "input.txt");
        assert_eq!(result["worker"], "coordinator");
        assert_eq!(result["worker_request_id"], "parent");
        assert_eq!(result["completion"]["state"], "degraded");
        assert_eq!(result["decision"], "review");
    }

    #[test]
    fn explicitly_requested_categories_require_per_chunk_coverage() {
        let requested = ["injection".to_owned()].into_iter().collect();
        for categories in [Some(json!({})), None] {
            let chunk = split_text("parent", Arc::from("hello"), 4096)
                .into_iter()
                .next()
                .unwrap();
            let mut job = benign();
            match categories {
                Some(categories) => job["categories"] = categories,
                None => {
                    job.as_object_mut().unwrap().remove("categories");
                }
            }
            let mut ledger = TextLedger::default();
            ledger.insert(chunk, job).unwrap();
            let result = ledger.finish("parent", "input.txt", 1, 4.0, vec![], Some(&requested));
            assert_eq!(result["completion"]["state"], "degraded");
            assert_eq!(result["decision"], "review");
        }
    }
    #[test]
    fn complete_benign_text_over_four_kib_is_allow() {
        let chunks = split_text("p", Arc::from("a".repeat(9000)), 4096);
        let count = chunks.len();
        assert_eq!(count, 3);
        let mut ledger = TextLedger::default();
        for chunk in chunks {
            ledger.insert(chunk, benign()).unwrap();
        }
        let result = ledger.finish("p", "text", count, 20.0, vec![], None);
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["completion"]["state"], "complete");
    }
    #[test]
    fn merge_preserves_evidence_from_both_risky_chunks_and_offsets() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        for (index, chunk) in chunks.into_iter().enumerate() {
            ledger.insert(chunk,json!({"status":"completed","decision":"block","completion":{"state":"complete"},"categories":{"threat":{"accepted":true,"confidence":if index==0 {0.99} else {0.7},"evidence_spans":[{"start":1,"end":3}],"decision_evidence":{"spans":[{"span":{"start":1,"end":3}}]}}}})).unwrap();
        }
        let result = ledger.finish("p", "text", 2, 12.0, vec![], None);
        assert_eq!(result["decision"], "block");
        assert_eq!(result["completion"]["state"], "complete");
        let spans = result["categories"]["threat"]["evidence_spans"]
            .as_array()
            .unwrap();
        assert_eq!(spans.len(), 2);
        assert!(spans.contains(&json!({"start":1,"end":3})));
        assert!(spans.contains(&json!({"start":5,"end":7})));
        assert_eq!(
            result["categories"]["threat"]["decision_evidence"]["spans"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    #[test]
    fn incomplete_coverage_never_allows() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        ledger.insert(chunks[0].clone(), benign()).unwrap();
        let result = ledger.finish("p", "text", 2, 0.0, vec![], None);
        assert_eq!(result["decision"], "review");
        assert_eq!(result["completion"]["state"], "degraded");
    }
    #[test]
    fn transport_timings_sum_work_while_total_is_parent_wall_time() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        for chunk in chunks {
            ledger.insert(chunk, benign()).unwrap();
        }
        let job = ledger.finish("p", "text", 2, 35.0, vec![], None);
        assert_eq!(job["timings"]["queue_wait_ms"], 10.0);
        assert_eq!(job["timings"]["worker_submit_ms"], 20.0);
        assert_eq!(job["timings"]["total_ms"], 35.0);
    }
    #[test]
    fn second_utf8_chunk_shifts_byte_and_character_positions_independently() {
        let text: Arc<str> = Arc::from("ä🌍öAB");
        let chunks = split_text("p", text.clone(), 6);
        assert_eq!((chunks[1].start, chunks[1].start_char), (6, 2));
        let mut ledger = TextLedger::default();
        ledger.insert(chunks[0].clone(), benign()).unwrap();
        let mut detected = benign();
        detected["decision"] = json!("block");
        detected["categories"]["threat"]["accepted"] = json!(true);
        detected["categories"]["threat"]["evidence_spans"] = json!([{
            "start":2,"end":3,"start_byte":2,"end_byte":3,"start_char":1,"end_char":2
        }]);
        ledger.insert(chunks[1].clone(), detected).unwrap();
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        let span = &result["categories"]["threat"]["evidence_spans"][0];
        let byte = text.find('A').unwrap();
        let character = text[..byte].chars().count();
        assert_eq!(span["start"], byte);
        assert_eq!(span["end"], byte + 1);
        assert_eq!(span["start_byte"], byte);
        assert_eq!(span["end_byte"], byte + 1);
        assert_eq!(span["start_char"], character);
        assert_eq!(span["end_char"], character + 1);
    }
    #[test]
    fn independent_local_chunk_ids_are_global_and_references_stay_consistent() {
        let chunks = split_text("p", Arc::from("abcdefgh"), 4);
        let mut ledger = TextLedger::default();
        for chunk in chunks {
            let mut result = benign();
            result["decision"] = json!("block");
            result["categories"]["threat"]["accepted"] = json!(true);
            result["categories"]["threat"]["decision_evidence"] = json!({
                "contributors":[{"chunk_id":0,"span":{"start":0,"end":1}}],
                "decisive_chunks":[{"chunk_id":0,"span":{"start":0,"end":1}}]
            });
            ledger.insert(chunk, result).unwrap();
        }
        let result = ledger.finish("p", "text", 2, 1.0, vec![], None);
        let evidence = &result["categories"]["threat"]["decision_evidence"];
        let contributors = evidence["contributors"].as_array().unwrap();
        let references = evidence["decisive_chunks"].as_array().unwrap();
        assert_eq!(contributors.len(), 2);
        assert_eq!(references.len(), 2);
        assert_ne!(contributors[0]["chunk_id"], contributors[1]["chunk_id"]);
        for reference in references {
            let row = contributors
                .iter()
                .find(|row| row["chunk_id"] == reference["chunk_id"])
                .unwrap();
            assert_eq!(row["span"], reference["span"]);
        }
        assert_eq!(contributors[0]["span"]["start"], 0);
        assert_eq!(contributors[1]["span"]["start"], 4);
    }
}
