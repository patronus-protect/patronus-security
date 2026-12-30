use super::*;

pub(super) async fn collect_events(
    state: AppState,
    mut job: Job,
    lease: Arc<WorkerLease>,
    request_id: String,
    submitted: Instant,
    dispatched: Instant,
) {
    let job_id = job.job_id.clone();
    let completed = tokio::time::timeout(
        Duration::from_secs(ACTIVE_TTL_SECS - 10),
        collect_events_inner(
            &state,
            &mut job,
            &lease.worker,
            &request_id,
            submitted,
            dispatched,
        ),
    )
    .await
    .unwrap_or(false);
    if completed {
        lease.finished();
    } else {
        lease.quarantine();
        tracing::error!(job_id, worker = %lease.worker.name, "worker completion unknown; worker quarantined until idle fence");
        // Quarantine immediately; Redis cleanup must not hold this worker lease.
        drop(lease);
        job.status = "failed".into();
        job.completion = Some(json!({"state":"failed", "failures":[{
            "stage":"entrypoint", "kind":"worker_stream_interrupted",
            "message":"Worker did not report completion", "retryable":true
        }]}));
        job.decision = Some("review".into());
        let _ = save_job(&state, &job).await;
    }
    // The shared lease stays held until every job from this submission finishes.
}

pub(super) async fn collect_events_inner(
    state: &AppState,
    job: &mut Job,
    worker: &WorkerConfig,
    request_id: &str,
    submitted: Instant,
    dispatched: Instant,
) -> bool {
    let job_id = job.job_id.clone();
    let started = Instant::now();
    let url = format!(
        "{}/v1/scan/{request_id}/events",
        worker.url.trim_end_matches('/')
    );
    let response = match state
        .client
        .get(url)
        .bearer_auth(&state.worker_token)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => response,
        Ok(response) => {
            tracing::warn!(job_id, status = %response.status(), "worker event stream rejected");
            return false;
        }
        Err(error) => {
            tracing::warn!(job_id, %error, "worker event stream failed");
            return false;
        }
    };

    tracing::debug!(job_id, worker = %worker.name, worker_events_connected_ms = started.elapsed().as_secs_f64() * 1_000.0, "worker event stream connected");

    let mut frames = sse::Frames::default();
    let mut stream = response.bytes_stream();
    let mut event_count = 0usize;
    let mut progress_dirty = false;
    // Every result of each category so far; `job.categories` lists their merge.
    let mut received = HashMap::new();
    let mut progress_flush = tokio::time::interval(Duration::from_millis(100));
    progress_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let chunk = tokio::select! {
            chunk = stream.next() => match chunk {
                Some(chunk) => chunk,
                None => break,
            },
            _ = progress_flush.tick(), if progress_dirty => {
                if save_job(state, job).await.is_err() {
                    return false;
                }
                progress_dirty = false;
                continue;
            }
        };
        let Ok(chunk) = chunk else { break };
        for frame in frames.push(&chunk) {
            let event = frame.lines().find_map(|line| line.strip_prefix("event: "));
            let data = frame
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .and_then(|data| serde_json::from_str::<Value>(data).ok());
            let (Some(event), Some(data)) = (event, data) else {
                continue;
            };
            event_count += 1;
            if matches!(event, "result" | "provisional") {
                job.timings.observe(&data);
            }
            match event {
                "progress" => {
                    if let Some(category) = data.get("category").and_then(Value::as_str) {
                        job.progress.insert(category.to_string(), data);
                    }
                }
                "result" => {
                    if let Some(category) = data.get("category").and_then(Value::as_str) {
                        if let Some(model) = data.get("model").and_then(Value::as_str) {
                            job.record_detector(category, model);
                        }
                        tracing::debug!(
                            job_id,
                            worker = %worker.name,
                            category,
                            level = data.get("level").and_then(|value| value.as_str()).unwrap_or("unknown"),
                            model = data.get("model").and_then(|value| value.as_str()).unwrap_or("unknown"),
                            reported_duration_ms = data.get("duration_ms").and_then(|value| value.as_f64()).unwrap_or_default(),
                            event_elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0,
                            "worker result received"
                        );
                        if let Err(error) = record_result(
                            &mut received,
                            &mut job.categories,
                            &mut job.routing,
                            &data,
                        ) {
                            tracing::warn!(job_id, category, %error, "worker result not readable");
                        }
                    }
                }
                "finished" => {
                    job.completion = data.get("completion").cloned();
                    job.status = if data.pointer("/completion/state").and_then(Value::as_str)
                        == Some("failed")
                    {
                        "failed".to_string()
                    } else {
                        "completed".to_string()
                    };
                    job.decision = Some(final_decision(job));
                    job.timings.worker_ms = Some(dispatched.elapsed().as_secs_f64() * 1000.0);
                    job.timings.total_ms = Some(submitted.elapsed().as_secs_f64() * 1000.0);
                }
                _ => {}
            }
            if event == "progress" {
                progress_dirty = true;
                continue;
            }
            if save_job(state, job).await.is_err() {
                return false;
            }
            progress_dirty = false;
            if event == "finished" {
                tracing::debug!(job_id, worker = %worker.name, worker_events_finished_ms = started.elapsed().as_secs_f64() * 1_000.0, event_count, "worker event stream finished");
                return true;
            }
        }
    }
    false
}

/// Add one worker result to `received` and list its category's final result
/// in `categories`: the results so far merged by [`patronus_ark::final_results`],
/// as the synchronous reports list them. The text's `routing` (with routing
/// on, the worker sends it on one L1 result) goes to `routing`, the job's.
fn record_result(
    received: &mut HashMap<String, Vec<patronus_ark::SecurityScanResult>>,
    categories: &mut HashMap<String, Value>,
    routing: &mut Option<Value>,
    data: &Value,
) -> Result<(), serde_json::Error> {
    let mut result: patronus_ark::SecurityScanResult = serde_json::from_value(data.clone())?;
    if let Some(text) = result.routing.take() {
        *routing = Some(serde_json::to_value(text)?);
    }
    let category = result.category.clone();
    let results = received.entry(category.clone()).or_default();
    results.push(result);
    match patronus_ark::final_results(results.clone()).pop() {
        Some(merged) => {
            categories.insert(category, compact_result(&serde_json::to_value(merged)?));
        }
        None => {
            categories.remove(&category);
        }
    }
    Ok(())
}

pub(super) fn compact_result(result: &Value) -> Value {
    let decision_evidence = result
        .get("decision_evidence")
        .filter(|evidence| !evidence.is_null())
        .cloned()
        .or_else(|| {
            result
                .pointer("/decision/decision_evidence")
                .filter(|evidence| !evidence.is_null())
                .cloned()
        })
        .or_else(|| {
            result
                .pointer("/decision/decision_candidate/chunk_evidence")
                .filter(|evidence| !evidence.is_null())
                .cloned()
        })
        .or_else(|| {
            result
                .get("layers")
                .and_then(Value::as_array)
                .and_then(|layers| {
                    layers.iter().rev().find_map(|layer| {
                        layer
                            .pointer("/details/decision_evidence")
                            .filter(|evidence| !evidence.is_null())
                            .cloned()
                    })
                })
        })
        .or_else(|| l2_chunk_evidence(result));
    let mut compact = json!({
        "category": result.get("category"),
        "class_name": result.get("class_name"),
        "confidence": result.get("confidence"),
        "level": result.get("level"),
        "model": result.get("model"),
        "duration_ms": result.get("duration_ms"),
        "accepted": result.pointer("/decision/recommendation/accepted").and_then(Value::as_bool).unwrap_or(false),
        "final_result": result.pointer("/decision/final_result"),
        "decision_evidence": decision_evidence,
        "evidence_spans": result.get("evidence_spans").cloned().unwrap_or_else(|| json!([])),
        "label_scores": result.get("label_scores").cloned().unwrap_or_else(|| json!([])),
        "layers": result.get("layers").cloned().unwrap_or_else(|| json!([])),
    });
    for key in ["decision", "module_decision"] {
        if let Some(value) = result.get(key).filter(|value| !value.is_null()) {
            compact[key] = value.clone();
        }
    }
    // The L1 verdict detectors (Cat, Husky) keep their decision and verdict.
    let verdict_prefix = match result.get("category").and_then(Value::as_str) {
        Some("shell_command") => Some("shell"),
        Some("tool_call") => Some("tool"),
        _ => None,
    };
    if let Some(prefix) = verdict_prefix {
        if let Some(details) = result
            .get("layers")
            .and_then(Value::as_array)
            .and_then(|layers| layers.iter().find_map(|layer| layer.get("details")))
        {
            if let Some(decision) = details.get("decision").and_then(Value::as_str) {
                compact[format!("{prefix}_decision")] = json!(decision);
            }
            compact[format!("{prefix}_details")] =
                if serde_json::to_vec(details).is_ok_and(|bytes| bytes.len() <= 65_536) {
                    details.clone()
                } else {
                    json!({"truncated": true})
                };
        }
    }
    compact
}

fn l2_chunk_evidence(result: &Value) -> Option<Value> {
    let class_name = result.get("class_name")?.as_str()?;
    if matches!(class_name, "benign" | "safe") {
        return None;
    }
    let chunks = result
        .get("layers")?
        .as_array()?
        .iter()
        .rev()
        .find_map(|layer| layer.pointer("/details/l2_chunk_outputs")?.as_array())?;
    let contributors = chunks
        .iter()
        .enumerate()
        .filter(|(_, chunk)| chunk.get("class_name").and_then(Value::as_str) == Some(class_name))
        .map(|(chunk_id, chunk)| {
            json!({
                "chunk_id": chunk_id,
                "span": chunk.get("span"),
                "source": "l2",
                "class_name": class_name,
                "confidence": chunk.get("confidence"),
            })
        })
        .collect::<Vec<_>>();
    let decisive_chunk = contributors.iter().max_by(|left, right| {
        left.get("confidence")
            .and_then(Value::as_f64)
            .partial_cmp(&right.get("confidence").and_then(Value::as_f64))
            .unwrap_or(std::cmp::Ordering::Equal)
    })?;
    Some(json!({
        "stage": "l2",
        "contributors": contributors,
        "decisive_chunks": [decisive_chunk],
    }))
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    /// A category's L1 finding stays its answer when a higher level clears
    /// it later, as in the synchronous reports; a result that waits for L3 is
    /// listed until that L3 answers, so a failed L3 job keeps its answer.
    #[test]
    fn a_lower_level_finding_outlives_a_later_clear_answer() {
        let result = |level: &str, class_name: &str, model: &str, layer_type: &str| {
            json!({
                "request_id": "rq-1", "category": "injection", "class_name": class_name,
                "confidence": 0.9, "level": level, "model": model, "duration_ms": 1.0,
                "evidence_spans": [], "label_scores": [],
                "layers": [{"level": level, "layer_type": layer_type, "class_name": class_name,
                    "confidence": 0.9, "matched": true, "duration_ms": 1.0,
                    "thresholds": {}, "details": {}}]
            })
        };
        let (mut received, mut categories, mut routing) = (HashMap::new(), HashMap::new(), None);
        let mut pending = result("L2", "benign", "wolf-defender-small", "onnx");
        pending["layers"][0]["level"] = json!("L3");
        pending["layers"][0]["layer_type"] = json!("l3_pending");
        record_result(&mut received, &mut categories, &mut routing, &pending).unwrap();
        assert_eq!(categories["injection"]["level"], json!("L2"));
        for data in [
            result(
                "L1",
                "instruction_override",
                "native:injection_l1",
                "native",
            ),
            result("L3", "benign", "wolf-defender-small", "onnx"),
        ] {
            record_result(&mut received, &mut categories, &mut routing, &data).unwrap();
        }
        assert_eq!(categories.len(), 1);
        let injection = &categories["injection"];
        assert_eq!(
            (
                &injection["class_name"],
                &injection["level"],
                &injection["model"]
            ),
            (
                &json!("instruction_override"),
                &json!("L1"),
                &json!("native:injection_l1")
            )
        );
    }

    /// The `routing` a result carries goes to the job, not into the
    /// category's compact result; results without it leave it unchanged.
    #[test]
    fn routing_goes_to_the_job() {
        let text_routing = json!({
            "labels": {"topics": ["legal"], "form": "user_request", "contains_document": false,
                       "format": "prose", "surface": "other", "markers": []},
            "p": {"topics": {"legal": 0.8}, "form": 0.9, "contains_document": 0.1,
                  "format": {"prose": 1.0}, "surface": {"other": 1.0}, "text_kind": 0.9},
            "text_kind": "general"
        });
        let result = |routing: Option<&Value>| {
            let mut result = json!({
                "request_id": "rq-1", "category": "injection", "class_name": "benign",
                "confidence": 0.9, "level": "L1", "model": "native:injection_l1",
                "duration_ms": 1.0, "evidence_spans": [], "label_scores": [], "layers": []
            });
            if let Some(routing) = routing {
                result["routing"] = routing.clone();
            }
            result
        };
        let (mut received, mut categories, mut routing) = (HashMap::new(), HashMap::new(), None);
        record_result(&mut received, &mut categories, &mut routing, &result(None)).unwrap();
        assert!(routing.is_none());
        let routed = result(Some(&text_routing));
        record_result(&mut received, &mut categories, &mut routing, &routed).unwrap();
        record_result(&mut received, &mut categories, &mut routing, &result(None)).unwrap();
        assert_eq!(routing, Some(text_routing));
        assert!(categories["injection"].get("routing").is_none());
    }

    /// The compact job result keeps the layers and label scores of the
    /// category's final result next to its cascade decision.
    #[test]
    fn compact_result_keeps_layers_label_scores_and_module_decision() {
        let layer = json!({"level": "L2", "layer_type": "ntdb_l2", "class_name": "attack",
            "confidence": 0.97, "matched": true, "duration_ms": 3.0, "thresholds": {},
            "details": {}});
        let label_scores = json!([{"label": "attack", "confidence": 0.97, "matched": true}]);
        let compact = compact_result(&json!({
            "category": "injection", "class_name": "attack", "confidence": 0.97,
            "level": "L2", "model": "ntdb", "evidence_spans": [],
            "label_scores": label_scores, "layers": [layer],
            "module_decision": {"module": "injection", "outcome": "detected",
                "decided_by": "l2", "score": 0.97}
        }));
        assert_eq!(compact["layers"], json!([layer]));
        assert_eq!(compact["label_scores"], label_scores);
        assert_eq!(compact["module_decision"]["decided_by"], "l2");
        let bare = compact_result(&json!({"category": "pii"}));
        assert_eq!(
            (&bare["layers"], &bare["label_scores"]),
            (&json!([]), &json!([]))
        );
    }

    /// The classifier decision envelope reaches the gateway's compact result
    /// whole, so a coordinator's `/v1/scan/sync` answer can list it as a
    /// worker's does.
    #[test]
    fn compact_result_keeps_the_decision_envelope() {
        let envelope = json!({"schema_version": "1", "final_result":
            {"class_name": "attack", "confidence": 0.9, "source": "l1"},
            "decision_candidate": null, "candidates": [],
            "recommendation": {"accepted": true, "final_arbitration": "l1",
                "operating_point": "default", "acceptance_threshold": 0.5},
            "terminality": {"terminal": true}, "provenance": {"producer": "l1"}});
        let compact = compact_result(&json!({"category": "injection", "decision": envelope}));
        assert_eq!(compact["decision"], envelope);
        assert_eq!(compact["accepted"], true);
        assert!(compact_result(&json!({"category": "pii"}))
            .get("decision")
            .is_none());
    }

    #[test]
    fn compact_result_keeps_cat_verdict_and_cascade_decision() {
        let result = json!({
            "category": "shell_command", "class_name": "shell_risk", "confidence": 0.8,
            "level": "L1", "model": "cat-shell-risk-commander", "evidence_spans": [],
            "module_decision": {"module":"shell_command","outcome":"detected","decided_by":"heuristic","score":0.8},
            "layers": [{"details": {"decision":"ask","decision_score":1.5,"verdict":{"version":"patronus.verdict/1"}}}]
        });
        let compact = compact_result(&result);
        assert_eq!(compact["module_decision"]["outcome"], "detected");
        assert_eq!(compact["shell_decision"], "ask");
        assert_eq!(
            compact["shell_details"]["verdict"]["version"],
            "patronus.verdict/1"
        );
        let other = compact_result(&json!({"category":"pii","evidence_spans":[]}));
        assert!(other.get("module_decision").is_none());
        assert!(other.get("shell_details").is_none());
        assert!(other.get("tool_details").is_none());
        // Husky's verdict is kept the same way.
        let tool = compact_result(&json!({
            "category": "tool_call", "class_name": "tool_risk", "evidence_spans": [],
            "layers": [{"details": {"decision":"block","verdict":{"decision":"block"}}}]
        }));
        assert_eq!(tool["tool_decision"], "block");
        assert_eq!(tool["tool_details"]["verdict"]["decision"], "block");
        assert!(tool.get("shell_details").is_none());
    }
}
