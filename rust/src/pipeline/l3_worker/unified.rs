// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::assets::UNIFIED_L3_ASSET;
use crate::cache::{
    decision_output, CacheCoordinator, CacheKey, CacheNamespace, CacheSource, CachedHeadOutput,
    CachedModelOutput, HistoricalSimilarityCache, SimilarityDecision,
};
use crate::ml::unified_onnx::{
    UnifiedHeadOutput, UnifiedModelOutput, UnifiedRawModelOutput, UNIFIED_MODEL,
};
use crate::{L3ClusteringStrategy, SecurityLevel, SecurityScanResult};
#[cfg(feature = "test-util")]
use crate::{L3Strategy, ScanExecution};

use super::super::l3_routing::{job_priority, priority_index, ttl_ms, CANCEL_READ_PRIORITY};
use super::super::{
    degraded_result, error_layer, l3_metadata_layer, timeout_layer, L3_ERROR, L3_TIMEOUT,
};
#[cfg(feature = "test-util")]
use super::RequestRegistry;
use super::{
    elapsed_ms, finish_cancelled, finish_job, L3JobSpec, L3Worker, L3WorkerInput, L3WorkerJob,
    L3WorkerState, UnifiedModelHandle,
};
use crate::pipeline::decision_thresholds::arbitrate_l3_l2;
use crate::pipeline::decision_thresholds::{arbitrate_joint_v3, JointV3L3Chunk};
use crate::pipeline::l3_engine::{execute_l3_plan, L3ExecutionAdapter, L3ResolvedKind};
use crate::pipeline::l3_schedule::SelectedL3Chunk;
use crate::pipeline::strategy::chunk_aggregation;
use crate::L3AggregationStrategy;
use patronus_ark_core::cascade::{aggregate_decision_index, ChunkDecision, HeadDecisionState};

mod key;

#[cfg(test)]
use key::unified_key;
pub(super) use key::{cache_key_for_job, run_key_for_job};
use key::{unified_cache_key, unified_run_key};

type UnifiedChunkScore = (
    usize,
    crate::ml::ntdb_executor::ByteSpan,
    String,
    Vec<crate::LabelScore>,
);
type UnifiedChunkScoresByHead = HashMap<String, Vec<UnifiedChunkScore>>;

#[allow(clippy::large_enum_variant)]
pub(super) enum UnifiedRunState {
    Running { subscribers: Vec<L3JobSpec> },
    Completed(UnifiedRunResult),
    Failed(UnifiedRunFailure),
}

#[derive(Clone)]
pub(super) struct UnifiedRunResult {
    output: UnifiedModelOutput,
    duration_ms: f64,
    queue_wait_ms: f64,
    chunk_count: usize,
    inferred_chunks: usize,
    propagated_chunks: usize,
    planned_l3_chunks: usize,
    resolved_chunks: usize,
    total_effective_chunks: usize,
    head_early_exits: HashSet<String>,
    resolved_chunks_by_head: HashMap<String, usize>,
    total_chunks_by_head: HashMap<String, usize>,
    cache_hits: usize,
    clustering: L3ClusteringStrategy,
    physical_job_id: u64,
    chunk_trace: Option<Vec<serde_json::Value>>,
    chunk_scores_by_head: UnifiedChunkScoresByHead,
}

#[derive(Clone)]
struct UnifiedChunkOutput {
    chunk_index: usize,
    output: UnifiedModelOutput,
    allowed_heads: HashSet<String>,
}

struct UnifiedHeadChunkPlan {
    heads_by_chunk: Vec<HashSet<String>>,
    l3_chunks_by_head: HashMap<String, usize>,
    rank_by_chunk: Vec<HashMap<String, (usize, f32)>>,
}

#[derive(Clone)]
pub(super) enum UnifiedRunFailure {
    Timeout {
        queued_ms: f64,
        timeout_ms: u64,
        reason: &'static str,
    },
    Error {
        queued_ms: f64,
        ttl_ms: u64,
        error: String,
    },
}

#[derive(Clone)]
struct UnifiedCacheEntry {
    result: UnifiedRunResult,
    expires_at: Instant,
    bytes: usize,
    /// The number the cache gave this keeping of the run (from `UnifiedCache::kept`): its
    /// place in the queue carries the same.
    kept: u64,
}

/// How long a completed unified run is kept.
const UNIFIED_CACHE_TTL: Duration = Duration::from_secs(60 * 60);

/// Completed unified runs, each kept for [`UNIFIED_CACHE_TTL`] within the gateway's memory
/// cache bounds (`cache.memory_max_entries`, `cache.memory_max_bytes`). Every run is kept
/// as long, so the order runs were kept in is the order they expire in: making room and
/// sweeping drop the oldest from the front, without a scan of the cache.
#[derive(Default)]
pub(super) struct UnifiedCache {
    entries: HashMap<String, UnifiedCacheEntry>,
    /// Keys in the order they were kept, with their expiry and the number of that keeping; a
    /// place whose number is not its key's entry's (the key was kept again or removed) is
    /// stale and skipped. Stale places never outnumber the live ones for long: the queue is
    /// compacted when they do.
    order: VecDeque<(String, u64, Instant)>,
    bytes: usize,
    /// Keepings so far: each run kept gets the next number.
    kept: u64,
}

impl UnifiedCache {
    /// Keep `result` under `key` until `now` plus the TTL: none when a bound is 0 or the
    /// run alone is over the byte bound, else the oldest runs make room.
    fn insert(
        &mut self,
        key: String,
        result: &UnifiedRunResult,
        now: Instant,
        bounds: crate::cache::MemoryCacheConfig,
    ) {
        let bytes = key.len() + result.estimated_bytes();
        if bounds.max_entries == 0 || bounds.max_bytes == 0 || bytes > bounds.max_bytes {
            return;
        }
        self.remove(&key);
        self.remove_expired(now);
        while self.entries.len() >= bounds.max_entries || self.bytes + bytes > bounds.max_bytes {
            if !self.drop_oldest() {
                break;
            }
        }
        let expires_at = now + UNIFIED_CACHE_TTL;
        self.kept += 1;
        self.order.push_back((key.clone(), self.kept, expires_at));
        self.bytes += bytes;
        self.entries.insert(
            key,
            UnifiedCacheEntry {
                result: result.clone(),
                expires_at,
                bytes,
                kept: self.kept,
            },
        );
        // A key kept again (a hot run) leaves its old place behind: drop the stale places once
        // they outnumber the live ones, so the queue stays within twice the cache.
        if self.order.len() > 2 * self.entries.len() {
            let entries = &self.entries;
            self.order
                .retain(|(key, kept, _)| entries.get(key).is_some_and(|entry| entry.kept == *kept));
        }
    }

    /// The run kept under `key`, unless it expired by `now` (then it is dropped).
    fn get(&mut self, key: &str, now: Instant) -> Option<UnifiedRunResult> {
        match self.entries.get(key) {
            Some(entry) if entry.expires_at > now => Some(entry.result.clone()),
            Some(_) => {
                self.remove(key);
                None
            }
            None => None,
        }
    }

    /// Drop the runs expired by `now`.
    pub(super) fn remove_expired(&mut self, now: Instant) {
        while self
            .order
            .front()
            .is_some_and(|(_, _, expires_at)| *expires_at <= now)
        {
            self.drop_oldest();
        }
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    fn remove(&mut self, key: &str) {
        if let Some(entry) = self.entries.remove(key) {
            self.bytes -= entry.bytes;
        }
    }

    /// Drop the oldest place and its run when it is still the key's; `false` when no place is
    /// left.
    fn drop_oldest(&mut self) -> bool {
        let Some((key, kept, _)) = self.order.pop_front() else {
            return false;
        };
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.kept == kept)
        {
            self.remove(&key);
        }
        true
    }
}

impl UnifiedRunResult {
    /// A rough size of the run: its per-chunk scores and chunk trace, which grow with the text,
    /// its head outputs and per-head maps; the fixed fields count once. `memory_max_bytes` reads
    /// it, so everything a run holds counts.
    fn estimated_bytes(&self) -> usize {
        let scores = |scores: &[crate::LabelScore]| {
            scores
                .iter()
                .map(|score| std::mem::size_of::<crate::LabelScore>() + score.label.len())
                .sum::<usize>()
        };
        let heads = self
            .output
            .heads
            .iter()
            .map(|(name, head)| name.len() + head.class_name.len() + scores(&head.label_scores))
            .sum::<usize>();
        let chunks = self
            .chunk_scores_by_head
            .iter()
            .map(|(head, chunks)| {
                head.len()
                    + chunks
                        .iter()
                        .map(|(_, _, class, labels)| {
                            std::mem::size_of::<UnifiedChunkScore>() + class.len() + scores(labels)
                        })
                        .sum::<usize>()
            })
            .sum::<usize>();
        let per_head = self
            .head_early_exits
            .iter()
            .map(|head| std::mem::size_of::<String>() + head.len())
            .chain(
                self.resolved_chunks_by_head
                    .keys()
                    .chain(self.total_chunks_by_head.keys())
                    .map(|head| std::mem::size_of::<(String, usize)>() + head.len()),
            )
            .sum::<usize>();
        let trace = self
            .chunk_trace
            .iter()
            .flatten()
            .map(json_bytes)
            .sum::<usize>();
        std::mem::size_of::<Self>() + heads + chunks + per_head + trace
    }
}

/// A rough size of a JSON value in memory: each value and the text of its strings and keys.
fn json_bytes(value: &serde_json::Value) -> usize {
    std::mem::size_of::<serde_json::Value>()
        + match value {
            serde_json::Value::String(text) => text.len(),
            serde_json::Value::Array(items) => items.iter().map(json_bytes).sum(),
            serde_json::Value::Object(map) => map
                .iter()
                .map(|(key, item)| key.len() + json_bytes(item))
                .sum(),
            _ => 0,
        }
}

/// Model heads that serve a pipeline of another name. Inside a unified run every head
/// is named after its pipeline, so L2 candidates, the per-pipeline L3 policy (priority,
/// early exit, clustering) and the model output agree.
const RENAMED_HEADS: &[(&str, &str)] = &[("threat", "unsafe_action")];

fn add_pipeline_heads(output: &mut UnifiedModelOutput) {
    for &(model_head, pipeline) in RENAMED_HEADS {
        if let Some(head) = output.heads.remove(model_head) {
            output.heads.insert(pipeline.to_string(), head);
        }
    }
}

/// Answer `spec` from its pass: from the cache or a finished pass, else by
/// joining the running pass or starting one. A `cancel_l3` gate stops only
/// work that has not answered yet, so a job it cancelled still gets an answer
/// the pass already holds (a cached repeat publishes what the first scan
/// did) and otherwise ends as cancelled.
pub(super) fn enqueue(worker: &L3Worker, spec: L3JobSpec) {
    let run_key = unified_run_key(&spec);
    let cache_key = unified_cache_key(&spec);
    let cancelled = worker
        .state
        .requests
        .is_cancelled(&spec.request_id, spec.job_id);
    if let Some(mut result) = cached_unified_result(&worker.state, &cache_key) {
        result.duration_ms = 0.0;
        result.queue_wait_ms = 0.0;
        result.cache_hits = 1;
        worker
            .state
            .unified_runs
            .lock()
            .expect("unified run mutex poisoned")
            .insert(run_key, UnifiedRunState::Completed(result.clone()));
        let output = materialize_unified_result(&spec, &result);
        finish_job(&worker.state, spec.job_id, spec.request_id.clone(), output);
        return;
    }

    let mut runs = worker
        .state
        .unified_runs
        .lock()
        .expect("unified run mutex poisoned");
    if cancelled && !matches!(runs.get(&run_key), Some(UnifiedRunState::Completed(_))) {
        drop(runs);
        finish_cancelled(
            &worker.state,
            spec.job_id,
            spec.request_id,
            spec.fallback,
            &spec.execution,
        );
        return;
    }
    match runs.get_mut(&run_key) {
        Some(UnifiedRunState::Running { subscribers }) => {
            let cancel_read = spec.priority == CANCEL_READ_PRIORITY;
            subscribers.push(subscriber_spec(spec));
            drop(runs);
            if cancel_read {
                worker.raise_unified_physical(&run_key);
            }
            return;
        }
        Some(UnifiedRunState::Completed(result)) => {
            let result = result.clone();
            drop(runs);
            let output = materialize_unified_result(&spec, &result);
            finish_job(&worker.state, spec.job_id, spec.request_id.clone(), output);
            return;
        }
        Some(UnifiedRunState::Failed(failure)) => {
            let failure = failure.clone();
            drop(runs);
            let output = materialize_unified_failure(&spec, &failure);
            finish_job(&worker.state, spec.job_id, spec.request_id.clone(), output);
            return;
        }
        None => {
            runs.insert(
                run_key.clone(),
                UnifiedRunState::Running {
                    subscribers: vec![subscriber_spec(spec.clone())],
                },
            );
        }
    }
    drop(runs);

    let mut physical = spec;
    physical.category = UNIFIED_MODEL.to_string();
    physical.model = UNIFIED_MODEL.to_string();
    // The pass answers its subscribers' pipelines: it runs first when one
    // of them is a pipeline a `cancel_l3` gate reads.
    if physical.priority != CANCEL_READ_PRIORITY {
        physical.priority = job_priority(&physical.execution, UNIFIED_MODEL, UNIFIED_MODEL);
    }
    physical.ttl_ms = ttl_ms(physical.execution.l3_policy(), UNIFIED_MODEL, UNIFIED_MODEL);
    physical.inference_timeout_ms = physical.ttl_ms;
    worker.enqueue_unified_physical(physical, run_key, cache_key);
}

fn subscriber_spec(mut spec: L3JobSpec) -> L3JobSpec {
    spec.l3_candidates.clear();
    spec.l2_chunk_outputs = spec
        .l2_chunk_outputs
        .iter()
        .cloned()
        .map(|mut chunk| {
            chunk.embedding.clear();
            chunk.token_ids.clear();
            chunk
        })
        .collect::<Vec<_>>()
        .into();
    spec
}

/// Take the subscribers a `cancel_l3` gate cancelled off `request_id`'s
/// running passes: each ends as cancelled ([`super::cancelled_result`]). A
/// pass no subscriber is left for is dropped, its queued physical job too.
pub(super) fn cancel_subscribers(worker: &Arc<L3WorkerState>, request_id: &str) {
    let cancelled_jobs = worker.requests.cancelled_jobs(request_id);
    if cancelled_jobs.is_empty() {
        return;
    }
    let prefix = format!("{request_id}:");
    let (cancelled, dropped) = {
        let mut runs = worker
            .unified_runs
            .lock()
            .expect("unified run mutex poisoned");
        let mut cancelled = Vec::new();
        let mut dropped = Vec::new();
        for (run_key, run) in runs.iter_mut() {
            let UnifiedRunState::Running { subscribers } = run else {
                continue;
            };
            if !run_key.starts_with(&prefix) {
                continue;
            }
            let (gone, kept) = std::mem::take(subscribers)
                .into_iter()
                .partition::<Vec<_>, _>(|subscriber| cancelled_jobs.contains(&subscriber.job_id));
            *subscribers = kept;
            cancelled.extend(gone);
            if subscribers.is_empty() {
                dropped.push(run_key.clone());
            }
        }
        for run_key in &dropped {
            runs.remove(run_key);
        }
        (cancelled, dropped)
    };
    if !dropped.is_empty() {
        worker
            .jobs
            .lock()
            .expect("l3 job queue mutex poisoned")
            .retain(|job| {
                job.unified_run_key
                    .as_ref()
                    .is_none_or(|run_key| !dropped.contains(run_key))
            });
    }
    for subscriber in cancelled {
        finish_cancelled(
            worker,
            subscriber.job_id,
            subscriber.request_id,
            subscriber.fallback,
            &subscriber.execution,
        );
    }
}

/// Whether the physical pass `job` still has subscribers once the ones a
/// `cancel_l3` gate cancelled left it ([`cancel_subscribers`]).
pub(super) fn keeps_subscribers(worker: &Arc<L3WorkerState>, job: &L3WorkerJob) -> bool {
    cancel_subscribers(worker, &job.request_id);
    let run_key = run_key_for_job(job);
    matches!(
        worker
            .unified_runs
            .lock()
            .expect("unified run mutex poisoned")
            .get(&run_key),
        Some(UnifiedRunState::Running { .. })
    )
}

pub(super) fn remove_request(state: &L3WorkerState, request_id: &str) {
    let prefix = format!("{request_id}:");
    state
        .unified_runs
        .lock()
        .expect("unified run mutex poisoned")
        .retain(|key, _| !key.starts_with(&prefix));
}

pub(super) fn sweep_expired(state: &L3WorkerState) {
    if let Ok(model) = state.unified_model.try_lock() {
        if let Some(model) = model.as_ref() {
            if let Ok(mut model) = model.try_lock() {
                model.evict_expired();
            }
        }
    }
    if let Ok(mut cache) = state.unified_cache.try_lock() {
        cache.remove_expired(Instant::now());
    }
}

pub(super) fn execute(state: &L3WorkerState, job: L3WorkerJob) -> UnifiedRunOutcome {
    let queued_ms = elapsed_ms(job.enqueued_at);
    if queued_ms >= job.ttl_ms as f64 {
        return UnifiedRunOutcome::Failed(UnifiedRunFailure::Timeout {
            queued_ms,
            timeout_ms: job.ttl_ms,
            reason: "expired_before_inference",
        });
    }
    let model = state
        .unified_model
        .lock()
        .expect("unified model registry mutex poisoned")
        .clone();
    let Some(model) = model else {
        return UnifiedRunOutcome::Failed(UnifiedRunFailure::Error {
            queued_ms,
            ttl_ms: job.ttl_ms,
            error: "unified L3 model is not registered".to_string(),
        });
    };
    let exact_cache = Arc::clone(&state.exact_cache);
    let similarity_cache = Arc::clone(&state.similarity_cache);
    match run_unified_model_job(&job, model, exact_cache, similarity_cache) {
        Ok(result) => UnifiedRunOutcome::Completed(result),
        Err(error) => UnifiedRunOutcome::Failed(UnifiedRunFailure::Error {
            queued_ms: elapsed_ms(job.enqueued_at),
            ttl_ms: job.ttl_ms,
            error,
        }),
    }
}

#[allow(clippy::large_enum_variant)]
pub(super) enum UnifiedRunOutcome {
    Completed(UnifiedRunResult),
    Failed(UnifiedRunFailure),
}

fn run_unified_model_job(
    job: &L3WorkerJob,
    model: UnifiedModelHandle,
    exact_cache: Arc<CacheCoordinator>,
    similarity_cache: Arc<HistoricalSimilarityCache>,
) -> Result<UnifiedRunResult, String> {
    let queue_wait_ms = elapsed_ms(job.enqueued_at);
    let started = Instant::now();
    let chunks = planned_chunks(job)?;
    let selection_clustering = selection_clustering_for_job(job);
    let head_plan = unified_head_chunk_plan(&chunks, &job.l3_candidates, &job.category);
    let mut promoted_heads = head_plan
        .l3_chunks_by_head
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    promoted_heads.sort_by_key(|head| priority_index(job.execution.l3_policy(), head, head));
    let mut outputs = Vec::new();
    let mut physical_outputs = HashMap::<usize, UnifiedModelOutput>::new();
    let mut chunk_trace = l3_chunk_trace_enabled().then(Vec::new);
    let mut inferred_chunks = 0usize;
    let mut cache_hits = 0usize;
    let mut propagated_chunks = 0usize;
    let mut resolved_chunks = 0usize;
    let mut total_effective_chunks = 0usize;
    let mut head_early_exits = HashSet::new();
    let mut resolved_chunks_by_head = HashMap::new();
    let mut total_chunks_by_head = HashMap::new();

    for head in promoted_heads {
        let policy = job.execution.l3_policy().pipeline_policy(&head, &head);
        let mut head_entries = head_plan
            .heads_by_chunk
            .iter()
            .enumerate()
            .filter_map(|(index, heads)| {
                if !heads.contains(&head) {
                    return None;
                }
                let mut chunk = chunks[index].clone();
                if let Some((head_priority, priority)) = head_plan.rank_by_chunk[index].get(&head) {
                    chunk.head_priority = *head_priority;
                    chunk.priority = *priority;
                }
                if historical_unified_positive(&similarity_cache, &chunk, &head).is_some() {
                    chunk.head_priority = 0;
                    chunk.priority = 1.0;
                }
                Some((index, chunk))
            })
            .collect::<Vec<_>>();
        if policy.clustering == L3ClusteringStrategy::Disabled {
            head_entries.sort_by_key(|(_, chunk)| chunk.source_order);
        } else {
            head_entries.sort_by(|left, right| {
                left.1
                    .head_priority
                    .cmp(&right.1.head_priority)
                    .then_with(|| right.1.priority.total_cmp(&left.1.priority))
                    .then_with(|| left.1.source_order.cmp(&right.1.source_order))
            });
        }
        let global_indices = head_entries
            .iter()
            .map(|(index, _)| *index)
            .collect::<Vec<_>>();
        if global_indices.is_empty() {
            continue;
        }
        let head_chunks = head_entries
            .into_iter()
            .map(|(_, chunk)| chunk)
            .collect::<Vec<_>>();
        let aggregation = policy
            .aggregation
            .clone()
            .or_else(|| unified_head_aggregation(&head))
            .unwrap_or_else(|| chunk_aggregation(&head, &head));
        let safe_class = unified_safe_class(&head);
        let head_total = head_chunks.len();
        total_effective_chunks = total_effective_chunks.max(head_total);
        total_chunks_by_head.insert(head.clone(), head_total);
        let decision = HeadDecisionState::new(
            aggregation.clone(),
            safe_class,
            policy.early_exit,
            head_total,
        );
        let mut adapter = UnifiedExecutionAdapter {
            head: &head,
            model: &model,
            exact_cache: &exact_cache,
            similarity_cache: &similarity_cache,
            backend: job.execution.backend(),
            onnx_runtime_options: job.execution.onnx_runtime_options(),
            chunks: &chunks,
            head_chunks: &head_chunks,
            global_indices: &global_indices,
            physical_outputs: &mut physical_outputs,
            outputs: &mut outputs,
            trace: &mut chunk_trace,
            decision,
            aggregation,
            safe_class,
            physical_inferred_chunks: &mut inferred_chunks,
            cache_hits: &mut cache_hits,
            propagated_chunks: &mut propagated_chunks,
        };
        let summary = execute_l3_plan(&head_chunks, &policy, &mut adapter)?;
        resolved_chunks = resolved_chunks.max(adapter.decision.observed_chunks());
        resolved_chunks_by_head.insert(head.clone(), adapter.decision.observed_chunks());
        if summary.stopped_early {
            head_early_exits.insert(head.clone());
        }
    }

    let chunk_scores_by_head = unified_chunk_scores(&chunks, &outputs);
    Ok(UnifiedRunResult {
        output: aggregate_unified_outputs(outputs, Some(job.execution.l3_policy()))?,
        duration_ms: started.elapsed().as_secs_f64() * 1_000.0,
        queue_wait_ms,
        chunk_count: chunks.len(),
        inferred_chunks,
        propagated_chunks,
        planned_l3_chunks: chunks.len(),
        resolved_chunks,
        total_effective_chunks,
        head_early_exits,
        resolved_chunks_by_head,
        total_chunks_by_head,
        cache_hits,
        clustering: selection_clustering,
        physical_job_id: job.job_id,
        chunk_trace,
        chunk_scores_by_head,
    })
}

fn candidate_head_names(
    candidates: &[crate::ml::ntdb_executor::L3Candidate],
    fallback_head: &str,
) -> HashSet<String> {
    let mut heads = HashSet::new();
    for candidate in candidates {
        for head in candidate.source_pipeline.split(',').map(str::trim) {
            if !head.is_empty() {
                heads.insert(head.to_string());
            }
        }
    }
    if heads.is_empty() && !fallback_head.is_empty() {
        heads.insert(fallback_head.to_string());
    }
    heads
}

pub(super) fn selection_clustering_for_spec(spec: &L3JobSpec) -> L3ClusteringStrategy {
    selection_clustering(
        &spec.l3_candidates,
        &spec.category,
        spec.execution.l3_policy(),
    )
}

fn selection_clustering_for_job(job: &L3WorkerJob) -> L3ClusteringStrategy {
    selection_clustering(&job.l3_candidates, &job.category, job.execution.l3_policy())
}

fn selection_clustering(
    candidates: &[crate::ml::ntdb_executor::L3Candidate],
    fallback_head: &str,
    policy: &crate::L3SchedulerPolicy,
) -> L3ClusteringStrategy {
    candidate_head_names(candidates, fallback_head)
        .iter()
        .map(|head| policy.pipeline_policy(head, head).clustering)
        .find(|clustering| {
            matches!(
                clustering,
                L3ClusteringStrategy::Representative | L3ClusteringStrategy::VerifyRepresentative
            )
        })
        .unwrap_or(policy.clustering)
}

fn planned_chunks(job: &L3WorkerJob) -> Result<Vec<SelectedL3Chunk>, String> {
    match &job.input {
        L3WorkerInput::PlannedChunks(chunks) => Ok(chunks.clone()),
        L3WorkerInput::Text(_) => Err("unified L3 job is missing planned chunks".to_string()),
    }
}

struct UnifiedExecutionAdapter<'a> {
    head: &'a str,
    model: &'a UnifiedModelHandle,
    exact_cache: &'a Arc<CacheCoordinator>,
    similarity_cache: &'a Arc<HistoricalSimilarityCache>,
    backend: crate::ExecutionBackend,
    onnx_runtime_options: crate::OnnxRuntimeOptions,
    chunks: &'a [SelectedL3Chunk],
    head_chunks: &'a [SelectedL3Chunk],
    global_indices: &'a [usize],
    physical_outputs: &'a mut HashMap<usize, UnifiedModelOutput>,
    outputs: &'a mut Vec<UnifiedChunkOutput>,
    trace: &'a mut Option<Vec<serde_json::Value>>,
    decision: HeadDecisionState,
    aggregation: L3AggregationStrategy,
    safe_class: &'static str,
    physical_inferred_chunks: &'a mut usize,
    cache_hits: &'a mut usize,
    propagated_chunks: &'a mut usize,
}

impl L3ExecutionAdapter for UnifiedExecutionAdapter<'_> {
    type Output = UnifiedModelOutput;

    fn infer(&mut self, chunk_index: usize) -> Result<Self::Output, String> {
        let global_index = self.global_indices[chunk_index];
        let mut exact_cache_hit = false;
        let mut similarity_propagated = false;
        let (output, inferred) =
            unified_physical_output(self.physical_outputs, global_index, || {
                let (output, cache_hit, propagated) = infer_unified_exact(
                    self.model,
                    self.exact_cache,
                    self.similarity_cache,
                    &self.head_chunks[chunk_index],
                    self.head,
                    self.backend,
                    self.onnx_runtime_options,
                )?;
                exact_cache_hit = cache_hit;
                similarity_propagated = propagated;
                Ok(output)
            })?;
        if inferred {
            *self.physical_inferred_chunks += 1;
            if exact_cache_hit {
                *self.cache_hits += 1;
            }
            if similarity_propagated {
                *self.propagated_chunks += 1;
                // A propagated output is authoritative only for this head. Do
                // not let the physical-output reuse map suppress another head.
                self.physical_outputs.remove(&global_index);
            }
        }
        Ok(output)
    }

    fn combine_representatives(
        &self,
        representatives: &[(usize, Self::Output)],
    ) -> Option<Self::Output> {
        let head_outputs = representatives
            .iter()
            .map(|(_, output)| output.heads.get(self.head))
            .collect::<Option<Vec<_>>>()?;
        let decisions = head_outputs
            .iter()
            .map(|output| ChunkDecision {
                class_name: &output.class_name,
                confidence: output.confidence,
            })
            .collect::<Vec<_>>();
        let selected = aggregate_decision_index(&decisions, &self.aggregation, self.safe_class)?;
        Some(representatives[selected].1.clone())
    }

    fn verification_matches(
        &self,
        representative: &Self::Output,
        verifiers: &[(usize, Self::Output)],
    ) -> bool {
        let Some(representative) = representative.heads.get(self.head) else {
            return false;
        };
        verifiers.iter().all(|(_, output)| {
            output
                .heads
                .get(self.head)
                .is_some_and(|output| output.class_name == representative.class_name)
        })
    }

    fn propagated_output(
        &self,
        representative: &Self::Output,
        _representative_index: usize,
        _member_index: usize,
    ) -> Option<Self::Output> {
        representative
            .heads
            .contains_key(self.head)
            .then(|| representative.clone())
    }

    fn observe(&mut self, chunk_index: usize, output: &Self::Output, kind: L3ResolvedKind) -> bool {
        let global_index = self.global_indices[chunk_index];
        let Some(head_output) = output.heads.get(self.head) else {
            return false;
        };
        self.decision
            .observe(&head_output.class_name, head_output.confidence);
        let chunk_output = UnifiedChunkOutput {
            chunk_index: global_index,
            output: UnifiedModelOutput {
                heads: HashMap::from([(self.head.to_string(), head_output.clone())]),
            },
            allowed_heads: HashSet::from([self.head.to_string()]),
        };
        let propagated = kind == L3ResolvedKind::Propagated;
        if propagated {
            *self.propagated_chunks += 1;
        }
        push_unified_chunk_trace(
            self.trace,
            &self.chunks[global_index],
            &chunk_output,
            output,
            propagated,
        );
        self.outputs.push(chunk_output);
        self.decision.head_is_stable()
    }
}

fn infer_unified_exact(
    model: &UnifiedModelHandle,
    exact_cache: &CacheCoordinator,
    similarity_cache: &HistoricalSimilarityCache,
    chunk: &SelectedL3Chunk,
    requested_head: &str,
    backend: crate::ExecutionBackend,
    onnx_runtime_options: crate::OnnxRuntimeOptions,
) -> Result<(UnifiedModelOutput, bool, bool), String> {
    chunk.validate_token_input()?;
    const CACHE_SCHEMA_VERSION: u32 = 2;

    let namespace =
        CacheNamespace::from_model_sha(CACHE_SCHEMA_VERSION, UNIFIED_L3_ASSET.spec.revision);
    let key = CacheKey::for_chunk(
        namespace,
        &crate::ml::tokenizer::token_key(&chunk.token_ids),
    );
    if let Some(output) = propagated_unified_output(similarity_cache, chunk, requested_head) {
        return Ok((output, true, true));
    }
    let lookup = exact_cache
        .get_or_compute_heads(key, || {
            let raw = model
                .lock()
                .map_err(|error| format!("unified L3 model mutex poisoned: {error}"))?
                .infer_token_ids_raw(&chunk.token_ids, backend, onnx_runtime_options)
                .map_err(|error| error.to_string())?;
            Ok::<_, String>(
                raw.heads
                    .into_iter()
                    .map(|(head, logits)| CachedHeadOutput { head, logits })
                    .collect(),
            )
        })
        .map_err(|error| error.to_string())?;
    let raw = cached_unified_output(&lookup.output)?;
    let mut output = model
        .lock()
        .map_err(|error| format!("unified L3 model mutex poisoned: {error}"))?
        .decode_raw(&raw)
        .map_err(|error| error.to_string())?;
    add_pipeline_heads(&mut output);
    let mut similarity_heads = lookup.output.heads.clone();
    similarity_heads.extend(output.heads.iter().map(|(head, output)| {
        decision_output(
            head,
            public_class_name(head, &output.class_name),
            output.confidence,
        )
    }));
    similarity_cache.remember(
        &chunk.embedding_space,
        &chunk.embedding,
        UNIFIED_L3_ASSET.spec.revision,
        similarity_heads,
    );
    Ok((output, lookup.source != CacheSource::Computed, false))
}

/// A near-duplicate's positive decision for a risk head, with its similarity. Category
/// heads have no negative class, so a historical class never stands in for their own
/// inference there.
fn historical_unified_positive(
    cache: &HistoricalSimilarityCache,
    chunk: &SelectedL3Chunk,
    head: &str,
) -> Option<(f64, SimilarityDecision)> {
    let negative_class = unified_negative_class(head)?;
    let matched = cache.find_best_for_head_and_producer(
        &chunk.embedding_space,
        &chunk.embedding,
        head,
        UNIFIED_L3_ASSET.spec.revision,
    )?;
    let decision = matched
        .decision
        .filter(|decision| decision.class_name != negative_class)?;
    Some((matched.propagation_similarity, decision))
}

fn propagated_unified_output(
    cache: &HistoricalSimilarityCache,
    chunk: &SelectedL3Chunk,
    head: &str,
) -> Option<UnifiedModelOutput> {
    let (similarity, decision) = historical_unified_positive(cache, chunk, head)?;
    if similarity <= 0.985 {
        return None;
    }
    let class_name = if head == "injection" && decision.class_name == "attack" {
        "injection".to_string()
    } else {
        decision.class_name
    };
    let output = UnifiedHeadOutput {
        class_name,
        confidence: decision.confidence,
        label_scores: Vec::new(),
    };
    Some(UnifiedModelOutput {
        heads: HashMap::from([(head.to_string(), output)]),
    })
}

fn cached_unified_output(output: &CachedModelOutput) -> Result<UnifiedRawModelOutput, String> {
    if output.schema_version != 1 {
        return Err(format!(
            "unsupported cached model output schema {}",
            output.schema_version
        ));
    }
    Ok(UnifiedRawModelOutput {
        heads: output
            .heads
            .iter()
            .map(|head| (head.head.clone(), head.logits.clone()))
            .collect(),
    })
}

fn unified_physical_output<T: Clone>(
    cache: &mut HashMap<usize, T>,
    chunk_index: usize,
    infer: impl FnOnce() -> Result<T, String>,
) -> Result<(T, bool), String> {
    if let Some(output) = cache.get(&chunk_index) {
        return Ok((output.clone(), false));
    }
    let output = infer()?;
    cache.insert(chunk_index, output.clone());
    Ok((output, true))
}

fn l3_chunk_trace_enabled() -> bool {
    std::env::var("PATRONUS_L3_TRACE_CHUNKS").is_ok_and(|value| value == "1")
}

fn push_unified_chunk_trace(
    trace: &mut Option<Vec<serde_json::Value>>,
    chunk: &crate::pipeline::l3_schedule::SelectedL3Chunk,
    output: &UnifiedChunkOutput,
    physical_output: &UnifiedModelOutput,
    propagated: bool,
) {
    let Some(trace) = trace else {
        return;
    };
    let mut heads = serde_json::Map::new();
    for (head, head_output) in &physical_output.heads {
        heads.insert(
            head.clone(),
            serde_json::json!({
                "class_name": public_class_name(head, &head_output.class_name),
                "internal_class_name": head_output.class_name,
                "confidence": head_output.confidence,
                "allowed": output.allowed_heads.contains(head),
            }),
        );
    }
    trace.push(serde_json::json!({
        "chunk_index": output.chunk_index,
        "source_order": chunk.source_order,
        "start_byte": chunk.start_byte,
        "end_byte": chunk.end_byte,
        "priority": chunk.priority,
        "head_priority": chunk.head_priority,
        "allowed_heads": output.allowed_heads,
        "propagated": propagated,
        "heads": heads,
    }));
}

fn unified_head_chunk_plan(
    chunks: &[crate::pipeline::l3_schedule::SelectedL3Chunk],
    candidates: &[crate::ml::ntdb_executor::L3Candidate],
    fallback_head: &str,
) -> UnifiedHeadChunkPlan {
    let mut heads_by_chunk = vec![HashSet::<String>::new(); chunks.len()];
    let mut rank_by_chunk = vec![HashMap::<String, (usize, f32)>::new(); chunks.len()];
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        for candidate in candidates {
            if candidate.span.start >= chunk.end_byte || candidate.span.end <= chunk.start_byte {
                continue;
            }
            for head in candidate.source_pipeline.split(',').map(str::trim) {
                if !head.is_empty() {
                    heads_by_chunk[chunk_index].insert(head.to_string());
                    let rank = (
                        crate::pipeline::l3_schedule::candidate_head_priority(candidate),
                        crate::pipeline::l3_schedule::candidate_priority(candidate),
                    );
                    rank_by_chunk[chunk_index]
                        .entry(head.to_string())
                        .and_modify(|current| {
                            current.0 = current.0.min(rank.0);
                            current.1 = current.1.max(rank.1);
                        })
                        .or_insert(rank);
                }
            }
        }
    }
    if candidates.is_empty() && !fallback_head.is_empty() {
        for heads in &mut heads_by_chunk {
            heads.insert(fallback_head.to_string());
        }
    }
    let mut l3_chunks_by_head = HashMap::<String, usize>::new();
    for heads in &heads_by_chunk {
        for head in heads {
            *l3_chunks_by_head.entry(head.clone()).or_default() += 1;
        }
    }
    UnifiedHeadChunkPlan {
        heads_by_chunk,
        l3_chunks_by_head,
        rank_by_chunk,
    }
}

fn aggregate_unified_outputs(
    outputs: Vec<UnifiedChunkOutput>,
    policy: Option<&crate::L3SchedulerPolicy>,
) -> Result<UnifiedModelOutput, String> {
    let mut head_names = HashSet::new();
    for output in &outputs {
        head_names.extend(output.allowed_heads.iter().cloned());
    }
    if head_names.is_empty() {
        return Err("unified L3 produced no chunk output".to_string());
    }
    let mut heads = HashMap::new();
    for head in head_names {
        let candidates = outputs
            .iter()
            .filter(|output| output.allowed_heads.contains(&head))
            .filter_map(|output| output.output.heads.get(&head))
            .collect::<Vec<_>>();
        let aggregation =
            policy.and_then(|policy| policy.pipeline_policy(&head, &head).aggregation);
        let selected =
            aggregate_unified_head_with_strategy(&head, &candidates, aggregation.as_ref())
                .ok_or_else(|| format!("unified L3 head '{head}' produced no output"))?;
        heads.insert(head, selected);
    }
    Ok(UnifiedModelOutput { heads })
}

fn unified_chunk_scores(
    chunks: &[SelectedL3Chunk],
    outputs: &[UnifiedChunkOutput],
) -> UnifiedChunkScoresByHead {
    let mut scores = UnifiedChunkScoresByHead::new();
    for output in outputs {
        let Some(chunk) = chunks.get(output.chunk_index) else {
            continue;
        };
        for head in &output.allowed_heads {
            let Some(head_output) = output.output.heads.get(head) else {
                continue;
            };
            scores.entry(head.clone()).or_default().push((
                chunk.source_order,
                crate::ml::ntdb_executor::ByteSpan {
                    start: chunk.start_byte,
                    end: chunk.end_byte,
                },
                head_output.class_name.clone(),
                head_output.label_scores.clone(),
            ));
        }
    }
    scores
}

fn unified_head_aggregation(head: &str) -> Option<L3AggregationStrategy> {
    match head {
        "injection" => Some(L3AggregationStrategy::AnyPositiveOrHighest {
            positive_class: "injection".to_string(),
            threshold: 0.93,
        }),
        "unsafe_action" => {
            Some(L3AggregationStrategy::HighestRiskAboveThresholdOrConfidence { threshold: 0.93 })
        }
        "sensitive_document" | "routing" => Some(L3AggregationStrategy::MajorityVoteOrHighest),
        _ => None,
    }
}

/// The "nothing found" class of a head that flags a risk. Category heads (`routing`,
/// `sensitive_document`) have none: each of their classes is an answer, not a positive.
fn unified_negative_class(head: &str) -> Option<&'static str> {
    match head {
        "injection" | "unsafe_action" => Some("benign"),
        _ => None,
    }
}

fn unified_safe_class(head: &str) -> &'static str {
    unified_negative_class(head).unwrap_or("safe")
}

#[cfg(feature = "test-util")]
fn unified_outputs_have_same_classes_for_heads(
    left: &UnifiedModelOutput,
    right: &UnifiedModelOutput,
    heads: &HashSet<String>,
) -> bool {
    if heads.is_empty() {
        return true;
    }
    heads.iter().all(|head| {
        let Some(left_output) = left.heads.get(head) else {
            return true;
        };
        right
            .heads
            .get(head)
            .is_some_and(|right_output| right_output.class_name == left_output.class_name)
    })
}

#[cfg(feature = "test-util")]
fn aggregate_unified_head(
    head: &str,
    candidates: &[&UnifiedHeadOutput],
) -> Option<UnifiedHeadOutput> {
    aggregate_unified_head_with_strategy(head, candidates, None)
}

fn aggregate_unified_head_with_strategy(
    head: &str,
    candidates: &[&UnifiedHeadOutput],
    configured: Option<&L3AggregationStrategy>,
) -> Option<UnifiedHeadOutput> {
    let default_aggregation;
    let aggregation = if let Some(configured) = configured {
        configured
    } else {
        default_aggregation =
            unified_head_aggregation(head).unwrap_or_else(|| chunk_aggregation(head, head));
        &default_aggregation
    };
    let decisions = candidates
        .iter()
        .map(|output| ChunkDecision {
            class_name: &output.class_name,
            confidence: output.confidence,
        })
        .collect::<Vec<_>>();
    let selected = aggregate_decision_index(&decisions, aggregation, unified_safe_class(head))?;
    Some((*candidates[selected]).clone())
}

#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn aggregate_unified_head_for_test(
    head: &str,
    candidates: &[UnifiedHeadOutput],
) -> Option<UnifiedHeadOutput> {
    aggregate_unified_head(head, &candidates.iter().collect::<Vec<_>>())
}

#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn unified_outputs_have_same_classes_for_heads_for_test(
    left: &UnifiedModelOutput,
    right: &UnifiedModelOutput,
    heads: &[&str],
) -> bool {
    unified_outputs_have_same_classes_for_heads(
        left,
        right,
        &heads.iter().map(|head| (*head).to_string()).collect(),
    )
}

#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn public_unified_class_for_test(head: &str, class_name: &str) -> String {
    public_class_name(head, class_name).to_string()
}

#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn replace_unified_pending_layer_for_test(
    mut layers: Vec<crate::LayerResult>,
    completed: crate::LayerResult,
) -> Vec<crate::LayerResult> {
    replace_unified_pending_layer(&mut layers, completed);
    layers
}

#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn unified_metadata_details_for_test(
    clustering: L3ClusteringStrategy,
    inferred_chunks: usize,
    propagated_chunks: usize,
    resolved_chunks: usize,
    total_effective_chunks: usize,
) -> HashMap<String, serde_json::Value> {
    let subscriber = L3JobSpec {
        job_id: 7,
        request_id: "request-1".to_string(),
        category: "threat".to_string(),
        model: "dedicated-threat".to_string(),
        text: "same request text".into(),
        fallback: SecurityScanResult {
            native: patronus_ark_core::NativeResult {
                category: "threat".to_string(),
                class_name: "benign".to_string(),
                confidence: 0.5,
                level: "L2".to_string(),
                model: "l2-threat".to_string(),
                duration_ms: 1.0,
                layers: vec![crate::pipeline::l3_pending_layer(
                    &crate::EvaluationResult {
                        class_name: "benign".to_string(),
                        confidence: 0.5,
                        level: "L2".to_string(),
                    },
                    &ScanExecution::new(SecurityLevel::L3),
                )],
                evidence_spans: Vec::new(),
                label_scores: Vec::new(),
                decision: None,
            },
            internal_l2_chunk_outputs: Vec::new(),
            module_decision: None,
            routing: None,
        },
        priority: 0,
        ttl_ms: 10_000,
        inference_timeout_ms: 10_000,
        execution: ScanExecution::new(SecurityLevel::L3),
        l3_candidates: Vec::new(),
        l2_chunk_outputs: Vec::new().into(),
        dynamic_pii_config: None,
        dynamic_pii_inference_groups: Vec::new(),
        dynamic_pii_activated_rules: Vec::new(),
        pending: None,
    };
    let run = UnifiedRunResult {
        output: UnifiedModelOutput {
            heads: HashMap::from([(
                "threat".to_string(),
                UnifiedHeadOutput {
                    class_name: "instruction_override".to_string(),
                    confidence: 0.9,
                    label_scores: Vec::new(),
                },
            )]),
        },
        duration_ms: 12.0,
        queue_wait_ms: 3.0,
        chunk_count: total_effective_chunks,
        inferred_chunks,
        propagated_chunks,
        planned_l3_chunks: total_effective_chunks,
        resolved_chunks,
        total_effective_chunks,
        head_early_exits: HashSet::new(),
        resolved_chunks_by_head: HashMap::from([("threat".to_string(), resolved_chunks)]),
        total_chunks_by_head: HashMap::from([("threat".to_string(), total_effective_chunks)]),
        cache_hits: 0,
        clustering,
        physical_job_id: 5,
        chunk_trace: None,
        chunk_scores_by_head: HashMap::new(),
    };
    let result = materialize_unified_result(&subscriber, &run);
    result
        .native
        .layers
        .into_iter()
        .find(|layer| layer.level == "L3" && layer.layer_type == "onnx")
        .expect("materialized unified result must include an onnx layer")
        .details
}

#[cfg(feature = "test-util")]
#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct UnifiedCoalescingSnapshot {
    pub physical_jobs: usize,
    pub physical_model: String,
    pub physical_ttl_ms: u64,
    pub physical_candidate_count: usize,
    pub subscribers: Vec<String>,
}

#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn unified_coalescing_snapshot(categories: &[&str]) -> UnifiedCoalescingSnapshot {
    let worker = L3Worker {
        state: Arc::new(L3WorkerState::for_tests(Arc::new(
            RequestRegistry::default(),
        ))),
    };
    let request_candidates = categories
        .iter()
        .enumerate()
        .map(|(index, category)| crate::ml::ntdb_executor::L3Candidate {
            span: crate::ml::ntdb_executor::ByteSpan {
                start: index * 100,
                end: index * 100 + 80,
            },
            promote_score: 0.9,
            promote_threshold: 0.7,
            source_pipeline: (*category).to_string(),
            source_model: format!("l2-{category}"),
            l2_class: "promote".to_string(),
        })
        .collect::<Vec<_>>();
    let request_l2_chunk_outputs = request_candidates
        .iter()
        .map(|candidate| crate::ml::ntdb_executor::L2ChunkOutput {
            span: candidate.span,
            class_name: "attack".to_string(),
            confidence: 0.9,
            promoted: true,
            promote_score: Some(candidate.promote_score),
            promote_threshold: Some(candidate.promote_threshold),
            source_pipeline: candidate.source_pipeline.clone(),
            source_model: candidate.source_model.clone(),
            embedding: Vec::new(),
            embedding_space: String::new(),
            token_ids: vec![1, 2, 3],
            tokenizer_family: "mmbert".to_string(),
            class_probabilities: Vec::new(),
            joint_v3_decision: None,
        })
        .collect::<Vec<_>>();
    let request_text = Arc::<str>::from("x".repeat(categories.len() * 100 + 80));
    for (index, category) in categories.iter().enumerate() {
        let mut execution = ScanExecution::new(SecurityLevel::L3);
        execution.set_l3_strategy(L3Strategy::Multi);
        enqueue(
            &worker,
            L3JobSpec {
                job_id: index as u64,
                request_id: "request-1".to_string(),
                category: (*category).to_string(),
                model: format!("dedicated-{category}"),
                text: Arc::clone(&request_text),
                fallback: SecurityScanResult {
                    native: patronus_ark_core::NativeResult {
                        category: (*category).to_string(),
                        class_name: "fallback".to_string(),
                        confidence: 0.5,
                        level: "L2".to_string(),
                        model: format!("l2-{category}"),
                        duration_ms: 1.0,
                        layers: Vec::new(),
                        evidence_spans: Vec::new(),
                        label_scores: Vec::new(),
                        decision: None,
                    },
                    internal_l2_chunk_outputs: Vec::new(),
                    module_decision: None,
                    routing: None,
                },
                priority: 0,
                ttl_ms: 10_000,
                inference_timeout_ms: 10_000,
                execution,
                l3_candidates: request_candidates.clone(),
                l2_chunk_outputs: request_l2_chunk_outputs.clone().into(),
                dynamic_pii_config: None,
                dynamic_pii_inference_groups: Vec::new(),
                dynamic_pii_activated_rules: Vec::new(),
                pending: None,
            },
        );
    }

    let jobs = worker
        .state
        .jobs
        .lock()
        .expect("l3 job queue mutex poisoned");
    let physical_jobs = jobs.len();
    let physical_model = jobs
        .first()
        .map(|job| job.model.clone())
        .unwrap_or_default();
    let physical_ttl_ms = jobs.first().map(|job| job.ttl_ms).unwrap_or_default();
    let physical_candidate_count = jobs
        .first()
        .map(|job| job.l3_candidates.len())
        .unwrap_or_default();
    drop(jobs);
    let runs = worker
        .state
        .unified_runs
        .lock()
        .expect("unified run mutex poisoned");
    let subscribers = runs
        .values()
        .find_map(|state| match state {
            UnifiedRunState::Running { subscribers } => Some(
                subscribers
                    .iter()
                    .map(|subscriber| subscriber.category.clone())
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    UnifiedCoalescingSnapshot {
        physical_jobs,
        physical_model,
        physical_ttl_ms,
        physical_candidate_count,
        subscribers,
    }
}

pub(super) fn finish_run(
    worker: &Arc<L3WorkerState>,
    run_key: String,
    cache_key: String,
    outcome: UnifiedRunOutcome,
) {
    let (subscribers, completed, failure) = {
        let mut runs = worker
            .unified_runs
            .lock()
            .expect("unified run mutex poisoned");
        let subscribers = match runs.remove(&run_key) {
            Some(UnifiedRunState::Running { subscribers }) => subscribers,
            Some(state) => {
                runs.insert(run_key, state);
                return;
            }
            None => return,
        };
        match outcome {
            UnifiedRunOutcome::Completed(result) => {
                runs.insert(run_key, UnifiedRunState::Completed(result.clone()));
                (subscribers, Some(result), None)
            }
            UnifiedRunOutcome::Failed(failure) => {
                runs.insert(run_key, UnifiedRunState::Failed(failure.clone()));
                (subscribers, None, Some(failure))
            }
        }
    };

    // A subscriber a `cancel_l3` gate cancelled while the pass ran ends as
    // cancelled, as if it had left the pass ([`cancel_subscribers`]).
    let cancelled_jobs = subscribers
        .first()
        .map(|subscriber| worker.requests.cancelled_jobs(&subscriber.request_id))
        .unwrap_or_default();
    let (cancelled, subscribers) = subscribers
        .into_iter()
        .partition::<Vec<_>, _>(|subscriber| cancelled_jobs.contains(&subscriber.job_id));
    for subscriber in cancelled {
        finish_cancelled(
            worker,
            subscriber.job_id,
            subscriber.request_id,
            subscriber.fallback,
            &subscriber.execution,
        );
    }
    if let Some(result) = completed {
        if unified_result_covers_heads(
            &result,
            subscribers
                .iter()
                .map(|subscriber| subscriber.fallback.category.as_str()),
        ) {
            remember_unified_result(worker, cache_key, &result);
        }
        // One pass answered every subscriber's head: a `cancel_l3` gate one
        // answer makes hold keeps the others (answers already held count).
        let mut subscribers = subscribers;
        subscribers.sort_by_key(|subscriber| (subscriber.priority, subscriber.job_id));
        for subscriber in subscribers {
            let output = materialize_unified_result(&subscriber, &result);
            finish_job(
                worker,
                subscriber.job_id,
                subscriber.request_id.clone(),
                output,
            );
        }
    } else if let Some(failure) = failure {
        for subscriber in subscribers {
            let output = materialize_unified_failure(&subscriber, &failure);
            finish_job(
                worker,
                subscriber.job_id,
                subscriber.request_id.clone(),
                output,
            );
        }
    }
}

fn unified_result_covers_heads<'a>(
    result: &UnifiedRunResult,
    heads: impl IntoIterator<Item = &'a str>,
) -> bool {
    heads
        .into_iter()
        .all(|head| result.output.heads.contains_key(head))
}

fn materialize_unified_result(
    subscriber: &L3JobSpec,
    run: &UnifiedRunResult,
) -> SecurityScanResult {
    let head = subscriber.fallback.category.as_str();
    let Some(output) = run.output.heads.get(head) else {
        return degraded_result(
            subscriber.fallback.clone(),
            subscriber.execution.ntdb_operating_point(),
            L3_ERROR,
            Some(error_layer(
                run.queue_wait_ms,
                subscriber.ttl_ms,
                format!("unified L3 result is missing head '{head}'"),
            )),
        );
    };
    let class_name = public_class_name(head, &output.class_name);
    let head_early_exit = run.head_early_exits.contains(head);
    let resolved_chunks = run
        .resolved_chunks_by_head
        .get(head)
        .copied()
        .unwrap_or(run.resolved_chunks);
    let total_effective_chunks = run
        .total_chunks_by_head
        .get(head)
        .copied()
        .unwrap_or(run.total_effective_chunks);
    let complete = !head_early_exit && resolved_chunks == total_effective_chunks;
    let mut result = subscriber.fallback.clone();
    let mut layer = l3_metadata_layer(
        class_name,
        UNIFIED_MODEL,
        output.confidence,
        run.duration_ms,
    );
    layer.details.extend(HashMap::from([
        ("head".to_string(), serde_json::json!(head)),
        (
            "revision".to_string(),
            serde_json::json!(UNIFIED_L3_ASSET.spec.revision),
        ),
        ("l3_worker".to_string(), serde_json::json!("rust_l3_worker")),
        (
            "l3_queue_wait_ms".to_string(),
            serde_json::json!(run.queue_wait_ms),
        ),
        (
            "l3_worker_wall_ms".to_string(),
            serde_json::json!(run.duration_ms),
        ),
        (
            "chunk_count".to_string(),
            serde_json::json!(run.chunk_count),
        ),
        ("early_exit".to_string(), serde_json::json!(head_early_exit)),
        (
            "coverage".to_string(),
            serde_json::json!(coverage(resolved_chunks, total_effective_chunks)),
        ),
        (
            "confidence_complete".to_string(),
            serde_json::json!(complete),
        ),
        ("evidence_complete".to_string(), serde_json::json!(complete)),
        (
            "inferred_chunks".to_string(),
            serde_json::json!(run.inferred_chunks),
        ),
        (
            "propagated_chunks".to_string(),
            serde_json::json!(run.propagated_chunks),
        ),
        (
            "planned_l3_chunks".to_string(),
            serde_json::json!(run.planned_l3_chunks),
        ),
        (
            "resolved_chunks".to_string(),
            serde_json::json!(resolved_chunks),
        ),
        (
            "total_effective_chunks".to_string(),
            serde_json::json!(total_effective_chunks),
        ),
        ("cache_hits".to_string(), serde_json::json!(run.cache_hits)),
        (
            "l3_clustering_strategy".to_string(),
            serde_json::json!(clustering_name(run.clustering)),
        ),
        (
            "physical_job_id".to_string(),
            serde_json::json!(run.physical_job_id),
        ),
    ]));
    if let Some(chunk_trace) = &run.chunk_trace {
        layer
            .details
            .insert("l3_chunk_trace".to_string(), serde_json::json!(chunk_trace));
    }
    replace_unified_pending_layer(&mut result.layers, layer);
    result.class_name = class_name.to_string();
    result.confidence = output.confidence;
    result.level = SecurityLevel::L3.as_str().to_string();
    result.model = UNIFIED_MODEL.to_string();
    result.label_scores = output
        .label_scores
        .iter()
        .cloned()
        .map(|mut score| {
            score.label = public_class_name(head, &score.label).to_string();
            score
        })
        .collect();
    result.duration_ms = result.layers.iter().map(|layer| layer.duration_ms).sum();
    let point = subscriber.execution.ntdb_operating_point();
    let context = subscriber
        .l2_chunk_outputs
        .iter()
        .filter(|chunk| {
            chunk
                .source_pipeline
                .split(',')
                .map(str::trim)
                .any(|pipeline| pipeline == head)
        })
        .find_map(|chunk| chunk.joint_v3_decision.clone());
    let joint_chunks = context
        .as_ref()
        .map(|context| {
            run.chunk_scores_by_head
                .get(head)
                .into_iter()
                .flatten()
                .filter_map(|(_, span, _, scores)| {
                    let probabilities = context
                        .labels
                        .iter()
                        .map(|label| {
                            scores
                                .iter()
                                .find(|score| public_class_name(head, &score.label) == label)
                                .map(|score| score.confidence as f32)
                        })
                        .collect::<Option<Vec<_>>>()?;
                    Some(JointV3L3Chunk {
                        span: *span,
                        probabilities,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut result = if context.is_some() {
        arbitrate_joint_v3(
            head,
            Some(result.clone()),
            subscriber.fallback.clone(),
            &joint_chunks,
            point,
        )
        .unwrap_or_else(|| arbitrate_l3_l2(head, Some(result), subscriber.fallback.clone(), point))
    } else {
        arbitrate_l3_l2(head, Some(result), subscriber.fallback.clone(), point)
    };
    result.internal_l2_chunk_outputs = final_chunk_outputs(subscriber, run, head);
    result.duration_ms = result.layers.iter().map(|layer| layer.duration_ms).sum();
    result
}

fn final_chunk_outputs(
    subscriber: &L3JobSpec,
    run: &UnifiedRunResult,
    head: &str,
) -> Vec<crate::ml::ntdb_executor::L2ChunkOutput> {
    let l3_outputs = run
        .chunk_scores_by_head
        .get(head)
        .into_iter()
        .flatten()
        .map(|(_, span, class_name, scores)| {
            let public_class = public_class_name(head, class_name);
            let confidence = scores
                .iter()
                .find(|score| public_class_name(head, &score.label) == public_class)
                .map(|score| score.confidence as f32)
                .unwrap_or(0.0);
            (*span, public_class.to_string(), confidence)
        })
        .collect::<Vec<_>>();
    super::final_l3_chunk_outputs(
        &subscriber.l2_chunk_outputs,
        head,
        UNIFIED_MODEL,
        &l3_outputs,
    )
}

fn coverage(resolved_chunks: usize, total_effective_chunks: usize) -> f64 {
    if total_effective_chunks == 0 {
        1.0
    } else {
        resolved_chunks as f64 / total_effective_chunks as f64
    }
}

fn clustering_name(clustering: L3ClusteringStrategy) -> &'static str {
    match clustering {
        L3ClusteringStrategy::Disabled => "disabled",
        L3ClusteringStrategy::RankOnly => "rank_only",
        L3ClusteringStrategy::Representative => "representative",
        L3ClusteringStrategy::VerifyRepresentative => "verify_representative",
    }
}

fn replace_unified_pending_layer(
    layers: &mut Vec<crate::LayerResult>,
    completed: crate::LayerResult,
) {
    layers.retain(|layer| layer.layer_type != "l3_pending");
    for layer in layers.iter_mut() {
        layer.matched = false;
    }
    layers.push(completed);
}

fn public_class_name<'a>(head: &str, class_name: &'a str) -> &'a str {
    if head == "injection" && class_name == "injection" {
        "attack"
    } else {
        class_name
    }
}

fn materialize_unified_failure(
    subscriber: &L3JobSpec,
    failure: &UnifiedRunFailure,
) -> SecurityScanResult {
    match failure {
        UnifiedRunFailure::Timeout {
            queued_ms,
            timeout_ms,
            reason,
        } => {
            let mut layer = timeout_layer(*queued_ms, *timeout_ms);
            layer
                .details
                .insert("timeout_reason".to_string(), serde_json::json!(reason));
            degraded_result(
                subscriber.fallback.clone(),
                subscriber.execution.ntdb_operating_point(),
                L3_TIMEOUT,
                Some(layer),
            )
        }
        UnifiedRunFailure::Error {
            queued_ms,
            ttl_ms,
            error,
        } => degraded_result(
            subscriber.fallback.clone(),
            subscriber.execution.ntdb_operating_point(),
            L3_ERROR,
            Some(error_layer(*queued_ms, *ttl_ms, error.clone())),
        ),
    }
}

/// Keep a completed run ([`UnifiedCache::insert`]).
fn remember_unified_result(state: &L3WorkerState, key: String, result: &UnifiedRunResult) {
    let bounds = state.exact_cache.memory_config();
    state
        .unified_cache
        .lock()
        .expect("unified cache mutex poisoned")
        .insert(key, result, Instant::now(), bounds);
}

fn cached_unified_result(state: &L3WorkerState, key: &str) -> Option<UnifiedRunResult> {
    state
        .unified_cache
        .lock()
        .expect("unified cache mutex poisoned")
        .get(key, Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml::ntdb_executor::ByteSpan;
    use crate::{LayerResult, ScanExecution};

    /// Regression: the chunk trace and the per-head maps count toward a run's size, so the
    /// cache's `memory_max_bytes` holds with tracing on.
    #[test]
    fn a_runs_size_counts_its_chunk_trace_and_head_maps() {
        let mut run = UnifiedRunResult {
            output: UnifiedModelOutput {
                heads: HashMap::new(),
            },
            duration_ms: 0.0,
            queue_wait_ms: 0.0,
            chunk_count: 0,
            inferred_chunks: 0,
            propagated_chunks: 0,
            planned_l3_chunks: 0,
            resolved_chunks: 0,
            total_effective_chunks: 0,
            head_early_exits: HashSet::new(),
            resolved_chunks_by_head: HashMap::new(),
            total_chunks_by_head: HashMap::new(),
            cache_hits: 0,
            clustering: L3ClusteringStrategy::Disabled,
            physical_job_id: 0,
            chunk_trace: None,
            chunk_scores_by_head: HashMap::new(),
        };
        let empty = run.estimated_bytes();
        run.head_early_exits.insert("injection".to_string());
        run.resolved_chunks_by_head
            .insert("injection".to_string(), 1);
        let with_maps = run.estimated_bytes();
        assert!(with_maps > empty);
        let text = "x".repeat(10_000);
        run.chunk_trace = Some(vec![serde_json::json!({"chunk": 0, "text": text})]);
        assert!(run.estimated_bytes() >= with_maps + 10_000);
    }

    fn head_output(class_name: &str, confidence: f64) -> UnifiedHeadOutput {
        UnifiedHeadOutput {
            class_name: class_name.to_string(),
            confidence,
            label_scores: Vec::new(),
        }
    }

    fn observed_chunk(
        chunk_index: usize,
        allowed_heads: &[&str],
        output_heads: &[(&str, UnifiedHeadOutput)],
    ) -> UnifiedChunkOutput {
        UnifiedChunkOutput {
            chunk_index,
            allowed_heads: allowed_heads
                .iter()
                .map(|head| (*head).to_string())
                .collect(),
            output: UnifiedModelOutput {
                heads: output_heads
                    .iter()
                    .map(|(head, output)| ((*head).to_string(), output.clone()))
                    .collect(),
            },
        }
    }

    #[test]
    fn one_unified_pass_answers_every_subscribers_head() {
        let run = UnifiedRunResult {
            output: UnifiedModelOutput {
                heads: HashMap::from([
                    (
                        "unsafe_action".to_string(),
                        head_output("instruction_override", 0.98),
                    ),
                    (
                        "sensitive_document".to_string(),
                        // above the L3 finance threshold (0.973 at best F1), so L3 decides
                        head_output("finance", 0.99),
                    ),
                ]),
            },
            duration_ms: 12.0,
            queue_wait_ms: 1.0,
            chunk_count: 2,
            inferred_chunks: 1,
            propagated_chunks: 0,
            planned_l3_chunks: 2,
            resolved_chunks: 1,
            total_effective_chunks: 2,
            head_early_exits: HashSet::from(["unsafe_action".to_string()]),
            resolved_chunks_by_head: HashMap::from([("unsafe_action".to_string(), 1)]),
            total_chunks_by_head: HashMap::from([("unsafe_action".to_string(), 2)]),
            cache_hits: 0,
            clustering: L3ClusteringStrategy::RankOnly,
            physical_job_id: 7,
            chunk_trace: None,
            chunk_scores_by_head: HashMap::new(),
        };
        let subscribers = vec![
            test_subscriber(2, "unsafe_action", 2),
            test_subscriber(1, "sensitive_document", 8),
        ];

        assert!(unified_result_covers_heads(
            &run,
            subscribers
                .iter()
                .map(|subscriber| subscriber.fallback.category.as_str()),
        ));
        let mut partial_run = run.clone();
        partial_run.output.heads.remove("sensitive_document");
        assert!(!unified_result_covers_heads(
            &partial_run,
            subscribers
                .iter()
                .map(|subscriber| subscriber.fallback.category.as_str()),
        ));

        // An attack answer of one head never skips another head the same
        // pass answered: a `cancel_l3` gate keeps answers already held.
        for subscriber in &subscribers {
            let output = materialize_unified_result(subscriber, &run);
            assert_eq!(output.level, "L3");
            assert!(!output
                .layers
                .iter()
                .any(|layer| layer.layer_type == "l3_skipped"));
        }
        assert_eq!(
            materialize_unified_result(&subscribers[1], &run).class_name,
            "finance"
        );
    }

    #[test]
    fn unified_subscriber_spec_drops_heavy_shared_request_state() {
        let mut spec = test_subscriber(1, "threat", 2);
        spec.text = Arc::<str>::from("large request text".repeat(1024));
        let shared_text = Arc::clone(&spec.text);
        spec.l3_candidates = vec![crate::ml::ntdb_executor::L3Candidate {
            span: ByteSpan { start: 0, end: 10 },
            promote_score: 0.9,
            promote_threshold: 0.7,
            source_pipeline: "threat".to_string(),
            source_model: "threat".to_string(),
            l2_class: "attack".to_string(),
        }];
        spec.l2_chunk_outputs = vec![crate::ml::ntdb_executor::L2ChunkOutput {
            span: ByteSpan { start: 0, end: 10 },
            class_name: "attack".to_string(),
            confidence: 0.9,
            promoted: true,
            promote_score: Some(0.9),
            promote_threshold: Some(0.7),
            source_pipeline: "threat".to_string(),
            source_model: "threat".to_string(),
            embedding: vec![1.0, 0.0],
            embedding_space: "test-space".to_string(),
            token_ids: Vec::new(),
            tokenizer_family: String::new(),
            class_probabilities: Vec::new(),
            joint_v3_decision: None,
        }]
        .into();

        let subscriber = subscriber_spec(spec);

        assert!(Arc::ptr_eq(&subscriber.text, &shared_text));
        assert!(subscriber.l3_candidates.is_empty());
        assert_eq!(subscriber.l2_chunk_outputs.len(), 1);
        assert!(subscriber.l2_chunk_outputs[0].embedding.is_empty());
        assert!(subscriber.l2_chunk_outputs[0].token_ids.is_empty());
        assert_eq!(subscriber.category, "threat");
        assert_eq!(subscriber.priority, 2);
    }

    #[test]
    fn final_l3_chunk_class_replaces_only_overlapping_l2_source_chunks() {
        let mut subscriber = test_subscriber(1, "sensitive_document", 2);
        subscriber.l2_chunk_outputs = vec![
            crate::ml::ntdb_executor::L2ChunkOutput {
                span: ByteSpan { start: 0, end: 10 },
                class_name: "hr".to_string(),
                confidence: 0.91,
                promoted: true,
                promote_score: Some(0.8),
                promote_threshold: Some(0.7),
                source_pipeline: "sensitive_document".to_string(),
                source_model: "sensitive-document-l2".to_string(),
                embedding: Vec::new(),
                embedding_space: String::new(),
                token_ids: Vec::new(),
                tokenizer_family: String::new(),
                class_probabilities: Vec::new(),
                joint_v3_decision: None,
            },
            crate::ml::ntdb_executor::L2ChunkOutput {
                span: ByteSpan { start: 10, end: 20 },
                class_name: "finance".to_string(),
                confidence: 0.88,
                promoted: false,
                promote_score: Some(0.1),
                promote_threshold: Some(0.7),
                source_pipeline: "sensitive_document".to_string(),
                source_model: "sensitive-document-l2".to_string(),
                embedding: Vec::new(),
                embedding_space: String::new(),
                token_ids: Vec::new(),
                tokenizer_family: String::new(),
                class_probabilities: Vec::new(),
                joint_v3_decision: None,
            },
        ]
        .into();
        let run = UnifiedRunResult {
            output: UnifiedModelOutput {
                heads: HashMap::from([(
                    "sensitive_document".to_string(),
                    UnifiedHeadOutput {
                        class_name: "other".to_string(),
                        confidence: 0.94,
                        label_scores: vec![crate::LabelScore {
                            label: "other".to_string(),
                            confidence: 0.94,
                            matched: true,
                        }],
                    },
                )]),
            },
            duration_ms: 1.0,
            queue_wait_ms: 0.0,
            chunk_count: 2,
            inferred_chunks: 1,
            propagated_chunks: 0,
            planned_l3_chunks: 1,
            resolved_chunks: 1,
            total_effective_chunks: 1,
            head_early_exits: HashSet::new(),
            resolved_chunks_by_head: HashMap::from([("sensitive_document".to_string(), 1)]),
            total_chunks_by_head: HashMap::from([("sensitive_document".to_string(), 1)]),
            cache_hits: 0,
            clustering: L3ClusteringStrategy::Disabled,
            physical_job_id: 1,
            chunk_trace: None,
            chunk_scores_by_head: HashMap::from([(
                "sensitive_document".to_string(),
                vec![(
                    0,
                    ByteSpan { start: 0, end: 10 },
                    "other".to_string(),
                    vec![crate::LabelScore {
                        label: "other".to_string(),
                        confidence: 0.94,
                        matched: true,
                    }],
                )],
            )]),
        };

        let chunks = final_chunk_outputs(&subscriber, &run, "sensitive_document");

        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].class_name, "other");
        assert_eq!(chunks[0].source_model, UNIFIED_MODEL);
        assert_eq!(chunks[1].class_name, "finance");
        assert_eq!(chunks[1].source_model, "sensitive-document-l2");
    }

    fn test_subscriber(job_id: u64, category: &str, priority: usize) -> L3JobSpec {
        L3JobSpec {
            job_id,
            request_id: "rq-test".to_string(),
            category: category.to_string(),
            model: UNIFIED_MODEL.to_string(),
            text: "test".into(),
            fallback: SecurityScanResult {
                native: patronus_ark_core::NativeResult {
                    category: category.to_string(),
                    class_name: "benign".to_string(),
                    confidence: 0.5,
                    level: "L2".to_string(),
                    model: category.to_string(),
                    duration_ms: 0.0,
                    layers: vec![
                        LayerResult {
                            level: "L2".to_string(),
                            layer_type: "ntdb_l2".to_string(),
                            class_name: "benign".to_string(),
                            confidence: 0.5,
                            matched: false,
                            duration_ms: 0.0,
                            thresholds: HashMap::new(),
                            details: HashMap::new(),
                        },
                        LayerResult {
                            level: "L3".to_string(),
                            layer_type: "l3_pending".to_string(),
                            class_name: "benign".to_string(),
                            confidence: 0.0,
                            matched: false,
                            duration_ms: 0.0,
                            thresholds: HashMap::new(),
                            details: HashMap::new(),
                        },
                    ],
                    evidence_spans: Vec::new(),
                    label_scores: Vec::new(),
                    decision: None,
                },
                internal_l2_chunk_outputs: Vec::new(),
                module_decision: None,
                routing: None,
            },
            priority,
            ttl_ms: 10_000,
            inference_timeout_ms: 10_000,
            execution: ScanExecution::new(SecurityLevel::L3),
            l3_candidates: Vec::new(),
            l2_chunk_outputs: Vec::new().into(),
            dynamic_pii_config: None,
            dynamic_pii_inference_groups: Vec::new(),
            dynamic_pii_activated_rules: Vec::new(),
            pending: None,
        }
    }

    #[test]
    fn threat_model_head_runs_under_the_unsafe_action_pipeline() {
        // L2 candidates of `unsafe_action` name their pipeline; the unified run plans,
        // aggregates and applies the L3 policy (priority, request-wide early exit) per head.
        let mut output = UnifiedModelOutput {
            heads: HashMap::from([(
                "threat".to_string(),
                UnifiedHeadOutput {
                    class_name: "secrets_access".to_string(),
                    confidence: 0.97,
                    label_scores: Vec::new(),
                },
            )]),
        };

        add_pipeline_heads(&mut output);

        let head = crate::SecurityCategory::UnsafeAction.as_str();
        assert_eq!(output.heads.keys().collect::<Vec<_>>(), vec![head]);
        let policy = crate::L3SchedulerPolicy::default();
        assert!(
            priority_index(&policy, head, head) < priority_index(&policy, "unlisted", "unlisted")
        );
        assert!(unified_head_aggregation(head).is_some());
        assert_eq!(unified_safe_class(head), "benign");
    }

    #[test]
    fn unified_aggregation_ignores_non_promoted_l2_outputs() {
        let outputs = vec![observed_chunk(
            0,
            &["sensitive_document"],
            &[("sensitive_document", head_output("safe", 0.99))],
        )];

        let aggregate = aggregate_unified_outputs(outputs, None).unwrap();

        assert_eq!(
            aggregate
                .heads
                .get("sensitive_document")
                .unwrap()
                .class_name,
            "safe"
        );
    }

    #[test]
    fn unified_aggregation_ignores_heads_on_irrelevant_physical_chunks() {
        let outputs = vec![
            observed_chunk(
                0,
                &["threat"],
                &[
                    ("threat", head_output("benign", 0.8)),
                    ("sensitive_document", head_output("finance", 0.99)),
                ],
            ),
            observed_chunk(
                1,
                &["sensitive_document"],
                &[("sensitive_document", head_output("legal", 0.8))],
            ),
        ];
        let aggregate = aggregate_unified_outputs(outputs, None).unwrap();

        assert_eq!(
            aggregate
                .heads
                .get("sensitive_document")
                .unwrap()
                .class_name,
            "legal"
        );
    }

    #[test]
    fn head_only_observations_preserve_aggregation_and_full_physical_trace() {
        let full = observed_chunk(
            0,
            &["threat"],
            &[
                ("threat", head_output("benign", 0.8)),
                ("sensitive_document", head_output("finance", 0.99)),
            ],
        );
        let mut compact = full.clone();
        compact
            .output
            .heads
            .retain(|head, _| compact.allowed_heads.contains(head));
        assert_eq!(
            aggregate_unified_outputs(vec![full.clone()], None).unwrap(),
            aggregate_unified_outputs(vec![compact.clone()], None).unwrap()
        );
        let chunk = crate::pipeline::l3_schedule::SelectedL3Chunk {
            text: "chunk".into(),
            start_byte: 0,
            end_byte: 5,
            priority: 0.0,
            head_priority: 1,
            source_order: 0,
            embedding: vec![],
            embedding_space: String::new(),
            token_ids: vec![],
            tokenizer_family: String::new(),
        };
        let mut trace = Some(Vec::new());
        push_unified_chunk_trace(&mut trace, &chunk, &compact, &full.output, false);
        let trace = trace.unwrap();
        assert_eq!(trace[0]["heads"]["sensitive_document"]["allowed"], false);
        assert_eq!(trace[0]["heads"]["sensitive_document"]["confidence"], 0.99);
        assert_eq!(trace[0]["heads"]["threat"]["allowed"], true);
    }

    // #413: a near-duplicate earlier text must not replace the inference of a category head.
    // Its propagated output carried no label scores, so the joint arbitration fell back to
    // the current L2 values for `routing` and `sensitive_document`.
    #[test]
    fn similarity_propagation_only_stands_in_for_risk_heads() {
        let cache = HistoricalSimilarityCache::new(Arc::new(
            CacheCoordinator::from_config(crate::cache::ExactCacheConfig::default()).unwrap(),
        ));
        cache.remember(
            "test-space",
            &[1.0, 0.0],
            UNIFIED_L3_ASSET.spec.revision,
            vec![
                decision_output("routing", "tool_operation_request", 0.866),
                decision_output("sensitive_document", "other", 0.839),
                decision_output("injection", "attack", 0.97),
                decision_output("unsafe_action", "benign", 0.9),
            ],
        );
        let chunk = SelectedL3Chunk {
            text: "near duplicate".into(),
            start_byte: 0,
            end_byte: 14,
            priority: 0.0,
            head_priority: 1,
            source_order: 0,
            embedding: vec![1.0, 0.001],
            embedding_space: "test-space".to_string(),
            token_ids: Vec::new(),
            tokenizer_family: String::new(),
        };

        for head in ["routing", "sensitive_document", "unsafe_action"] {
            assert!(
                propagated_unified_output(&cache, &chunk, head).is_none(),
                "{head}"
            );
            assert!(
                historical_unified_positive(&cache, &chunk, head).is_none(),
                "{head}"
            );
        }
        let injection = propagated_unified_output(&cache, &chunk, "injection").unwrap();
        assert_eq!(injection.heads["injection"].class_name, "injection");
        assert_eq!(injection.heads["injection"].confidence, f64::from(0.97_f32));
    }

    #[test]
    fn unified_head_chunk_plan_keeps_per_head_relevance_from_union() {
        let chunks = (0..5)
            .map(|index| crate::pipeline::l3_schedule::SelectedL3Chunk {
                text: format!("chunk-{index}"),
                start_byte: index * 100,
                end_byte: (index + 1) * 100,
                priority: 0.0,
                head_priority: 1,
                source_order: index,
                embedding: vec![1.0, 0.0],
                embedding_space: "test-space".to_string(),
                token_ids: Vec::new(),
                tokenizer_family: String::new(),
            })
            .collect::<Vec<_>>();
        let candidates = vec![
            crate::ml::ntdb_executor::L3Candidate {
                span: ByteSpan {
                    start: 100,
                    end: 300,
                },
                promote_score: 0.9,
                promote_threshold: 0.7,
                source_pipeline: "threat".to_string(),
                source_model: "threat".to_string(),
                l2_class: "attack".to_string(),
            },
            crate::ml::ntdb_executor::L3Candidate {
                span: ByteSpan { start: 0, end: 400 },
                promote_score: 0.8,
                promote_threshold: 0.7,
                source_pipeline: "sensitive_document".to_string(),
                source_model: "sensitive_document".to_string(),
                l2_class: "web".to_string(),
            },
        ];

        let plan = unified_head_chunk_plan(&chunks, &candidates, "sensitive_document");

        assert_eq!(plan.l3_chunks_by_head.get("threat"), Some(&2));
        assert_eq!(plan.l3_chunks_by_head.get("sensitive_document"), Some(&4));
        assert!(!plan.heads_by_chunk[0].contains("threat"));
        assert!(plan.heads_by_chunk[1].contains("threat"));
        assert!(plan.heads_by_chunk[1].contains("sensitive_document"));
        assert!(!plan.heads_by_chunk[4].contains("sensitive_document"));
    }

    #[test]
    fn unified_physical_chunk_output_is_reused_across_heads() {
        let mut cache = HashMap::new();
        let mut calls = 0usize;

        let (first, first_inferred) = unified_physical_output(&mut cache, 7, || {
            calls += 1;
            Ok("physical-output".to_string())
        })
        .unwrap();
        let (second, second_inferred) = unified_physical_output(&mut cache, 7, || {
            calls += 1;
            Ok("must-not-run".to_string())
        })
        .unwrap();

        assert_eq!(first, second);
        assert!(first_inferred);
        assert!(!second_inferred);
        assert_eq!(calls, 1);
    }

    #[test]
    fn unified_key_includes_l3_policy_and_candidate_threshold() {
        let rank_policy = crate::L3SchedulerPolicy {
            clustering: L3ClusteringStrategy::RankOnly,
            ..crate::L3SchedulerPolicy::default()
        };
        let mut representative_policy = rank_policy.clone();
        representative_policy.clustering = L3ClusteringStrategy::Representative;
        let candidate = crate::ml::ntdb_executor::L3Candidate {
            span: ByteSpan { start: 0, end: 10 },
            promote_score: 0.9,
            promote_threshold: 0.7,
            source_pipeline: "threat".to_string(),
            source_model: "l2-threat".to_string(),
            l2_class: "promote".to_string(),
        };
        let mut different_threshold = candidate.clone();
        different_threshold.promote_threshold = 0.8;

        let rank_key = unified_key(
            None,
            "same text",
            crate::ExecutionBackend::Auto,
            &rank_policy,
            std::slice::from_ref(&candidate),
        );
        let representative_key = unified_key(
            None,
            "same text",
            crate::ExecutionBackend::Auto,
            &representative_policy,
            std::slice::from_ref(&candidate),
        );
        let threshold_key = unified_key(
            None,
            "same text",
            crate::ExecutionBackend::Auto,
            &rank_policy,
            &[different_threshold],
        );

        assert_ne!(rank_key, representative_key);
        assert_ne!(rank_key, threshold_key);
    }

    /// A one-chunk pass that answered `heads`.
    fn answered_run(heads: HashMap<String, UnifiedHeadOutput>) -> UnifiedRunResult {
        UnifiedRunResult {
            output: UnifiedModelOutput { heads },
            duration_ms: 1.0,
            queue_wait_ms: 0.0,
            chunk_count: 1,
            inferred_chunks: 1,
            propagated_chunks: 0,
            planned_l3_chunks: 1,
            resolved_chunks: 1,
            total_effective_chunks: 1,
            head_early_exits: HashSet::new(),
            resolved_chunks_by_head: HashMap::new(),
            total_chunks_by_head: HashMap::new(),
            cache_hits: 0,
            clustering: L3ClusteringStrategy::Disabled,
            physical_job_id: 1,
            chunk_trace: None,
            chunk_scores_by_head: HashMap::new(),
        }
    }

    /// A job a `cancel_l3` gate cancelled before it was queued still gets
    /// the answer the run cache holds for its pass: a cached repeat of a
    /// `multi` scan publishes the heads the first scan did.
    #[test]
    fn a_cancelled_job_gets_the_answer_its_cached_pass_holds() {
        let (requests, worker, routing) =
            super::super::tests::cancel_test_request(L3Strategy::Multi);
        let run = answered_run(HashMap::from([(
            "routing".to_string(),
            head_output("tool_call", 0.99),
        )]));
        remember_unified_result(&worker, unified_cache_key(&routing), &run);
        super::super::tests::finish_with_attack(&worker);
        L3Worker {
            state: Arc::clone(&worker),
        }
        .enqueue(routing);

        let registry = requests.state.lock().unwrap();
        let routing = registry
            .ready
            .iter()
            .find_map(|event| match event {
                crate::QueuedSecurityEvent::Result(queued)
                    if queued.result.category == "routing" =>
                {
                    Some(&queued.result)
                }
                _ => None,
            })
            .expect("routing result is published");
        assert_eq!(routing.level, "L3");
        assert!(!routing
            .layers
            .iter()
            .any(|layer| layer.layer_type == "l3_skipped"));
    }

    /// Regression: when full, keeping a run scanned the whole cache twice (for expired runs,
    /// then for the oldest), and the cache had no byte bound. It drops the oldest runs from
    /// the front now, within the entry and the byte bound.
    #[test]
    fn the_run_cache_drops_the_oldest_runs_within_both_bounds() {
        let run = answered_run(HashMap::new());
        let bytes = "a".len() + run.estimated_bytes();
        let bounds = |max_entries, max_bytes| crate::cache::MemoryCacheConfig {
            max_entries,
            max_bytes,
        };
        let now = Instant::now();
        let at = |ms| now + Duration::from_millis(ms);
        let mut cache = UnifiedCache::default();
        for (ms, key) in [(0, "a"), (1, "b"), (2, "c")] {
            cache.insert(key.to_string(), &run, at(ms), bounds(10, 2 * bytes));
        }
        // Two runs fit the bytes: the oldest made room.
        assert!(cache.get("a", now).is_none());
        assert!(cache.get("b", now).is_some() && cache.get("c", now).is_some());
        assert_eq!(cache.bytes, 2 * bytes);
        // A run kept again moves to the back.
        cache.insert("b".into(), &run, at(5), bounds(2, usize::MAX));
        cache.insert("d".into(), &run, at(6), bounds(2, usize::MAX));
        assert!(cache.get("c", now).is_none());
        assert!(cache.get("b", now).is_some() && cache.get("d", now).is_some());
        // A run over the byte bound on its own is not kept.
        cache.insert("e".into(), &run, at(7), bounds(10, bytes - 1));
        assert!(cache.get("e", now).is_none());
        // Expired runs leave from the front.
        cache.remove_expired(at(5) + UNIFIED_CACHE_TTL);
        assert!(cache.get("b", now).is_none() && cache.get("d", now).is_some());
        assert_eq!((cache.entries.len(), cache.bytes), (1, bytes));
    }

    /// Regression: a run kept again left its old place in the queue, and a hot key kept over
    /// and over piled up places until they reached the front (up to the hour runs live). The
    /// queue stays within twice the cache now, and the runs keep their order.
    #[test]
    fn a_hot_run_kept_again_does_not_pile_up_places() {
        let run = answered_run(HashMap::new());
        let bounds = crate::cache::MemoryCacheConfig {
            max_entries: 10,
            max_bytes: usize::MAX,
        };
        let now = Instant::now();
        let mut cache = UnifiedCache::default();
        cache.insert("cold".into(), &run, now, bounds);
        for ms in 1..=10_000 {
            cache.insert("hot".into(), &run, now + Duration::from_millis(ms), bounds);
            assert!(cache.order.len() <= 2 * cache.entries.len());
        }
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(
            cache.bytes,
            "cold".len() + "hot".len() + 2 * run.estimated_bytes()
        );
        // The cold run is still the oldest: it leaves first, the hot one when it expires.
        cache.remove_expired(now + UNIFIED_CACHE_TTL);
        assert!(cache.get("cold", now).is_none());
        assert!(cache.get("hot", now).is_some());
        cache.remove_expired(now + Duration::from_millis(10_000) + UNIFIED_CACHE_TTL);
        assert!(cache.entries.is_empty() && cache.order.is_empty());
        assert_eq!(cache.bytes, 0);
    }

    /// The run cache served `multi` repeats from memory with no bound, also
    /// with the gateway's memory cache switched off (`memory_max_entries: 0`).
    #[test]
    fn the_run_cache_keeps_the_memory_cache_bound() {
        let run = answered_run(HashMap::new());
        for (max_entries, kept) in [(0, vec![]), (2, vec!["b", "c"])] {
            let config = crate::cache::ExactCacheConfig {
                memory: crate::cache::MemoryCacheConfig {
                    max_entries,
                    ..Default::default()
                },
                ..Default::default()
            };
            let worker = super::super::L3Worker::start_with_cache(
                Arc::new(super::super::RequestRegistry::default()),
                config,
                1,
            )
            .unwrap();
            for key in ["a", "b", "c"] {
                remember_unified_result(&worker.state, key.to_string(), &run);
                std::thread::sleep(Duration::from_millis(2));
            }
            let mut cached = ["a", "b", "c"]
                .into_iter()
                .filter(|key| cached_unified_result(&worker.state, key).is_some())
                .collect::<Vec<_>>();
            cached.sort_unstable();
            assert_eq!(cached, kept, "max_entries {max_entries}");
        }
    }
}
