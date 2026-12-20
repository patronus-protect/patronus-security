// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::cache::{
    CacheCoordinator, CacheError, ExactCacheConfig, HistoricalSimilarityCache, PiiChunkCache,
};
use crate::ml::dynamic_pii::DynamicPiiRuntime;
use crate::ml::ntdb_executor::{L2ChunkOutput, L3Candidate};
use crate::ml::onnx::{LazyOnnxTextClassifier, TokenTextChunk};
use crate::ml::unified_onnx::{LazyUnifiedOnnxClassifier, UNIFIED_MODEL};
use crate::pipeline::l3_schedule::{attach_l2_embeddings, selected_l3_chunks, SelectedL3Chunk};
use crate::{
    dynamic_pii::{DynamicPiiInferenceGroup, DynamicPiiSourceChunk, DynamicPiiTextRange},
    DynamicPiiConfig, L3Strategy, QueuedSecurityEvent, QueuedSecurityProgress,
    QueuedSecurityScanResult, RequestId, ScanExecution, SecurityFailure, SecurityFailureKind,
    SecurityFailureStage, SecurityLevel, SecurityRequestCompletion, SecurityScanResult,
};

use super::decision_cache::DecisionCache;
use super::l3_routing::estimated_cost_ms;
use super::{degraded_result, error_layer, timeout_layer, L3_ERROR, L3_TIMEOUT};
use patronus_ark_core::cascade::{
    gate_reads, l3_cancelled, pipeline_allowed, Cascade, ConditionalPipelineGate, GateResult,
    LayerOutput, PendingModule, CANCEL_L3_REASON,
};

mod active_run;
mod dedicated;
#[cfg(all(test, feature = "l3-early-exit"))]
pub(crate) use dedicated::layered_test_slot;
mod unified;

#[cfg(feature = "test-util")]
pub use dedicated::selected_l3_chunks_for_test;
#[cfg(feature = "test-util")]
pub use unified::{
    aggregate_unified_head_for_test, public_unified_class_for_test,
    replace_unified_pending_layer_for_test, unified_coalescing_snapshot,
    unified_metadata_details_for_test, unified_outputs_have_same_classes_for_heads_for_test,
    UnifiedCoalescingSnapshot,
};

type L3ModelHandle = Arc<Mutex<LazyOnnxTextClassifier>>;
type DynamicPiiHandle = Arc<Mutex<DynamicPiiRuntime>>;
type UnifiedModelHandle = Arc<Mutex<LazyUnifiedOnnxClassifier>>;
type TigerGuardHandle = Arc<Mutex<patronus_ark_core::wolf::WolfRunner>>;
pub(super) const L3_DIRECT_CONTENT_TOKEN_LIMIT: usize = crate::ml::tokenizer::CONTENT_TOKENS;
const L3_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) struct RequestRegistry {
    pub state: Mutex<RequestRegistryState>,
    pub available: Condvar,
}

pub(crate) struct RequestRegistryState {
    pub requests: HashMap<RequestId, RequestState>,
    pub ready: VecDeque<QueuedSecurityEvent>,
    active_runs: HashMap<(RequestId, u64), active_run::ActiveRun>,
}

impl RequestRegistry {
    /// The jobs of `request_id` a `cancel_l3` gate cancelled.
    fn cancelled_jobs(&self, request_id: &str) -> HashSet<u64> {
        self.state
            .lock()
            .expect("request registry mutex poisoned")
            .requests
            .get(request_id)
            .map(|request| request.cancelled_jobs.clone())
            .unwrap_or_default()
    }

    /// Whether a `cancel_l3` gate cancelled job `job_id` of `request_id`.
    fn is_cancelled(&self, request_id: &str, job_id: u64) -> bool {
        self.state
            .lock()
            .expect("request registry mutex poisoned")
            .requests
            .get(request_id)
            .is_some_and(|request| request.cancelled_jobs.contains(&job_id))
    }
}

impl Default for RequestRegistry {
    fn default() -> Self {
        Self {
            state: Mutex::new(RequestRegistryState {
                requests: HashMap::new(),
                ready: VecDeque::new(),
                active_runs: HashMap::new(),
            }),
            available: Condvar::new(),
        }
    }
}

pub(crate) struct RequestState {
    pub pending_l3_job_ids: HashSet<u64>,
    pub pending_l3_job_categories: HashMap<u64, String>,
    pub gate_results: HashMap<String, Vec<String>>,
    pub gate_chunk_results: HashMap<String, Vec<DynamicPiiSourceChunk>>,
    pub pending_dynamic_pii: Option<PendingDynamicPii>,
    pub usable_results: usize,
    pub failures: Vec<SecurityFailure>,
    pub completion: Option<SecurityRequestCompletion>,
    /// The request's cascade (its settings are the gate key `cascade`).
    pub cascade: Cascade,
    /// The cascade's module of each pending L3 job, by job id: the job's
    /// answer decides it ([`Cascade::after_l3`]).
    pub pending_modules: HashMap<u64, PendingModule>,
    /// The request's metadata, which its conditional gates read.
    pub metadata: serde_json::Value,
    /// The request's conditional gates: its `cancel_l3` gates cancel the L3
    /// jobs that have not answered yet ([`cancel_l3_jobs`]).
    pub conditional: Vec<ConditionalPipelineGate>,
    /// Core's gate results of the request so far: its L1 and L2 results and
    /// the L3 answers of the jobs that finished.
    pub results: Vec<GateResult>,
    /// The L3 jobs a `cancel_l3` gate cancelled.
    pub cancelled_jobs: HashSet<u64>,
    /// The request's Tiger Guard passes, by the hash of the text they read:
    /// its `toxic_language` and `harmful_content` jobs share one pass per text
    /// ([`dedicated::shared_tiger_guard_pass`]).
    pub tiger_guard_passes: HashMap<[u8; 32], patronus_ark_core::wolf::WolfResult>,
    /// What the `text_selection` extension kept of the request's modules: their results leave
    /// the gateway with offsets in the whole text again.
    pub text_selections: Vec<crate::pipeline::security::text_selection::Selection>,
    /// The request's control: [`crate::SecurityGateway::cancel`] cancels it,
    /// which stops the request's L1 and L2 work where it checks the control.
    pub control: patronus_ark_core::ScanControl,
    /// The watch on `control`'s deadline, when it has one: at the deadline
    /// the gateway ends the request with a timeout failure. Dropped with
    /// the request.
    pub deadline: Option<patronus_ark_core::AbortRegistration>,
}

impl RequestState {
    pub(crate) fn running() -> Self {
        Self {
            pending_l3_job_ids: HashSet::new(),
            pending_l3_job_categories: HashMap::new(),
            gate_results: HashMap::new(),
            gate_chunk_results: HashMap::new(),
            pending_dynamic_pii: None,
            usable_results: 0,
            failures: Vec::new(),
            completion: None,
            cascade: Cascade::default(),
            pending_modules: HashMap::new(),
            metadata: serde_json::Value::Null,
            conditional: Vec::new(),
            results: Vec::new(),
            cancelled_jobs: HashSet::new(),
            tiger_guard_passes: HashMap::new(),
            text_selections: Vec::new(),
            control: patronus_ark_core::ScanControl::default(),
            deadline: None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct L3Worker {
    state: Arc<L3WorkerState>,
}

struct L3WorkerState {
    jobs: Mutex<Vec<L3WorkerJob>>,
    scheduler: Mutex<FairSchedulerState>,
    available: Condvar,
    models: Mutex<HashMap<String, L3ModelHandle>>,
    dynamic_pii_models: Mutex<HashMap<String, DynamicPiiHandle>>,
    /// Core's Tiger Guard runner, the L3 of `toxic_language` and
    /// `harmful_content` behind the cascade.
    tiger_guard: Mutex<Option<TigerGuardHandle>>,
    unified_model: Mutex<Option<UnifiedModelHandle>>,
    unified_runs: Mutex<HashMap<String, unified::UnifiedRunState>>,
    unified_cache: Mutex<unified::UnifiedCache>,
    chunk_cache: Arc<DecisionCache>,
    exact_cache: Arc<CacheCoordinator>,
    pii_chunk_cache: Arc<PiiChunkCache>,
    similarity_cache: Arc<HistoricalSimilarityCache>,
    requests: Arc<RequestRegistry>,
    next_sequence: Mutex<u64>,
}

impl L3WorkerState {
    /// A worker's state for `requests` without models, its caches on
    /// `exact_cache`.
    fn new(requests: Arc<RequestRegistry>, exact_cache: Arc<CacheCoordinator>) -> Self {
        Self {
            jobs: Mutex::new(Vec::new()),
            scheduler: Mutex::new(FairSchedulerState::default()),
            available: Condvar::new(),
            models: Mutex::new(HashMap::new()),
            dynamic_pii_models: Mutex::new(HashMap::new()),
            tiger_guard: Mutex::new(None),
            unified_model: Mutex::new(None),
            unified_runs: Mutex::new(HashMap::new()),
            unified_cache: Mutex::default(),
            chunk_cache: Arc::new(DecisionCache::default()),
            pii_chunk_cache: Arc::new(PiiChunkCache::new(Arc::clone(&exact_cache))),
            similarity_cache: Arc::new(HistoricalSimilarityCache::new(Arc::clone(&exact_cache))),
            exact_cache,
            requests,
            next_sequence: Mutex::new(0),
        }
    }

    /// A worker's state for `requests` without models, on a memory-only cache.
    #[cfg(any(test, feature = "test-util"))]
    fn for_tests(requests: Arc<RequestRegistry>) -> Self {
        Self::new(
            requests,
            Arc::new(
                CacheCoordinator::from_config(ExactCacheConfig::default())
                    .expect("memory-only exact cache must initialize"),
            ),
        )
    }
}

#[derive(Default)]
struct FairSchedulerState {
    deficits_ms: HashMap<String, f64>,
    observed_cost_ms: HashMap<String, f64>,
    cursor: Option<String>,
}

#[derive(Clone)]
struct L3WorkerJob {
    job_id: u64,
    request_id: RequestId,
    category: String,
    model: String,
    input: L3WorkerInput,

    fallback: SecurityScanResult,
    priority: usize,
    ttl_ms: u64,
    inference_timeout_ms: u64,
    estimated_cost_ms: u64,
    fairness_quantum_ms: u64,
    max_wait_ms: u64,
    enqueued_at: Instant,
    execution: ScanExecution,
    unified_run_key: Option<String>,
    unified_cache_key: Option<String>,
    l3_candidates: Vec<L3Candidate>,
    l2_chunk_outputs: Arc<[L2ChunkOutput]>,
    dynamic_pii_config: Option<DynamicPiiConfig>,
    dynamic_pii_inference_groups: Vec<DynamicPiiInferenceGroup>,
    dynamic_pii_activated_rules: Vec<usize>,
    pending: Option<PendingModule>,
    sequence: u64,
    #[cfg(feature = "test-util")]
    test_delay_ms: Option<u64>,
}

#[derive(Clone)]
enum L3WorkerInput {
    Text(Arc<str>),
    PlannedChunks(Vec<SelectedL3Chunk>),
}

#[derive(Clone)]
pub(crate) struct L3JobSpec {
    pub job_id: u64,
    pub request_id: RequestId,
    pub category: String,
    pub model: String,
    pub text: Arc<str>,
    pub fallback: SecurityScanResult,
    pub priority: usize,
    pub ttl_ms: u64,
    pub inference_timeout_ms: u64,
    pub execution: ScanExecution,
    pub l3_candidates: Vec<L3Candidate>,
    pub l2_chunk_outputs: Arc<[L2ChunkOutput]>,
    pub dynamic_pii_config: Option<DynamicPiiConfig>,
    pub dynamic_pii_inference_groups: Vec<DynamicPiiInferenceGroup>,
    pub dynamic_pii_activated_rules: Vec<usize>,
    /// The cascade's module the job answers: the escalation it reads.
    pub pending: Option<PendingModule>,
}

impl L3JobSpec {
    /// See [`layered_escalation`].
    fn layered_escalation(&self) -> Option<&patronus_ark_core::cascade::EscalationSignal> {
        layered_escalation(self.pending.as_ref())
    }

    /// See [`runs_unified`].
    fn runs_unified(&self) -> bool {
        runs_unified(
            &self.execution,
            self.dynamic_pii_config.is_some(),
            &self.model,
            self.layered_escalation().is_some(),
        )
    }
}

impl L3WorkerJob {
    /// See [`layered_escalation`].
    fn layered_escalation(&self) -> Option<&patronus_ark_core::cascade::EscalationSignal> {
        layered_escalation(self.pending.as_ref())
    }

    /// See [`runs_unified`].
    fn runs_unified(&self) -> bool {
        runs_unified(
            &self.execution,
            self.dynamic_pii_config.is_some(),
            &self.model,
            self.layered_escalation().is_some(),
        )
    }
}

/// The escalation of a layered-exit L2 (exit 0, [`crate::ml::layered::LAYERED_L2_LAYER`]) a job
/// continues, whose L3 runs the windows that L2 kept: the module's `pending` signal when that
/// L2 gave it. `None`: Wolf answers alone.
fn layered_escalation(
    pending: Option<&PendingModule>,
) -> Option<&patronus_ark_core::cascade::EscalationSignal> {
    pending
        .map(PendingModule::signal)
        .filter(|signal| signal.source == crate::ml::layered::LAYERED_L2_LAYER)
}

/// A module of the default cascade that waits for L3 after an L2 that escalated with
/// `signal` (detecting it on its own cuts when `signal.detected_alone`), and its execution.
#[cfg(test)]
pub(crate) fn pending_l3(
    module: crate::SecurityCategory,
    signal: patronus_ark_core::cascade::EscalationSignal,
) -> (ScanExecution, PendingModule) {
    use patronus_ark_core::cascade::CascadeStep;
    let execution = ScanExecution::with_gates(
        SecurityLevel::L3,
        crate::ScanGateMatrix::levels(true, true, true),
    );
    let cascade = &execution.gates().cascade;
    let metadata = serde_json::Value::Null;
    let step = cascade.start(&execution, &metadata, module, cascade.l1_off(module), &[]);
    let CascadeStep::NeedsL2(pending) = step else {
        panic!("{step:?}");
    };
    let l2 = LayerOutput {
        result: crate::LayerResult {
            level: "L2".to_string(),
            layer_type: "l2".to_string(),
            class_name: "attack".to_string(),
            confidence: 0.9,
            matched: false,
            duration_ms: 0.0,
            thresholds: HashMap::new(),
            details: HashMap::new(),
        },
        escalation: Some(signal),
    };
    let step = cascade.after_l2(&execution, &metadata, pending, Some(l2), &mut Vec::new());
    let CascadeStep::NeedsL3(pending) = step else {
        panic!("{step:?}");
    };
    (execution, pending)
}

pub(crate) struct PendingDynamicPii {
    pub job: L3JobSpec,
}

impl L3Worker {
    /// A worker for `requests` on `cache_config` whose `threads` threads take its jobs.
    pub(crate) fn start_with_cache(
        requests: Arc<RequestRegistry>,
        cache_config: ExactCacheConfig,
        threads: usize,
    ) -> Result<Self, CacheError> {
        let state = Arc::new(L3WorkerState::new(
            requests,
            Arc::new(CacheCoordinator::from_config(cache_config)?),
        ));
        for _ in 0..threads.max(1) {
            let worker_state = Arc::clone(&state);
            thread::spawn(move || worker_loop(worker_state));
        }
        Ok(Self { state })
    }

    pub(crate) fn next_job_id(&self) -> u64 {
        let mut next = self
            .state
            .next_sequence
            .lock()
            .expect("l3 sequence mutex poisoned");
        let sequence = *next;
        *next += 1;
        sequence
    }

    pub(crate) fn flush_cache(&self) -> Result<(), CacheError> {
        self.state.exact_cache.flush()
    }

    pub(crate) fn reset_cache_connections(&self) -> Result<(), CacheError> {
        self.state.exact_cache.reset_persistent_connections()
    }

    pub(crate) fn reset_cache(&self, until_unix_ms: u64) -> Result<usize, CacheError> {
        self.state.exact_cache.reset_cache(until_unix_ms)
    }

    pub(crate) fn cache_storage_location(&self) -> Option<std::path::PathBuf> {
        self.state
            .exact_cache
            .storage_location()
            .map(std::path::Path::to_path_buf)
    }

    pub(crate) fn register_model(
        &self,
        model: impl Into<String>,
        classifier: LazyOnnxTextClassifier,
    ) {
        self.state
            .models
            .lock()
            .expect("l3 model registry mutex poisoned")
            .insert(model.into(), Arc::new(Mutex::new(classifier)));
    }

    /// Register Core's Tiger Guard runner as the L3 of its categories.
    pub(crate) fn register_tiger_guard(&self, runner: patronus_ark_core::wolf::WolfRunner) {
        *self
            .state
            .tiger_guard
            .lock()
            .expect("tiger guard mutex poisoned") = Some(Arc::new(Mutex::new(runner)));
    }

    /// Whether Tiger Guard is registered.
    pub(crate) fn has_tiger_guard(&self) -> bool {
        self.state
            .tiger_guard
            .lock()
            .expect("tiger guard mutex poisoned")
            .is_some()
    }

    pub(crate) fn stop_models(&self) {
        let models = self
            .state
            .models
            .lock()
            .expect("l3 model registry mutex poisoned");
        for model in models.values() {
            model
                .lock()
                .expect("l3 model mutex poisoned")
                .force_unload();
        }
        drop(models);

        let dynamic_models = self
            .state
            .dynamic_pii_models
            .lock()
            .expect("dynamic-pii model registry mutex poisoned");
        for model in dynamic_models.values() {
            model
                .lock()
                .expect("dynamic-pii model mutex poisoned")
                .force_unload();
        }
        drop(dynamic_models);

        let unified = self
            .state
            .unified_model
            .lock()
            .expect("unified model registry mutex poisoned");
        if let Some(model) = unified.as_ref() {
            model
                .lock()
                .expect("unified model mutex poisoned")
                .force_unload();
        }
        drop(unified);

        self.state
            .unified_runs
            .lock()
            .expect("unified run mutex poisoned")
            .clear();
        self.state
            .unified_cache
            .lock()
            .expect("unified cache mutex poisoned")
            .clear();
    }

    pub(crate) fn has_model(&self, model: &str) -> bool {
        self.state
            .models
            .lock()
            .expect("l3 model registry mutex poisoned")
            .contains_key(model)
            || self
                .state
                .dynamic_pii_models
                .lock()
                .expect("dynamic-pii model registry mutex poisoned")
                .contains_key(model)
            || (model == UNIFIED_MODEL
                && self
                    .state
                    .unified_model
                    .lock()
                    .expect("unified model registry mutex poisoned")
                    .is_some())
    }

    pub(crate) fn register_unified(&self, classifier: LazyUnifiedOnnxClassifier) {
        *self
            .state
            .unified_model
            .lock()
            .expect("unified model registry mutex poisoned") =
            Some(Arc::new(Mutex::new(classifier)));
    }

    pub(crate) fn configure_strategy(&self, strategy: L3Strategy) {
        match strategy {
            L3Strategy::Dedicated => {
                *self
                    .state
                    .unified_model
                    .lock()
                    .expect("unified model registry mutex poisoned") = None;
                self.state
                    .unified_runs
                    .lock()
                    .expect("unified run mutex poisoned")
                    .clear();
                self.state
                    .unified_cache
                    .lock()
                    .expect("unified cache mutex poisoned")
                    .clear();
            }
            L3Strategy::Multi => {
                self.state
                    .models
                    .lock()
                    .expect("l3 model registry mutex poisoned")
                    .clear();
            }
        }
    }

    pub(crate) fn register_dynamic_pii(
        &self,
        model: impl Into<String>,
        runtime: DynamicPiiRuntime,
    ) {
        self.state
            .dynamic_pii_models
            .lock()
            .expect("dynamic-pii model registry mutex poisoned")
            .insert(model.into(), Arc::new(Mutex::new(runtime)));
    }

    /// Queue `spec`, or finish it as cancelled when a `cancel_l3` gate
    /// cancelled it before it got here (a `multi` subscriber still gets an
    /// answer its pass already holds, [`unified::enqueue`]).
    pub(crate) fn enqueue(&self, spec: L3JobSpec) {
        if spec.runs_unified() {
            unified::enqueue(self, spec);
            return;
        }
        if self
            .state
            .requests
            .is_cancelled(&spec.request_id, spec.job_id)
        {
            finish_cancelled(
                &self.state,
                spec.job_id,
                spec.request_id,
                spec.fallback,
                &spec.execution,
            );
            return;
        }
        self.enqueue_physical(spec);
    }

    fn enqueue_physical(&self, spec: L3JobSpec) {
        let job = match self.build_physical_job(spec, None, None) {
            Ok(job) => job,
            Err((job_id, request_id, result)) => {
                finish_job(&self.state, job_id, request_id, result);
                return;
            }
        };
        self.state
            .jobs
            .lock()
            .expect("l3 job queue mutex poisoned")
            .push(job);
        self.state.available.notify_one();
    }

    fn enqueue_unified_physical(&self, spec: L3JobSpec, run_key: String, cache_key: String) {
        let job = match self.build_physical_job(spec, Some(run_key), Some(cache_key)) {
            Ok(job) => job,
            Err((job_id, request_id, result)) => {
                finish_job(&self.state, job_id, request_id, result);
                return;
            }
        };
        self.state
            .jobs
            .lock()
            .expect("l3 job queue mutex poisoned")
            .push(job);
        self.state.available.notify_one();
    }

    /// Run the queued `multi` pass `run_key` first: a subscriber that joined
    /// it reads into a `cancel_l3` gate ([`super::job_priority`]).
    fn raise_unified_physical(&self, run_key: &str) {
        if let Some(job) = self
            .state
            .jobs
            .lock()
            .expect("l3 job queue mutex poisoned")
            .iter_mut()
            .find(|job| job.unified_run_key.as_deref() == Some(run_key))
        {
            job.priority = super::CANCEL_READ_PRIORITY;
        }
    }

    #[allow(clippy::result_large_err)]
    fn build_physical_job(
        &self,
        spec: L3JobSpec,
        unified_run_key: Option<String>,
        unified_cache_key: Option<String>,
    ) -> Result<L3WorkerJob, (u64, RequestId, SecurityScanResult)> {
        let (estimated_cost_ms, fairness_quantum_ms, max_wait_ms) = scheduling_values(&spec);
        let input = match self.input_for_spec(&spec) {
            Ok(input) => input,
            Err(error) => {
                let result = degraded_result(
                    spec.fallback,
                    spec.execution.ntdb_operating_point(),
                    L3_ERROR,
                    Some(error_layer(0.0, spec.ttl_ms, error)),
                );
                return Err((spec.job_id, spec.request_id, result));
            }
        };
        Ok(L3WorkerJob {
            job_id: spec.job_id,
            request_id: spec.request_id,
            category: spec.category,
            model: spec.model,
            input,
            fallback: spec.fallback,
            priority: spec.priority,
            ttl_ms: spec.ttl_ms,
            inference_timeout_ms: spec.inference_timeout_ms,
            estimated_cost_ms,
            fairness_quantum_ms,
            max_wait_ms,
            enqueued_at: Instant::now(),
            execution: spec.execution,
            unified_run_key,
            unified_cache_key,
            l3_candidates: spec.l3_candidates,
            l2_chunk_outputs: spec.l2_chunk_outputs,
            dynamic_pii_config: spec.dynamic_pii_config,
            dynamic_pii_inference_groups: spec.dynamic_pii_inference_groups,
            dynamic_pii_activated_rules: spec.dynamic_pii_activated_rules,
            pending: spec.pending,
            sequence: spec.job_id,
            #[cfg(feature = "test-util")]
            test_delay_ms: None,
        })
    }

    fn input_for_spec(&self, spec: &L3JobSpec) -> Result<L3WorkerInput, String> {
        if spec.dynamic_pii_config.is_some()
            || spec.model == patronus_ark_core::wolf::TIGER_GUARD_SMALL.id
            || (spec.execution.l3_strategy() == L3Strategy::Dedicated
                && spec.model == crate::assets::WOLF_PIPELINE_MODEL)
            || spec.layered_escalation().is_some()
        {
            // Wolf and Tiger Guard own their complete document tokenization/windowing in Core.
            return Ok(L3WorkerInput::Text(spec.text.clone()));
        }
        self.plan_chunks_for_spec(spec)
            .map(L3WorkerInput::PlannedChunks)
    }

    fn plan_chunks_for_spec(&self, spec: &L3JobSpec) -> Result<Vec<SelectedL3Chunk>, String> {
        let token_chunks = token_chunks_from_l2_outputs(spec)?;
        let clustering = if spec.execution.l3_strategy() == L3Strategy::Multi {
            unified::selection_clustering_for_spec(spec)
        } else {
            spec.execution
                .l3_policy()
                .pipeline_policy(&spec.category, &spec.model)
                .clustering
        };
        let mut chunks = selected_l3_chunks(token_chunks, &spec.l3_candidates, clustering);
        if chunks.is_empty() {
            return Err("L3 candidates do not contain any prepared L2 chunk".to_string());
        }
        attach_l2_embeddings(&mut chunks, &spec.l2_chunk_outputs);
        Ok(chunks)
    }

    pub(crate) fn resolve_dynamic_pii(&self, request_id: &str) {
        resolve_dynamic_pii(&self.state, request_id);
    }

    pub(crate) fn remove_request(&self, request_id: &str) {
        unified::remove_request(&self.state, request_id);
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn enqueue_test_delay(&self, spec: L3JobSpec, delay_ms: u64) {
        self.enqueue_test_delays(vec![(spec, delay_ms)]);
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn enqueue_test_delays(&self, specs: Vec<(L3JobSpec, u64)>) {
        let mut jobs = self.state.jobs.lock().expect("l3 job queue mutex poisoned");
        for (spec, delay_ms) in specs {
            let (estimated_cost_ms, fairness_quantum_ms, max_wait_ms) = scheduling_values(&spec);
            jobs.push(L3WorkerJob {
                job_id: spec.job_id,
                request_id: spec.request_id,
                category: spec.category,
                model: spec.model,
                input: L3WorkerInput::Text(spec.text),
                fallback: spec.fallback,
                priority: spec.priority,
                ttl_ms: spec.ttl_ms,
                inference_timeout_ms: spec.inference_timeout_ms,
                estimated_cost_ms,
                fairness_quantum_ms,
                max_wait_ms,
                enqueued_at: Instant::now(),
                execution: spec.execution,
                unified_run_key: None,
                unified_cache_key: None,
                l3_candidates: spec.l3_candidates,
                l2_chunk_outputs: spec.l2_chunk_outputs,
                dynamic_pii_config: spec.dynamic_pii_config,
                dynamic_pii_inference_groups: spec.dynamic_pii_inference_groups,
                dynamic_pii_activated_rules: spec.dynamic_pii_activated_rules,
                pending: spec.pending,
                sequence: spec.job_id,
                test_delay_ms: Some(delay_ms),
            });
        }
        drop(jobs);
        // Several jobs at once: every idle L3 thread may take one.
        self.state.available.notify_all();
    }
}

fn worker_loop(state: Arc<L3WorkerState>) {
    loop {
        let job = next_job(&state);
        sweep_expired_models(&state);
        let Some(job) = admit_job(&state, job) else {
            continue;
        };
        let workload = job.category.clone();
        let configured_cost_ms = job.estimated_cost_ms;
        #[cfg(feature = "test-util")]
        let simulated_cost_ms = job.test_delay_ms.map(|delay| delay as f64);
        let started = Instant::now();
        if job.runs_unified() {
            let run_key = unified::run_key_for_job(&job);
            let cache_key = unified::cache_key_for_job(&job);
            let outcome = unified::execute(&state, job);
            observe_cost(
                &state,
                UNIFIED_MODEL,
                configured_cost_ms,
                started.elapsed().as_secs_f64() * 1_000.0,
            );
            unified::finish_run(&state, run_key, cache_key, outcome);
            continue;
        }
        let (job_id, request_id, result) = dedicated::execute(&state, job);
        let actual_cost_ms = started.elapsed().as_secs_f64() * 1_000.0;
        // Synthetic delay jobs model a known service cost. OS scheduling jitter
        // must not change the fairness policy exercised by those tests.
        #[cfg(feature = "test-util")]
        let actual_cost_ms = simulated_cost_ms.unwrap_or(actual_cost_ms);
        observe_cost(&state, &workload, configured_cost_ms, actual_cost_ms);
        finish_job(&state, job_id, request_id, result);
    }
}

/// `job`, unless a `cancel_l3` gate cancelled it while it was queued: then it
/// ends as cancelled here ([`finish_cancelled`]), and a `multi` pass runs only
/// for the subscribers still left ([`unified::keeps_subscribers`]).
fn admit_job(state: &Arc<L3WorkerState>, job: L3WorkerJob) -> Option<L3WorkerJob> {
    if job.unified_run_key.is_some() {
        return unified::keeps_subscribers(state, &job).then_some(job);
    }
    if !state.requests.is_cancelled(&job.request_id, job.job_id) {
        return Some(job);
    }
    finish_cancelled(
        state,
        job.job_id,
        job.request_id,
        job.fallback,
        &job.execution,
    );
    None
}

fn next_job(state: &Arc<L3WorkerState>) -> L3WorkerJob {
    let mut jobs = state.jobs.lock().expect("l3 job queue mutex poisoned");
    loop {
        let expired = drain_expired_jobs(&mut jobs);
        if !expired.is_empty() {
            drop(jobs);
            finish_expired_jobs(state, expired);
            jobs = state.jobs.lock().expect("l3 job queue mutex poisoned");
            continue;
        }
        if !jobs.is_empty() {
            let mut scheduler = state.scheduler.lock().expect("l3 scheduler mutex poisoned");
            let selected = select_fair_job(&jobs, &mut scheduler);
            return jobs.swap_remove(selected);
        }
        let (next_jobs, wait) = state
            .available
            .wait_timeout(jobs, L3_IDLE_SWEEP_INTERVAL)
            .expect("l3 job queue mutex poisoned");
        jobs = next_jobs;
        if wait.timed_out() && jobs.is_empty() {
            drop(jobs);
            sweep_expired_models(state);
            jobs = state.jobs.lock().expect("l3 job queue mutex poisoned");
        }
    }
}

fn drain_expired_jobs(jobs: &mut Vec<L3WorkerJob>) -> Vec<L3WorkerJob> {
    let mut expired = Vec::new();
    let mut index = 0;
    while index < jobs.len() {
        if queue_ttl_expired(&jobs[index]) {
            expired.push(jobs.swap_remove(index));
        } else {
            index += 1;
        }
    }
    expired
}

fn queue_ttl_expired(job: &L3WorkerJob) -> bool {
    job.enqueued_at.elapsed().as_millis() >= u128::from(job.ttl_ms)
}

fn finish_expired_jobs(state: &Arc<L3WorkerState>, jobs: Vec<L3WorkerJob>) {
    for job in jobs {
        finish_expired_job(state, job);
    }
}

fn finish_expired_job(state: &Arc<L3WorkerState>, job: L3WorkerJob) {
    let queued_ms = elapsed_ms(job.enqueued_at);
    if job.runs_unified() {
        let run_key = unified::run_key_for_job(&job);
        let cache_key = unified::cache_key_for_job(&job);
        unified::finish_run(
            state,
            run_key,
            cache_key,
            unified::UnifiedRunOutcome::Failed(unified::UnifiedRunFailure::Timeout {
                queued_ms,
                timeout_ms: job.ttl_ms,
                reason: "expired_before_inference",
            }),
        );
        return;
    }

    let result = timeout_result(&job, "expired_before_inference", queued_ms);
    finish_job(state, job.job_id, job.request_id, result);
}

/// The degraded result of `job` that timed out for `reason` after
/// `queued_ms` ([`degraded_result`]).
fn timeout_result(job: &L3WorkerJob, reason: &str, queued_ms: f64) -> SecurityScanResult {
    let mut layer = timeout_layer(queued_ms, job.ttl_ms);
    layer.details.extend([
        ("timeout_reason".to_string(), serde_json::json!(reason)),
        (
            "queue_timeout_ms".to_string(),
            serde_json::json!(job.ttl_ms),
        ),
        (
            "inference_timeout_ms".to_string(),
            serde_json::json!(job.inference_timeout_ms),
        ),
    ]);
    degraded_result(
        job.fallback.clone(),
        job.execution.ntdb_operating_point(),
        L3_TIMEOUT,
        Some(layer),
    )
}

/// Whether a job runs on the shared `multi` model: under that strategy, except
/// Dynamic PII (GLiNER), Tiger Guard and the L3 of a layered-exit package after its L2
/// escalated (`layered`, on Wolf), which run their own models.
fn runs_unified(
    execution: &crate::ScanExecution,
    dynamic_pii: bool,
    model: &str,
    layered: bool,
) -> bool {
    execution.l3_strategy() == L3Strategy::Multi
        && !dynamic_pii
        && !layered
        && model != patronus_ark_core::wolf::TIGER_GUARD_SMALL.id
}

fn scheduling_values(spec: &L3JobSpec) -> (u64, u64, u64) {
    let policy = spec.execution.l3_policy();
    (
        estimated_cost_ms(policy, &spec.category, &spec.model),
        policy.fairness_quantum_ms.max(1),
        policy.max_wait_ms,
    )
}

fn token_chunks_from_l2_outputs(spec: &L3JobSpec) -> Result<Vec<TokenTextChunk>, String> {
    if spec.l2_chunk_outputs.is_empty() {
        return Err("L3 requires prepared NTDB v4 token chunks".to_string());
    }

    let mut outputs = spec.l2_chunk_outputs.to_vec();
    outputs.sort_by_key(|output| (output.span.start, output.span.end));

    let mut chunks = Vec::with_capacity(outputs.len());
    let mut index = 0;
    while index < outputs.len() {
        let span = outputs[index].span;
        let mut group_end = index + 1;
        while group_end < outputs.len() && outputs[group_end].span == span {
            group_end += 1;
        }
        let output = &outputs[index];
        for duplicate in &outputs[index..group_end] {
            if !direct_l3_token_handoff_usable(duplicate) {
                return Err(format!(
                    "invalid mmBERT L2 chunk at {}..{}: {} content tokens",
                    span.start,
                    span.end,
                    duplicate.token_ids.len()
                ));
            }
            if duplicate.token_ids != output.token_ids {
                return Err(format!(
                    "conflicting L2 token IDs at {}..{}",
                    span.start, span.end
                ));
            }
        }
        let text = spec.text.get(span.start..span.end).ok_or_else(|| {
            format!(
                "L2 chunk span {}..{} is not a valid source text range",
                span.start, span.end
            )
        })?;
        chunks.push(TokenTextChunk {
            text: text.to_string(),
            start_byte: span.start,
            end_byte: span.end,
            token_ids: output.token_ids.clone(),
            tokenizer_family: output.tokenizer_family.clone(),
        });
        index = group_end;
    }
    Ok(chunks)
}

fn direct_l3_token_handoff_usable(output: &L2ChunkOutput) -> bool {
    (!output.token_ids.is_empty() || output.span.start == output.span.end)
        && output.token_ids.len() <= L3_DIRECT_CONTENT_TOKEN_LIMIT
        && output.tokenizer_family.eq_ignore_ascii_case("mmbert")
}

fn select_fair_job(jobs: &[L3WorkerJob], scheduler: &mut FairSchedulerState) -> usize {
    let eligible_indices = eligible_l3_job_indices(jobs);
    if let Some((index, _)) = jobs
        .iter()
        .enumerate()
        .filter(|(index, _)| eligible_indices.contains(index))
        .filter(|(_, job)| {
            job.max_wait_ms > 0
                && job.enqueued_at.elapsed().as_millis() >= u128::from(job.max_wait_ms)
        })
        .min_by(|(_, left), (_, right)| {
            left.enqueued_at
                .cmp(&right.enqueued_at)
                .then_with(|| left.sequence.cmp(&right.sequence))
        })
    {
        return index;
    }

    let mut workloads = eligible_indices
        .iter()
        .map(|index| jobs[*index].category.clone())
        .collect::<Vec<_>>();
    if workloads.is_empty() {
        workloads = jobs
            .iter()
            .map(|job| job.category.clone())
            .collect::<Vec<_>>();
    }
    workloads.sort();
    workloads.dedup();
    workloads.sort_by_key(|workload| {
        eligible_indices
            .iter()
            .filter(|index| jobs[**index].category == *workload)
            .map(|index| (jobs[*index].priority, jobs[*index].sequence))
            .min()
            .or_else(|| {
                jobs.iter()
                    .filter(|job| &job.category == workload)
                    .map(|job| (job.priority, job.sequence))
                    .min()
            })
            .unwrap()
    });
    let active = workloads.iter().cloned().collect::<HashSet<_>>();
    scheduler
        .deficits_ms
        .retain(|workload, _| active.contains(workload));

    let mut cursor = scheduler
        .cursor
        .as_ref()
        .and_then(|workload| workloads.iter().position(|item| item == workload))
        .unwrap_or(0);
    loop {
        let workload = &workloads[cursor];
        let candidate = eligible_indices
            .iter()
            .copied()
            .filter(|index| jobs[*index].category == *workload)
            .min_by_key(|index| (jobs[*index].priority, jobs[*index].sequence))
            .or_else(|| {
                jobs.iter()
                    .enumerate()
                    .filter(|(_, job)| &job.category == workload)
                    .min_by_key(|(_, job)| (job.priority, job.sequence))
                    .map(|(index, _)| index)
            })
            .unwrap();
        let job = &jobs[candidate];
        let cost_ms = scheduler
            .observed_cost_ms
            .get(workload)
            .copied()
            .unwrap_or(job.estimated_cost_ms as f64)
            .max(1.0);
        let is_new = !scheduler.deficits_ms.contains_key(workload);
        let deficit = scheduler
            .deficits_ms
            .entry(workload.clone())
            .or_insert(cost_ms);
        if !is_new {
            *deficit += job.fairness_quantum_ms as f64;
        }
        if *deficit >= cost_ms {
            *deficit -= cost_ms;
            cursor = (cursor + 1) % workloads.len();
            scheduler.cursor = Some(workloads[cursor].clone());
            return candidate;
        }
        cursor = (cursor + 1) % workloads.len();
    }
}

fn eligible_l3_job_indices(jobs: &[L3WorkerJob]) -> HashSet<usize> {
    let mut best_priority_by_request: HashMap<&str, usize> = HashMap::new();
    for job in jobs {
        best_priority_by_request
            .entry(job.request_id.as_str())
            .and_modify(|priority| *priority = (*priority).min(job.priority))
            .or_insert(job.priority);
    }
    jobs.iter()
        .enumerate()
        .filter_map(|(index, job)| {
            let best = best_priority_by_request
                .get(job.request_id.as_str())
                .copied()
                .unwrap_or(job.priority);
            (job.priority == best).then_some(index)
        })
        .collect()
}

fn observe_cost(state: &L3WorkerState, workload: &str, configured_ms: u64, actual_ms: f64) {
    let mut scheduler = state.scheduler.lock().expect("l3 scheduler mutex poisoned");
    let previous = scheduler
        .observed_cost_ms
        .entry(workload.to_string())
        .or_insert(configured_ms.max(1) as f64);
    *previous = (*previous * 0.8 + actual_ms.max(1.0) * 0.2).clamp(1.0, 60_000.0);
}

fn sweep_expired_models(state: &L3WorkerState) {
    if let Ok(models) = state.models.try_lock() {
        for model in models.values() {
            if let Ok(mut model) = model.try_lock() {
                model.evict_expired();
            }
        }
    }
    if let Ok(models) = state.dynamic_pii_models.try_lock() {
        for model in models.values() {
            if let Ok(mut model) = model.try_lock() {
                model.evict_expired();
            }
        }
    }
    unified::sweep_expired(state);
}

fn finish_job(
    worker: &Arc<L3WorkerState>,
    job_id: u64,
    request_id: RequestId,
    result: SecurityScanResult,
) {
    let failure = failure_from_scan_result(&result);
    let mut cancelled = Vec::new();
    let mut registry = worker
        .requests
        .state
        .lock()
        .expect("request registry mutex poisoned");
    let publish = if let Some(state) = registry.requests.get_mut(&request_id) {
        if state.completion.is_some() || !state.pending_l3_job_ids.remove(&job_id) {
            return;
        }
        state.pending_l3_job_categories.remove(&job_id);
        let decided = decide_module(state, job_id, result);
        let decided_module = decided.module_decision.is_some();
        let publish = match failure {
            Some(failure) => {
                state.failures.push(failure);
                // For a module of the cascade the last layer that ran decides: its answer
                // is final, marked degraded, and usable.
                decided_module.then(|| {
                    state.usable_results += 1;
                    decided
                })
            }
            None => {
                state.usable_results += 1;
                // L3 is authoritative for this pipeline: replace provisional
                // L1/L2 classes instead of keeping stale alternatives alive.
                state
                    .gate_results
                    .insert(decided.category.clone(), vec![decided.class_name.clone()]);
                let chunks = dynamic_pii_source_chunks(&decided, &state.text_selections);
                if !chunks.is_empty() {
                    state
                        .gate_chunk_results
                        .insert(decided.category.clone(), chunks);
                } else {
                    state.gate_chunk_results.remove(&decided.category);
                }
                Some(decided)
            }
        };
        cancelled = cancel_l3_jobs(state);
        publish
    } else {
        None
    };
    if let Some(result) = publish {
        registry
            .ready
            .push_back(QueuedSecurityEvent::Result(QueuedSecurityScanResult {
                request_id: request_id.clone(),
                result,
            }));
    }
    drop(registry);
    if !cancelled.is_empty() {
        cancel_l3_work(worker, &request_id, &cancelled);
    }
    resolve_dynamic_pii(worker, &request_id);
    let mut registry = worker
        .requests
        .state
        .lock()
        .expect("request registry mutex poisoned");
    finish_request_if_ready(&mut registry, &request_id);
    worker.requests.available.notify_all();
    drop(registry);
    worker.requests.cancel_finished_runs(&request_id);
}

/// Job `job_id`'s `result` with its module's decision when the job answers
/// a module of the cascade: Core's ([`Cascade::after_l3`]) on the job's answer
/// ([`l3_answer`]), or [`PendingModule::cancel_l3`] when a `cancel_l3` gate
/// cancelled the job before it answered ([`cancelled_result`]); a job that
/// was already running keeps its answer. An L3 that did not answer (a
/// timeout, an error, a skip) leaves the decision to the last layer that ran,
/// at its own cuts, which the degraded or skipped `result` already reports
/// ([`degraded_result`]). The job's answer joins the request's gate results:
/// Core adds it for a module, Ark for a job that answers none.
pub(crate) fn decide_module(
    state: &mut RequestState,
    job_id: u64,
    mut result: SecurityScanResult,
) -> SecurityScanResult {
    let answer = l3_answer(&result);
    match state.pending_modules.remove(&job_id) {
        Some(pending) if answer.is_none() && state.cancelled_jobs.contains(&job_id) => {
            result.module_decision = pending.cancel_l3();
        }
        Some(pending) => {
            result.module_decision = state.cascade.after_l3(pending, answer, &mut state.results);
        }
        None => {
            if let Some(answer) = answer.filter(|_| !state.conditional.is_empty()) {
                state.results.push(GateResult {
                    pipeline: result.category.clone(),
                    class_name: answer.result.class_name,
                    confidence: answer.result.confidence,
                    level: SecurityLevel::L3,
                });
            }
        }
    }
    result
}

/// The result of an L3 job a `cancel_l3` gate cancelled before it answered:
/// its `fallback`, where the last layer that ran decides at its own cuts as
/// with any gate ([`super::security::skip_l3`]), with an `l3_skipped` layer
/// for [`CANCEL_L3_REASON`].
pub(super) fn cancelled_result(
    mut fallback: SecurityScanResult,
    execution: &ScanExecution,
) -> SecurityScanResult {
    super::security::skip_l3(&mut fallback, execution, CANCEL_L3_REASON);
    fallback
}

/// Finish job `job_id` of `request_id`, which a `cancel_l3` gate cancelled
/// before it answered, with [`cancelled_result`].
fn finish_cancelled(
    worker: &Arc<L3WorkerState>,
    job_id: u64,
    request_id: RequestId,
    fallback: SecurityScanResult,
    execution: &ScanExecution,
) {
    finish_job(
        worker,
        job_id,
        request_id,
        cancelled_result(fallback, execution),
    );
}

/// The request's L3 jobs its `cancel_l3` gates cancel now
/// ([`l3_cancelled`] on the request's metadata and gate results): the pending
/// ones, waiting Dynamic PII included, not cancelled before. They join
/// `cancelled_jobs`.
pub(crate) fn cancel_l3_jobs(state: &mut RequestState) -> Vec<u64> {
    if state.conditional.is_empty() {
        return Vec::new();
    }
    let waiting = state
        .pending_dynamic_pii
        .as_ref()
        .map(|pending| (&pending.job.job_id, &pending.job.category));
    let cancelled = state
        .pending_l3_job_categories
        .iter()
        .chain(waiting)
        .filter(|(job_id, pipeline)| {
            !state.cancelled_jobs.contains(job_id)
                && l3_cancelled(
                    &state.conditional,
                    pipeline,
                    &state.metadata,
                    &state.results,
                )
        })
        .map(|(job_id, _)| *job_id)
        .collect::<Vec<_>>();
    state.cancelled_jobs.extend(&cancelled);
    cancelled
}

/// Whether L3 did not answer `result`: it timed out or failed (degraded) or
/// was skipped.
fn unanswered(result: &SecurityScanResult) -> bool {
    result.layers.iter().any(|layer| {
        matches!(
            layer.layer_type.as_str(),
            "degraded_timeout" | "degraded_error" | "l3_skipped"
        )
    })
}

/// An L3 job's answer as the cascade's L3 layer: the layer Core built for
/// Wolf and Tiger Guard as it is, else the result's L3 layer with the
/// result's class and score, detected unless the class is benign. `None`
/// when L3 did not answer.
pub(crate) fn l3_answer(result: &SecurityScanResult) -> Option<LayerOutput> {
    if unanswered(result)
        || result.level != SecurityLevel::L3.as_str()
        || super::has_l3_pending(result)
    {
        return None;
    }
    let layer = result
        .layers
        .iter()
        .rev()
        .find(|layer| layer.level == SecurityLevel::L3.as_str())?;
    let mut layer = layer.clone();
    if !matches!(layer.layer_type.as_str(), "wolf" | "tiger_guard") {
        layer.class_name = result.class_name.clone();
        layer.confidence = result.confidence;
        layer.matched = !super::is_benign_class(&result.class_name);
    }
    Some(LayerOutput {
        result: layer,
        escalation: None,
    })
}

/// The chunks of `result`'s own pipeline that the conditional dynamic-PII rules read, with
/// their bytes in the whole text (see the queue's `dynamic_pii_source_chunks`).
fn dynamic_pii_source_chunks(
    result: &SecurityScanResult,
    selections: &[crate::pipeline::security::text_selection::Selection],
) -> Vec<DynamicPiiSourceChunk> {
    result
        .internal_l2_chunk_outputs
        .iter()
        .filter(|output| {
            output
                .source_pipeline
                .split(',')
                .map(str::trim)
                .any(|pipeline| pipeline == result.category)
        })
        .map(|output| {
            let range = crate::pipeline::security::text_selection::Selection::whole_range(
                selections,
                &result.category,
                output.span.start..output.span.end,
            );
            DynamicPiiSourceChunk {
                class_name: output.class_name.clone(),
                range: DynamicPiiTextRange {
                    start_byte: range.start,
                    end_byte: range.end,
                },
            }
        })
        .collect()
}

fn final_l3_chunk_outputs(
    l2_outputs: &[L2ChunkOutput],
    pipeline: &str,
    model: &str,
    l3_outputs: &[(crate::ml::ntdb_executor::ByteSpan, String, f32)],
) -> Vec<L2ChunkOutput> {
    // L3 windows may overlap and disagree. Keep their exact ranges and remove
    // only their covered regions from L2; processing order must not erase labels.
    let mut covered = l3_outputs
        .iter()
        .map(|(span, _, _)| *span)
        .collect::<Vec<_>>();
    covered.sort_by_key(|span| (span.start, span.end));
    let mut coverage = Vec::<crate::ml::ntdb_executor::ByteSpan>::new();
    for span in covered {
        if let Some(previous) = coverage
            .last_mut()
            .filter(|previous| span.start <= previous.end)
        {
            previous.end = previous.end.max(span.end);
        } else {
            coverage.push(span);
        }
    }
    let mut outputs = l2_outputs
        .iter()
        .filter(|output| {
            output
                .source_pipeline
                .split(',')
                .map(str::trim)
                .any(|source| source == pipeline)
        })
        .flat_map(|output| {
            let mut remainder = Vec::new();
            let mut cursor = output.span.start;
            for span in &coverage {
                if span.end <= cursor {
                    continue;
                }
                if span.start >= output.span.end {
                    break;
                }
                if cursor < span.start {
                    let mut part = output.clone();
                    part.span = crate::ml::ntdb_executor::ByteSpan {
                        start: cursor,
                        end: span.start,
                    };
                    remainder.push(part);
                }
                cursor = cursor.max(span.end);
            }
            if cursor < output.span.end {
                let mut part = output.clone();
                part.span.start = cursor;
                remainder.push(part);
            }
            remainder
        })
        .map(|mut output| {
            output.embedding.clear();
            output.embedding_space.clear();
            output.token_ids.clear();
            output.tokenizer_family.clear();
            output.class_probabilities.clear();
            output.joint_v3_decision = None;
            output
        })
        .collect::<Vec<_>>();
    for (span, class_name, confidence) in l3_outputs {
        outputs.push(L2ChunkOutput {
            span: *span,
            class_name: class_name.clone(),
            confidence: *confidence,
            promoted: true,
            promote_score: None,
            promote_threshold: None,
            source_pipeline: pipeline.to_string(),
            source_model: model.to_string(),
            embedding: Vec::new(),
            embedding_space: String::new(),
            token_ids: Vec::new(),
            tokenizer_family: String::new(),
            class_probabilities: Vec::new(),
            joint_v3_decision: None,
        });
    }
    outputs.sort_by(|left, right| {
        (left.span.start, left.span.end, &left.class_name)
            .cmp(&(right.span.start, right.span.end, &right.class_name))
            .then_with(|| right.confidence.total_cmp(&left.confidence))
    });
    outputs.dedup_by(|left, right| left.span == right.span && left.class_name == right.class_name);
    outputs
}

/// Stop the cancelled L3 jobs `job_ids` of a request: a running document run
/// (Wolf) is cancelled and ends as cancelled; a queued job leaves the queue
/// and ends as cancelled ([`cancelled_result`]); a subscriber of a `multi`
/// pass leaves the pass and ends as cancelled, and a pass no subscriber is
/// left for is dropped ([`unified::cancel_subscribers`]).
fn cancel_l3_work(worker: &Arc<L3WorkerState>, request_id: &str, job_ids: &[u64]) {
    worker.requests.cancel_runs(request_id, job_ids);
    let aborted = {
        let mut jobs = worker.jobs.lock().expect("l3 job mutex poisoned");
        let (aborted, kept) = jobs.drain(..).partition::<Vec<_>, _>(|job| {
            job.request_id == request_id
                && job.unified_run_key.is_none()
                && job_ids.contains(&job.job_id)
        });
        *jobs = kept;
        aborted
    };
    for job in aborted {
        finish_cancelled(
            worker,
            job.job_id,
            job.request_id,
            job.fallback,
            &job.execution,
        );
    }
    unified::cancel_subscribers(worker, request_id);
}

fn publish_progress(worker: &L3WorkerState, progress: QueuedSecurityProgress) {
    let mut registry = worker
        .requests
        .state
        .lock()
        .expect("request registry mutex poisoned");
    if registry
        .requests
        .get(&progress.request_id)
        .is_some_and(|state| state.completion.is_none())
    {
        registry
            .ready
            .push_back(QueuedSecurityEvent::Progress(progress));
        worker.requests.available.notify_all();
    }
}

fn publish_provisional(
    worker: &L3WorkerState,
    request_id: RequestId,
    mut result: SecurityScanResult,
) {
    result.decision = None;
    let mut registry = worker
        .requests
        .state
        .lock()
        .expect("request registry mutex poisoned");
    if registry
        .requests
        .get(&request_id)
        .is_some_and(|state| state.completion.is_none())
    {
        registry
            .ready
            .push_back(QueuedSecurityEvent::Provisional(QueuedSecurityScanResult {
                request_id,
                result,
            }));
        worker.requests.available.notify_all();
    }
}

/// Publishes a provisional early result without marking a scanner job complete.
/// Dynamic PII uses this for a first-entity preview; consumers must wait for the
/// final result before treating it as an authoritative scan outcome.
fn publish_result_preview(
    worker: &L3WorkerState,
    request_id: RequestId,
    mut result: SecurityScanResult,
) {
    result.decision = None;
    let mut registry = worker
        .requests
        .state
        .lock()
        .expect("request registry mutex poisoned");
    if registry
        .requests
        .get(&request_id)
        .is_some_and(|state| state.completion.is_none())
    {
        registry
            .ready
            .push_back(QueuedSecurityEvent::Provisional(QueuedSecurityScanResult {
                request_id,
                result,
            }));
        worker.requests.available.notify_all();
    }
}

fn resolve_dynamic_pii(worker: &Arc<L3WorkerState>, request_id: &str) {
    let job = {
        let mut registry = worker
            .requests
            .state
            .lock()
            .expect("request registry mutex poisoned");
        let Some(request) = registry.requests.get_mut(request_id) else {
            return;
        };
        let Some(pending) = &request.pending_dynamic_pii else {
            return;
        };
        let job_id = pending.job.job_id;
        let config = pending
            .job
            .dynamic_pii_config
            .as_ref()
            .expect("pending dynamic-pii job is missing config");
        // GLiNER waits for the pipelines its label rules and its gates read.
        let cancelled = request.cancelled_jobs.contains(&job_id);
        let dependencies = config.dependency_pipelines();
        let gate_reads = |pipeline: &str| {
            gate_reads(
                &request.conditional,
                SecurityLevel::L3,
                &pending.job.category,
                pipeline,
            )
        };
        if !cancelled
            && request
                .pending_l3_job_categories
                .values()
                .any(|pipeline| dependencies.contains(pipeline.as_str()) || gate_reads(pipeline))
        {
            return;
        }
        let mut pending = request
            .pending_dynamic_pii
            .take()
            .expect("pending dynamic-pii job disappeared");
        let config = pending
            .job
            .dynamic_pii_config
            .as_ref()
            .expect("pending dynamic-pii job is missing config");
        let allowed = pipeline_allowed(
            &request.conditional,
            SecurityLevel::L3,
            &pending.job.category,
            &request.metadata,
            &request.results,
        );
        let resolution = (allowed && !cancelled)
            .then(|| config.resolve(&request.gate_results, &request.gate_chunk_results))
            .flatten();
        match resolution {
            Some(resolution) => {
                pending.job.dynamic_pii_inference_groups = resolution.inference_groups;
                pending.job.dynamic_pii_activated_rules = resolution.activated_conditional_rules;
                request
                    .pending_l3_job_categories
                    .insert(job_id, pending.job.category.clone());
                Some(pending.job)
            }
            None => {
                // Cancelled, gated off, or no rule activates GLiNER: with a
                // cascade, the module ends as if its L3 had not answered.
                request.pending_l3_job_ids.remove(&job_id);
                let publish = cancelled || request.pending_modules.contains_key(&job_id);
                let decided = publish.then(|| {
                    let result = if cancelled {
                        cancelled_result(pending.job.fallback, &pending.job.execution)
                    } else {
                        let mut result = pending.job.fallback;
                        let reason = if allowed {
                            "dynamic_pii_inactive"
                        } else {
                            "conditional_gate"
                        };
                        super::security::skip_l3(&mut result, &pending.job.execution, reason);
                        result
                    };
                    request.usable_results += 1;
                    decide_module(request, job_id, result)
                });
                registry.ready.extend(decided.map(|result| {
                    QueuedSecurityEvent::Result(QueuedSecurityScanResult {
                        request_id: request_id.to_string(),
                        result,
                    })
                }));
                finish_request_if_ready(&mut registry, request_id);
                worker.requests.available.notify_all();
                None
            }
        }
    };
    worker.requests.cancel_finished_runs(request_id);
    if let Some(job) = job {
        L3Worker {
            state: Arc::clone(worker),
        }
        .enqueue(job);
    }
}

pub(crate) fn failure_from_scan_result(result: &SecurityScanResult) -> Option<SecurityFailure> {
    let layer = result.layers.iter().find(|layer| {
        matches!(
            layer.layer_type.as_str(),
            "scanner_error" | "ntdb_error" | "degraded_timeout" | "degraded_error"
        )
    })?;
    let (stage, kind, retryable, message_key) = match layer.layer_type.as_str() {
        "scanner_error" => (
            SecurityFailureStage::Scanner,
            SecurityFailureKind::Internal,
            false,
            "error",
        ),
        "ntdb_error" => (
            SecurityFailureStage::Inference,
            SecurityFailureKind::InferenceFailure,
            true,
            "error",
        ),
        "degraded_timeout" => (
            SecurityFailureStage::Worker,
            SecurityFailureKind::Timeout,
            true,
            "timeout_reason",
        ),
        "degraded_error" => (
            SecurityFailureStage::Worker,
            SecurityFailureKind::WorkerUnavailable,
            true,
            "error",
        ),
        _ => unreachable!(),
    };
    let message = layer
        .details
        .get(message_key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(layer.layer_type.as_str())
        .to_string();
    Some(SecurityFailure {
        stage,
        level: layer.level.parse::<SecurityLevel>().ok(),
        detector_id: Some(result.model.clone()),
        kind,
        retryable,
        message,
    })
}

pub(crate) fn finish_request_if_ready(
    registry: &mut RequestRegistryState,
    request_id: &str,
) -> Option<SecurityRequestCompletion> {
    let completion = {
        let state = registry.requests.get_mut(request_id)?;
        if state.completion.is_some() || !state.pending_l3_job_ids.is_empty() {
            return None;
        }
        let completion = if state.failures.is_empty() {
            SecurityRequestCompletion::Complete
        } else if state.usable_results > 0 {
            SecurityRequestCompletion::Degraded {
                failures: state.failures.clone(),
            }
        } else {
            SecurityRequestCompletion::Failed {
                failures: state.failures.clone(),
            }
        };
        state.completion = Some(completion.clone());
        completion
    };

    registry.ready.push_back(QueuedSecurityEvent::Finished {
        request_id: request_id.to_string(),
        completion: completion.clone(),
    });
    Some(completion)
}

fn elapsed_ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LayerResult;

    /// Regression: a skipped or cancelled L3 leaves a layered-exit L2 with the answer of its
    /// class (L2 withholds `matched` while L3 is pending).
    #[test]
    fn a_skipped_or_cancelled_l3_restores_the_layered_l2_answer() {
        for (class, matched) in [("attack", true), ("benign", false)] {
            let mut fallback = test_result("injection", crate::pipeline::PENDING_CLASS, 0.0, "L2");
            fallback.layers = vec![
                LayerResult {
                    level: "L2".to_string(),
                    layer_type: crate::ml::layered::LAYERED_L2_LAYER.to_string(),
                    class_name: class.to_string(),
                    confidence: 0.9,
                    matched: false,
                    duration_ms: 0.0,
                    thresholds: HashMap::new(),
                    details: HashMap::new(),
                },
                LayerResult {
                    level: "L3".to_string(),
                    layer_type: "l3_pending".to_string(),
                    class_name: crate::pipeline::PENDING_CLASS.to_string(),
                    confidence: 0.0,
                    matched: false,
                    duration_ms: 0.0,
                    thresholds: HashMap::new(),
                    details: HashMap::new(),
                },
            ];
            let execution = ScanExecution::new(SecurityLevel::L3);
            let mut skipped = fallback.clone();
            crate::pipeline::security::skip_l3(&mut skipped, &execution, "gate");
            for result in [skipped, cancelled_result(fallback, &execution)] {
                assert_eq!(result.layers[0].matched, matched, "{class}");
                assert_eq!(result.layers[1].layer_type, "l3_skipped");
            }
        }
    }

    /// Under either strategy, a job that continues a layered-exit L2 runs on Wolf with the
    /// text, never on the shared `multi` model; without that L2's escalation it runs as the
    /// strategy says.
    #[test]
    fn a_layered_l3_runs_on_wolf_under_either_strategy() {
        let signal = patronus_ark_core::cascade::EscalationSignal::above(
            0.9,
            Some(0.5),
            crate::ml::layered::LAYERED_L2_LAYER,
        );
        for strategy in [L3Strategy::Dedicated, L3Strategy::Multi] {
            let mut job = test_job("rq", "injection", 1, 1);
            job.model = crate::assets::WOLF_PIPELINE_MODEL.to_string();
            job.execution.set_l3_strategy(strategy);
            assert_eq!(job.runs_unified(), strategy == L3Strategy::Multi);
            job.pending = Some(pending_l3(crate::SecurityCategory::Injection, signal.clone()).1);
            assert_eq!(job.layered_escalation(), Some(&signal));
            assert!(!job.runs_unified(), "{strategy:?}");
        }
    }

    #[test]
    fn fair_scheduler_does_not_run_lower_priority_job_before_same_request_threat() {
        let jobs = vec![
            test_job("rq-a", "sensitive_document", 10, 1),
            test_job("rq-a", "threat", 2, 2),
        ];
        let mut scheduler = FairSchedulerState {
            deficits_ms: HashMap::from([("sensitive_document".to_string(), 10_000.0)]),
            observed_cost_ms: HashMap::from([("sensitive_document".to_string(), 1.0)]),
            cursor: Some("sensitive_document".to_string()),
        };

        let selected = select_fair_job(&jobs, &mut scheduler);

        assert_eq!(jobs[selected].request_id, "rq-a");
        assert_eq!(jobs[selected].category, "threat");
    }

    #[test]
    fn dynamic_pii_waits_for_final_l3_gate_and_discards_provisional_hr() {
        let requests = Arc::new(RequestRegistry::default());
        let worker = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
        let source_job_id = 1;
        let dynamic_job_id = 2;
        let mut dynamic = test_l3_spec(
            "rq-final-gate",
            "dynamic-pii",
            dynamic_job_id,
            ScanExecution::new(SecurityLevel::L3),
        );
        dynamic.text = Arc::<str>::from("Hey");
        dynamic.dynamic_pii_config = Some(
            DynamicPiiConfig {
                labels: vec!["person".to_string()],
                conditional_labels: vec![patronus_ark_core::DynamicPiiConditionalLabels {
                    labels: ["person", "employee_id"].map(String::from).to_vec(),
                    when: patronus_ark_core::DynamicPiiResultCondition {
                        pipeline: "sensitive_document".to_string(),
                        results: vec!["hr".to_string()],
                    },
                }],
                ..DynamicPiiConfig::default()
            }
            .validated()
            .unwrap(),
        );
        let provisional_range = DynamicPiiTextRange {
            start_byte: 0,
            end_byte: 3,
        };
        requests.state.lock().unwrap().requests.insert(
            "rq-final-gate".to_string(),
            RequestState {
                pending_l3_job_ids: HashSet::from([source_job_id, dynamic_job_id]),
                pending_l3_job_categories: HashMap::from([(
                    source_job_id,
                    "sensitive_document".to_string(),
                )]),
                gate_results: HashMap::from([(
                    "sensitive_document".to_string(),
                    vec!["hr".to_string()],
                )]),
                gate_chunk_results: HashMap::from([(
                    "sensitive_document".to_string(),
                    vec![DynamicPiiSourceChunk {
                        class_name: "hr".to_string(),
                        range: provisional_range,
                    }],
                )]),
                pending_dynamic_pii: Some(PendingDynamicPii { job: dynamic }),
                usable_results: 1,
                ..RequestState::running()
            },
        );

        resolve_dynamic_pii(&worker, "rq-final-gate");
        assert!(worker.jobs.lock().unwrap().is_empty());
        assert!(requests.state.lock().unwrap().requests["rq-final-gate"]
            .pending_dynamic_pii
            .is_some());

        let mut final_result = test_result("sensitive_document", "other", 0.94, "L3");
        final_result.internal_l2_chunk_outputs =
            vec![test_l2_chunk_output(0, 3, "sensitive_document", true)];
        final_result.internal_l2_chunk_outputs[0].class_name = "other".to_string();
        finish_job(
            &worker,
            source_job_id,
            "rq-final-gate".to_string(),
            final_result,
        );

        let registry = requests.state.lock().unwrap();
        let state = &registry.requests["rq-final-gate"];
        assert_eq!(state.gate_results["sensitive_document"], ["other"]);
        assert_eq!(
            state.gate_chunk_results["sensitive_document"],
            vec![DynamicPiiSourceChunk {
                class_name: "other".to_string(),
                range: provisional_range,
            }]
        );
        assert!(state.pending_dynamic_pii.is_none());
        drop(registry);
        let jobs = worker.jobs.lock().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].dynamic_pii_activated_rules, Vec::<usize>::new());
        assert_eq!(jobs[0].dynamic_pii_inference_groups.len(), 1);
        assert_eq!(
            jobs[0].dynamic_pii_inference_groups[0].config.labels,
            ["person"]
        );
    }

    #[test]
    fn preview_event_is_provisional_and_does_not_complete_the_request() {
        let requests = Arc::new(RequestRegistry::default());
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .insert("rq-pii".to_string(), RequestState::running());
        let result = test_result("dynamic-pii", "entities", 0.91, "L3");

        publish_result_preview(
            &L3WorkerState::for_tests(Arc::clone(&requests)),
            "rq-pii".to_string(),
            result,
        );

        // The preview is explicitly provisional; request accounting remains
        // untouched until the final L3 job finishes.
        let state = requests.state.lock().unwrap();
        assert!(matches!(
            state.ready.front(),
            Some(QueuedSecurityEvent::Provisional(_))
        ));
        assert_eq!(state.requests["rq-pii"].usable_results, 0);
        assert!(state.requests["rq-pii"].completion.is_none());
    }

    #[test]
    fn result_preview_event_strips_authoritative_decision() {
        let requests = Arc::new(RequestRegistry::default());
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .insert("rq-preview".to_string(), RequestState::running());
        let mut result = test_result("dynamic-pii", "entities", 0.91, "L3");
        result.decision = Some(test_decision("dynamic-pii"));

        publish_result_preview(
            &L3WorkerState::for_tests(Arc::clone(&requests)),
            "rq-preview".to_string(),
            result,
        );

        let state = requests.state.lock().unwrap();
        let Some(QueuedSecurityEvent::Provisional(queued)) = state.ready.front() else {
            panic!("expected result preview event");
        };
        assert!(queued.result.decision.is_none());
    }

    #[test]
    fn provisional_event_strips_authoritative_decision() {
        let requests = Arc::new(RequestRegistry::default());
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .insert("rq-provisional".to_string(), RequestState::running());
        let mut result = test_result("injection", "attack", 0.91, "L3");
        result.decision = Some(test_decision("injection"));

        publish_provisional(
            &L3WorkerState::for_tests(Arc::clone(&requests)),
            "rq-provisional".to_string(),
            result,
        );

        let state = requests.state.lock().unwrap();
        let Some(QueuedSecurityEvent::Provisional(queued)) = state.ready.front() else {
            panic!("expected provisional event");
        };
        assert!(queued.result.decision.is_none());
    }

    #[test]
    fn stop_models_preserves_registered_l3_model_metadata() {
        let worker = L3Worker {
            state: Arc::new(L3WorkerState::for_tests(Arc::new(
                RequestRegistry::default(),
            ))),
        };
        let model_dir = fake_lazy_onnx_dir("stop-models-preserves-registered-l3-model-metadata");
        let classifier = LazyOnnxTextClassifier::from_dir_with_paths(
            &model_dir,
            vec!["benign".to_string(), "attack".to_string()],
            "fake-l3",
            &["onnx/model.onnx"],
            "tokenizer.json",
            16,
        )
        .unwrap()
        .expect("fake L3 metadata should be registered");
        worker.register_model("fake-l3", classifier);

        assert!(worker.has_model("fake-l3"));

        worker.stop_models();
        worker.stop_models();

        assert!(worker.has_model("fake-l3"));
        let _ = std::fs::remove_dir_all(model_dir);
    }

    #[test]
    fn dedicated_wolf_job_passes_source_document_without_chunk_planning() {
        let worker = L3Worker {
            state: Arc::new(L3WorkerState::for_tests(Arc::new(
                RequestRegistry::default(),
            ))),
        };
        let mut spec = test_l3_spec(
            "wolf-document",
            "injection",
            1,
            ScanExecution::new(SecurityLevel::L3),
        );
        spec.model = crate::assets::WOLF_PIPELINE_MODEL.into();
        spec.text = Arc::from(" a".repeat(2000));
        spec.l2_chunk_outputs = Vec::new().into();
        spec.l3_candidates.clear();
        let job = worker.build_physical_job(spec.clone(), None, None).unwrap();
        let L3WorkerInput::Text(text) = job.input else {
            panic!("Wolf must receive its source document");
        };
        assert!(Arc::ptr_eq(&text, &spec.text));
        assert!(job.l2_chunk_outputs.is_empty());

        // Other classifiers still require their original canonical token handoff.
        spec.model = "other-classifier".into();
        assert!(worker.build_physical_job(spec, None, None).is_err());
    }

    #[test]
    fn token_pipeline_e2e_preserves_v4_chunks_through_promotion_and_l3_inputs() {
        use crate::ml::{
            ntdb_executor::token_outputs_for_test,
            tokenizer::{fixture_tokenizer, CONTENT_TOKENS, MODEL_TOKENS, TEXT_WINDOW_BYTES},
        };
        let tokenizer = fixture_tokenizer();
        let mut cases = [0, 1, 253, 254, 255, 256, 257, 508, 509]
            .into_iter()
            .map(|count| " a".repeat(count))
            .collect::<Vec<_>>();
        cases.extend([
            "é🙂界 a   <mask>a".repeat(100),
            " a".repeat(TEXT_WINDOW_BYTES + 1),
            "   ".to_string(),
        ]);
        for text in cases {
            tokenizer.0.encoded_windows.lock().unwrap().clear();
            let l2_chunks = tokenizer.token_chunks(&text);
            let promote = vec![true; l2_chunks.len()];
            let l2 = token_outputs_for_test(l2_chunks.clone(), &promote);
            let mut spec = test_l3_spec(
                "token-e2e",
                "injection",
                1,
                ScanExecution::new(SecurityLevel::L3),
            );
            spec.text = Arc::from(text.as_str());
            spec.l3_candidates = l2.l3_candidates;
            // Multi-head requests may carry the same L2 chunk more than once.
            spec.l2_chunk_outputs = l2
                .l2_chunk_outputs
                .iter()
                .cloned()
                .chain(l2.l2_chunk_outputs.iter().cloned())
                .collect::<Vec<_>>()
                .into();
            let worker = L3Worker {
                state: Arc::new(L3WorkerState::for_tests(Arc::new(
                    RequestRegistry::default(),
                ))),
            };
            let job = worker.build_physical_job(spec, None, None).unwrap();
            let L3WorkerInput::PlannedChunks(mut l3_chunks) = job.input else {
                panic!("expected planned tokens");
            };
            l3_chunks.sort_by_key(|chunk| chunk.source_order);
            assert_eq!(l3_chunks.len(), l2_chunks.len());
            for (l2, l3) in l2_chunks.iter().zip(l3_chunks) {
                assert_eq!(l3.token_ids, l2.token_ids);
                assert_eq!((l3.start_byte, l3.end_byte), l2.byte_span);
                assert_eq!(l3.text, text[l2.byte_span.0..l2.byte_span.1]);
                assert!(l3.token_ids.len() <= CONTENT_TOKENS);
                let (ids, mask, _) = tokenizer.inputs(&l3.token_ids).unwrap();
                assert_eq!(ids.len(), MODEL_TOKENS);
                assert_eq!(ids[0], 1);
                assert_eq!(ids[l2.token_ids.len() + 1], 2);
                assert_eq!(
                    &ids[1..l2.token_ids.len() + 1],
                    l2.token_ids
                        .iter()
                        .copied()
                        .map(i64::from)
                        .collect::<Vec<_>>()
                );
                assert_eq!(mask.iter().sum::<i64>() as usize, l2.token_ids.len() + 2);
            }
            let calls = tokenizer.0.encoded_windows.lock().unwrap();
            assert_eq!(calls.iter().sum::<usize>(), text.len());
            assert!(calls.iter().all(|bytes| *bytes <= TEXT_WINDOW_BYTES));
        }
    }

    #[test]
    fn token_pipeline_e2e_promotes_only_the_original_selected_chunk() {
        use crate::ml::{ntdb_executor::token_outputs_for_test, tokenizer::fixture_tokenizer};
        let tokenizer = fixture_tokenizer();
        for text in [" a".repeat(254 * 3), "🙂".repeat(200)] {
            tokenizer.0.encoded_windows.lock().unwrap().clear();
            let chunks = tokenizer.token_chunks(&text);
            let l2 = token_outputs_for_test(
                chunks.clone(),
                &(0..chunks.len())
                    .map(|index| index == 1)
                    .collect::<Vec<_>>(),
            );
            let mut spec = test_l3_spec(
                "selected-token-e2e",
                "injection",
                1,
                ScanExecution::new(SecurityLevel::L3),
            );
            spec.text = Arc::from(text);
            spec.l3_candidates = l2.l3_candidates;
            spec.l2_chunk_outputs = l2.l2_chunk_outputs.into();
            let worker = L3Worker {
                state: Arc::new(L3WorkerState::for_tests(Arc::new(
                    RequestRegistry::default(),
                ))),
            };
            let job = worker.build_physical_job(spec, None, None).unwrap();
            let L3WorkerInput::PlannedChunks(selected) = job.input else {
                panic!("expected token chunks");
            };
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].token_ids, chunks[1].token_ids);
            assert_eq!(
                (selected[0].start_byte, selected[0].end_byte),
                chunks[1].byte_span
            );
            assert_eq!(tokenizer.0.encoded_windows.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn physical_l3_job_uses_l2_chunk_spans_without_full_text_tokenization() {
        let worker = L3Worker {
            state: Arc::new(L3WorkerState::for_tests(Arc::new(
                RequestRegistry::default(),
            ))),
        };
        let mut spec = test_l3_spec(
            "rq-chunks",
            "threat",
            1,
            ScanExecution::new(SecurityLevel::L3),
        );
        spec.text = Arc::<str>::from("safe prefix ATTACK_CHUNK safe suffix");
        let mut l2_output = test_l2_chunk_output(12, 24, "threat", true);
        l2_output.token_ids = vec![42];
        l2_output.tokenizer_family = "mmbert".to_string();
        spec.l2_chunk_outputs = vec![l2_output].into();
        spec.l3_candidates = vec![test_l3_candidate(12, 24, "threat")];

        let job = worker
            .build_physical_job(spec, None, None)
            .expect("L2 chunk spans should avoid model-backed full-text tokenization");

        let L3WorkerInput::PlannedChunks(chunks) = job.input else {
            panic!("normal L3 jobs should queue planned chunks, not source text");
        };
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].text, "ATTACK_CHUNK");
        assert_eq!(chunks[0].start_byte, 12);
        assert_eq!(chunks[0].end_byte, 24);
        assert_eq!(chunks[0].token_ids, [42]);
    }

    #[test]
    fn invalid_l2_token_handoff_is_rejected_without_retokenizing() {
        for (token_ids, tokenizer_family) in [
            (Vec::new(), "mmbert"),
            (vec![1; L3_DIRECT_CONTENT_TOKEN_LIMIT + 1], "mmbert"),
            (vec![1], "modernbert"),
        ] {
            let mut spec = test_l3_spec(
                "rq-invalid-handoff",
                "threat",
                1,
                ScanExecution::new(SecurityLevel::L3),
            );
            let mut output = test_l2_chunk_output(0, 4, "threat", true);
            output.token_ids = token_ids;
            output.tokenizer_family = tokenizer_family.to_string();
            spec.l2_chunk_outputs = vec![output].into();

            assert!(token_chunks_from_l2_outputs(&spec).is_err());
        }
    }

    #[test]
    fn malformed_token_handoffs_report_errors_without_model_loading() {
        let mut spec = test_l3_spec(
            "malformed-token-e2e",
            "injection",
            1,
            ScanExecution::new(SecurityLevel::L3),
        );
        assert!(token_chunks_from_l2_outputs(&spec).is_err());
        spec.text = Arc::from("é🙂");
        for (start, end) in [(1, 2), (0, 99), (4, 2)] {
            let mut output = test_l2_chunk_output(start, end, "injection", true);
            output.token_ids = vec![1];
            output.tokenizer_family = "mmbert".to_string();
            spec.l2_chunk_outputs = vec![output].into();
            assert!(token_chunks_from_l2_outputs(&spec).is_err());
        }
        let mut first = test_l2_chunk_output(0, 2, "injection", true);
        first.token_ids = vec![1];
        first.tokenizer_family = "mmbert".to_string();
        let mut conflicting = first.clone();
        conflicting.token_ids = vec![2];
        spec.l2_chunk_outputs = vec![first, conflicting].into();
        assert!(token_chunks_from_l2_outputs(&spec)
            .err()
            .unwrap()
            .contains("conflicting L2 token IDs"));
    }

    #[test]
    fn incompatible_duplicate_l2_handoff_is_rejected() {
        let mut spec = test_l3_spec(
            "rq-compatible-handoff",
            "threat",
            1,
            ScanExecution::new(SecurityLevel::L3),
        );
        let incompatible = test_l2_chunk_output(0, 4, "threat", true);
        let mut compatible = test_l2_chunk_output(0, 4, "injection", true);
        compatible.token_ids = vec![7, 8];
        compatible.tokenizer_family = "mmbert".to_string();
        spec.l2_chunk_outputs = vec![incompatible, compatible].into();

        assert!(token_chunks_from_l2_outputs(&spec).is_err());
    }

    #[test]
    fn expired_unified_physical_job_finishes_all_subscribers() {
        let requests = Arc::new(RequestRegistry::default());
        let state = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
        let worker = L3Worker {
            state: Arc::clone(&state),
        };
        requests.state.lock().unwrap().requests.insert(
            "rq-unified".to_string(),
            RequestState {
                pending_l3_job_ids: HashSet::from([1, 2]),
                pending_l3_job_categories: HashMap::from([
                    (1, "injection".to_string()),
                    (2, "threat".to_string()),
                ]),
                gate_results: HashMap::new(),
                gate_chunk_results: HashMap::new(),
                pending_dynamic_pii: None,
                usable_results: 1,
                ..RequestState::running()
            },
        );
        let mut execution = ScanExecution::new(SecurityLevel::L3);
        execution.set_l3_strategy(L3Strategy::Multi);
        let candidates = vec![
            test_l3_candidate(0, 4, "injection"),
            test_l3_candidate(0, 4, "threat"),
        ];
        let chunk_outputs = vec![
            {
                let mut output = test_l2_chunk_output(0, 4, "injection", true);
                output.token_ids = vec![1, 2, 3];
                output.tokenizer_family = "mmbert".to_string();
                output
            },
            {
                let mut output = test_l2_chunk_output(0, 4, "threat", true);
                output.token_ids = vec![1, 2, 3];
                output.tokenizer_family = "mmbert".to_string();
                output
            },
        ];
        let mut injection = test_l3_spec("rq-unified", "injection", 1, execution.clone());
        injection.l3_candidates = candidates.clone();
        injection.l2_chunk_outputs = chunk_outputs.clone().into();
        let mut threat = test_l3_spec("rq-unified", "threat", 2, execution);
        threat.l3_candidates = candidates;
        threat.l2_chunk_outputs = chunk_outputs.into();

        worker.enqueue(injection);
        worker.enqueue(threat);
        let physical = state.jobs.lock().unwrap().pop().unwrap();

        finish_expired_job(&state, physical);

        let registry = requests.state.lock().unwrap();
        let completion = registry.requests["rq-unified"]
            .completion
            .as_ref()
            .expect("unified subscribers should finish together");
        let SecurityRequestCompletion::Degraded { failures } = completion else {
            panic!("expired unified run should degrade the request");
        };
        assert_eq!(failures.len(), 2);
        assert!(failures
            .iter()
            .all(|failure| failure.message == "expired_before_inference"));
    }

    fn fake_lazy_onnx_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("patronus-ark-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("onnx")).unwrap();
        std::fs::write(dir.join("tokenizer.json"), "{}").unwrap();
        std::fs::write(dir.join("onnx/model.onnx"), []).unwrap();
        dir
    }

    fn test_l3_spec(
        request_id: &str,
        category: &str,
        job_id: u64,
        execution: ScanExecution,
    ) -> L3JobSpec {
        L3JobSpec {
            job_id,
            request_id: request_id.to_string(),
            category: category.to_string(),
            model: category.to_string(),
            text: Arc::<str>::from("test"),
            fallback: test_result(category, "benign", 0.5, "L2"),
            priority: 0,
            ttl_ms: 1,
            inference_timeout_ms: 1,
            execution,
            l3_candidates: vec![test_l3_candidate(0, 4, category)],
            l2_chunk_outputs: vec![test_l2_chunk_output(0, 4, category, true)].into(),
            dynamic_pii_config: None,
            dynamic_pii_inference_groups: Vec::new(),
            dynamic_pii_activated_rules: Vec::new(),
            pending: None,
        }
    }

    fn test_l3_candidate(
        start: usize,
        end: usize,
        source_pipeline: &str,
    ) -> crate::ml::ntdb_executor::L3Candidate {
        crate::ml::ntdb_executor::L3Candidate {
            span: crate::ml::ntdb_executor::ByteSpan { start, end },
            promote_score: 0.9,
            promote_threshold: 0.7,
            source_pipeline: source_pipeline.to_string(),
            source_model: source_pipeline.to_string(),
            l2_class: "attack".to_string(),
        }
    }

    /// A job whose fallback has no answer yet (dynamic PII, a category
    /// without L2) never ends as `pending`: an early exit, a gate skip, a
    /// timeout or an error makes it a final `skipped` result at confidence 0,
    /// which any answer of its category outranks in the report.
    #[test]
    fn an_unanswered_fallback_ends_as_skipped_not_pending() {
        let execution = ScanExecution::new(SecurityLevel::L3);
        let pending = crate::pipeline::security::dynamic_pii_pending_result(&execution);
        assert_eq!(pending.class_name, "pending");
        let finals = [
            cancelled_result(pending.clone(), &execution),
            crate::pipeline::security::restore_l2_decision(
                pending.clone(),
                execution.ntdb_operating_point(),
            ),
            degraded_result(
                pending.clone(),
                execution.ntdb_operating_point(),
                L3_TIMEOUT,
                Some(timeout_layer(1.0, 1)),
            ),
            degraded_result(
                pending.clone(),
                execution.ntdb_operating_point(),
                L3_ERROR,
                Some(error_layer(1.0, 1, "x".into())),
            ),
        ];
        for result in &finals {
            assert_eq!(
                (
                    result.category.as_str(),
                    result.class_name.as_str(),
                    result.confidence
                ),
                ("dynamic-pii", "skipped", 0.0)
            );
        }
        let skip_layer = finals[0]
            .layers
            .iter()
            .find(|layer| layer.layer_type == "l3_skipped")
            .unwrap();
        assert_eq!(skip_layer.details["skip_reason"], CANCEL_L3_REASON);

        // In a report, any answer of the category outranks the skipped one.
        let mut clear = finals[0].clone();
        clear.native.class_name = "no_entities".into();
        clear.native.level = "L1".into();
        clear.native.confidence = 0.5;
        let report = crate::final_results(vec![finals[0].clone(), clear]);
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].class_name, "no_entities");
    }

    /// A module waiting for L3 under the default cascade after L2 promoted
    /// it (detecting it on its own cuts), and its execution.
    fn waiting_module(module: crate::SecurityCategory) -> (ScanExecution, PendingModule) {
        let mut signal = patronus_ark_core::cascade::EscalationSignal::above(0.9, Some(0.5), "l2");
        signal.detected_alone = true;
        super::pending_l3(module, signal)
    }

    /// The events published so far for `request_id`.
    fn ready_events(requests: &RequestRegistry) -> Vec<QueuedSecurityEvent> {
        requests.state.lock().unwrap().ready.drain(..).collect()
    }

    /// Regression: an L3 job that times out publishes its
    /// module's degraded decision, a usable result: the request ends
    /// degraded, not failed.
    #[test]
    fn a_timed_out_cascade_job_is_a_usable_result() {
        let requests = Arc::new(RequestRegistry::default());
        let worker = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
        let (execution, pending) = waiting_module(crate::SecurityCategory::Injection);
        let mut state = RequestState::running();
        state.cascade = execution.gates().cascade.clone();
        state.pending_l3_job_ids.insert(1);
        state.pending_modules.insert(1, pending);
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .insert("rq".to_string(), state);
        let timeout = degraded_result(
            test_result("injection", "attack", 0.9, "L2"),
            execution.ntdb_operating_point(),
            L3_TIMEOUT,
            Some(timeout_layer(1.0, 1)),
        );
        finish_job(&worker, 1, "rq".to_string(), timeout);
        let events = ready_events(&requests);
        let result = events
            .iter()
            .find_map(|event| match event {
                QueuedSecurityEvent::Result(queued) => Some(&queued.result),
                _ => None,
            })
            .expect("the module's degraded result");
        assert_eq!(
            result
                .module_decision
                .as_ref()
                .map(|decision| decision.decided_by),
            Some(crate::Stage::L2)
        );
        assert!(events.iter().any(|event| matches!(
            event,
            QueuedSecurityEvent::Finished {
                completion: crate::SecurityRequestCompletion::Degraded { .. },
                ..
            }
        )));
    }

    /// Regression: a dynamic PII job its conditional gate
    /// keeps off ends its module as if L3 had not answered, instead of
    /// leaving it undecided.
    #[test]
    fn a_gated_off_dynamic_pii_job_still_decides_its_module() {
        let requests = Arc::new(RequestRegistry::default());
        let worker = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
        let (execution, pending) = waiting_module(crate::SecurityCategory::DynamicPii);
        let mut job = test_l3_spec("rq", "dynamic-pii", 7, execution.clone());
        job.fallback = crate::pipeline::security::dynamic_pii_pending_result(&execution);
        job.dynamic_pii_config = Some(crate::DynamicPiiConfig::default());
        let mut state = RequestState::running();
        state.cascade = execution.gates().cascade.clone();
        state.pending_l3_job_ids.insert(7);
        state.pending_modules.insert(7, pending);
        // Runs only when injection answers `attack`; it answered `benign`.
        state.conditional = vec![serde_json::from_value(serde_json::json!({
            "level": "l3", "pipeline": "dynamic-pii",
            "when": {"result": {"pipeline": "injection", "classes": ["attack"]}}
        }))
        .unwrap()];
        state.results.push(GateResult {
            pipeline: "injection".to_string(),
            class_name: "benign".to_string(),
            confidence: 0.9,
            level: SecurityLevel::L3,
        });
        state.pending_dynamic_pii = Some(PendingDynamicPii { job });
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .insert("rq".to_string(), state);
        resolve_dynamic_pii(&worker, "rq");
        let events = ready_events(&requests);
        let result = events
            .iter()
            .find_map(|event| match event {
                QueuedSecurityEvent::Result(queued) => Some(&queued.result),
                _ => None,
            })
            .expect("the module's result");
        assert_eq!(result.class_name, "skipped");
        assert!(result.module_decision.is_some());
        assert!(result
            .layers
            .iter()
            .any(|layer| layer.layer_type == "l3_skipped"
                && layer.details["skip_reason"] == "conditional_gate"));
        assert!(events.iter().any(|event| matches!(
            event,
            QueuedSecurityEvent::Finished {
                completion: crate::SecurityRequestCompletion::Complete,
                ..
            }
        )));
    }

    /// GLiNER waits for the L3 answer of a pipeline its gate reads, then
    /// starts only if the gate allows it.
    #[test]
    fn dynamic_pii_waits_for_the_pipelines_its_gate_reads() {
        let requests = Arc::new(RequestRegistry::default());
        let worker = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
        let execution = ScanExecution::new(SecurityLevel::L3);
        let mut job = test_l3_spec("rq", "dynamic-pii", 7, execution.clone());
        job.dynamic_pii_config = Some(crate::DynamicPiiConfig::default());
        let mut state = RequestState::running();
        state.pending_l3_job_ids.extend([1, 7]);
        state
            .pending_l3_job_categories
            .insert(1, "injection".to_string());
        state.conditional = vec![serde_json::from_value(serde_json::json!({
            "level": "l3", "pipeline": "dynamic-pii",
            "when": {"result": {"pipeline": "injection", "classes": ["attack"]}}
        }))
        .unwrap()];
        state.pending_dynamic_pii = Some(PendingDynamicPii { job });
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .insert("rq".to_string(), state);
        resolve_dynamic_pii(&worker, "rq");
        assert!(requests.state.lock().unwrap().requests["rq"]
            .pending_dynamic_pii
            .is_some());
        let mut answer = test_result("injection", "attack", 0.99, "L3");
        answer.layers.push(crate::pipeline::l3_metadata_layer(
            "attack",
            "injection",
            0.99,
            1.0,
        ));
        finish_job(&worker, 1, "rq".to_string(), answer);
        let registry = requests.state.lock().unwrap();
        let request = &registry.requests["rq"];
        assert!(request.pending_dynamic_pii.is_none());
        assert_eq!(request.pending_l3_job_categories[&7], "dynamic-pii");
        drop(registry);
        assert_eq!(worker.jobs.lock().unwrap().len(), 1);
    }

    /// A request under `strategy` behind Ark's default `cancel_l3` gate: job
    /// 1 (`unsafe_action`) is running, job 2 (`routing`) is not queued yet.
    pub(super) fn cancel_test_request(
        strategy: L3Strategy,
    ) -> (Arc<RequestRegistry>, Arc<L3WorkerState>, L3JobSpec) {
        let requests = Arc::new(RequestRegistry::default());
        let worker = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
        let mut execution = ScanExecution::new(SecurityLevel::L3);
        execution.set_l3_strategy(strategy);
        let mut routing = test_l3_spec("rq", "routing", 2, execution);
        routing.ttl_ms = 10_000;
        routing.l2_chunk_outputs = vec![crate::ml::ntdb_executor::L2ChunkOutput {
            token_ids: vec![1, 2, 3],
            tokenizer_family: "mmbert".to_string(),
            ..test_l2_chunk_output(0, 4, "routing", true)
        }]
        .into();
        let mut state = RequestState::running();
        state.pending_l3_job_ids.extend([1, 2]);
        state
            .pending_l3_job_categories
            .extend([(1, "unsafe_action".to_string()), (2, "routing".to_string())]);
        state.conditional = crate::default_conditional_gates();
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .insert("rq".to_string(), state);
        (requests, worker, routing)
    }

    /// Job 1's L3 answer, an attack the default gate cancels on.
    pub(super) fn finish_with_attack(worker: &Arc<L3WorkerState>) {
        let mut answer = test_result("unsafe_action", "tool_abuse", 0.99, "L3");
        answer.layers.push(crate::pipeline::l3_metadata_layer(
            "tool_abuse",
            "unsafe_action",
            0.99,
            1.0,
        ));
        finish_job(worker, 1, "rq".to_string(), answer);
    }

    /// The `skip_reason` of the published `routing` result, once it is.
    fn routing_skip_reason(requests: &RequestRegistry) -> Option<String> {
        requests
            .state
            .lock()
            .unwrap()
            .ready
            .iter()
            .find_map(|event| match event {
                QueuedSecurityEvent::Result(queued) if queued.result.category == "routing" => {
                    Some(queued.result.layers.iter().find_map(|layer| {
                        (layer.layer_type == "l3_skipped")
                            .then(|| layer.details.get("skip_reason")?.as_str().map(String::from))
                            .flatten()
                    }))
                }
                _ => None,
            })
            .flatten()
    }

    /// Nothing of the request is left to run: no queued job, no `multi` pass.
    fn assert_no_work_left(worker: &L3WorkerState, strategy: L3Strategy) {
        assert!(worker.jobs.lock().unwrap().is_empty(), "{strategy:?}");
        assert!(
            !worker
                .unified_runs
                .lock()
                .unwrap()
                .values()
                .any(|run| matches!(run, unified::UnifiedRunState::Running { .. })),
            "{strategy:?}"
        );
    }

    /// A queued job the gate cancels leaves the queue and ends as cancelled,
    /// as a dedicated job and as a subscriber of a `multi` pass, whose pass
    /// is dropped once no subscriber is left.
    #[test]
    fn a_cancel_l3_gate_ends_queued_work_under_either_strategy() {
        for strategy in [L3Strategy::Dedicated, L3Strategy::Multi] {
            let (requests, worker, routing) = cancel_test_request(strategy);
            L3Worker {
                state: Arc::clone(&worker),
            }
            .enqueue(routing);
            assert_eq!(worker.jobs.lock().unwrap().len(), 1, "{strategy:?}");
            finish_with_attack(&worker);
            assert_eq!(
                routing_skip_reason(&requests).as_deref(),
                Some(CANCEL_L3_REASON),
                "{strategy:?}"
            );
            assert_no_work_left(&worker, strategy);
            assert!(requests.state.lock().unwrap().requests["rq"]
                .completion
                .is_some());
        }
    }

    /// A job the gate cancelled before it was queued ends as cancelled at
    /// `enqueue`, under either strategy.
    #[test]
    fn a_job_cancelled_before_it_is_queued_ends_as_cancelled() {
        for strategy in [L3Strategy::Dedicated, L3Strategy::Multi] {
            let (requests, worker, routing) = cancel_test_request(strategy);
            finish_with_attack(&worker);
            L3Worker {
                state: Arc::clone(&worker),
            }
            .enqueue(routing);
            assert_eq!(
                routing_skip_reason(&requests).as_deref(),
                Some(CANCEL_L3_REASON),
                "{strategy:?}"
            );
            assert_no_work_left(&worker, strategy);
        }
    }

    /// An injection L1 detects is decided at L1, so no L3 `attack` follows:
    /// Ark's default gate cancels the request's other L3 work on the
    /// cascade's L1 detection (class `injection` at L1) as it does on an L3
    /// attack, before the work starts (the check `enqueue_request` runs on
    /// the L1 and L2 results), under either strategy.
    #[test]
    fn an_l1_injection_detection_cancels_the_other_l3_work() {
        for strategy in [L3Strategy::Dedicated, L3Strategy::Multi] {
            let (requests, worker, routing) = cancel_test_request(strategy);
            {
                let mut registry = requests.state.lock().unwrap();
                let state = registry.requests.get_mut("rq").unwrap();
                state.results.extend([
                    l1_injection("instruction_override"),
                    // A benign L1 model layer does not hide the detection.
                    l1_injection("benign"),
                    l1_injection("injection"),
                ]);
                let mut cancelled = cancel_l3_jobs(state);
                cancelled.sort_unstable();
                assert_eq!(cancelled, [1, 2], "{strategy:?}");
            }
            L3Worker {
                state: Arc::clone(&worker),
            }
            .enqueue(routing);
            assert_eq!(
                routing_skip_reason(&requests).as_deref(),
                Some(CANCEL_L3_REASON),
                "{strategy:?}"
            );
            assert_no_work_left(&worker, strategy);
        }
    }

    /// An injection L1 result the cascade does not decide on (a rule family
    /// below the cascade's detect cut, an escalation hint) cancels nothing:
    /// the default gate follows the cascade's L1 detection only.
    #[test]
    fn an_l1_injection_escalation_cancels_no_l3_work() {
        let (requests, _worker, _routing) = cancel_test_request(L3Strategy::Dedicated);
        let mut registry = requests.state.lock().unwrap();
        let state = registry.requests.get_mut("rq").unwrap();
        state.results.push(l1_injection("instruction_override"));
        assert!(cancel_l3_jobs(state).is_empty());
    }

    /// An L1 gate result of `injection` with `class_name`.
    fn l1_injection(class_name: &str) -> GateResult {
        GateResult {
            pipeline: "injection".to_string(),
            class_name: class_name.to_string(),
            confidence: 0.99,
            level: SecurityLevel::L1,
        }
    }

    /// A job the gate cancelled while a worker could still miss it (marked
    /// after the queue was drained) ends as cancelled when a worker takes
    /// it, and a `multi` subscriber cancelled while its pass ran ends as
    /// cancelled when the pass finishes.
    #[test]
    fn a_job_cancelled_while_queued_or_running_ends_as_cancelled() {
        let cancel = |requests: &RequestRegistry| {
            let mut registry = requests.state.lock().unwrap();
            registry
                .requests
                .get_mut("rq")
                .unwrap()
                .cancelled_jobs
                .insert(2);
        };
        for strategy in [L3Strategy::Dedicated, L3Strategy::Multi] {
            let (requests, worker, routing) = cancel_test_request(strategy);
            L3Worker {
                state: Arc::clone(&worker),
            }
            .enqueue(routing);
            let job = worker.jobs.lock().unwrap().pop().unwrap();
            cancel(&requests);
            assert!(admit_job(&worker, job).is_none(), "{strategy:?}");
            assert_eq!(
                routing_skip_reason(&requests).as_deref(),
                Some(CANCEL_L3_REASON),
                "{strategy:?}"
            );
            assert_no_work_left(&worker, strategy);
        }

        let (requests, worker, routing) = cancel_test_request(L3Strategy::Multi);
        L3Worker {
            state: Arc::clone(&worker),
        }
        .enqueue(routing);
        let job = worker.jobs.lock().unwrap().pop().unwrap();
        let job = admit_job(&worker, job).unwrap();
        let (run_key, cache_key) = (
            unified::run_key_for_job(&job),
            unified::cache_key_for_job(&job),
        );
        cancel(&requests);
        let outcome = unified::execute(&worker, job);
        unified::finish_run(&worker, run_key, cache_key, outcome);
        assert_eq!(
            routing_skip_reason(&requests).as_deref(),
            Some(CANCEL_L3_REASON)
        );
    }

    /// A `multi` pass runs first once a subscriber of a pipeline a
    /// `cancel_l3` gate reads joins it ([`super::job_priority`]).
    #[test]
    fn a_multi_pass_runs_first_once_a_cancel_read_pipeline_joins_it() {
        let (_, worker, routing) = cancel_test_request(L3Strategy::Multi);
        let worker = L3Worker { state: worker };
        let injection = L3JobSpec {
            job_id: 3,
            category: "injection".to_string(),
            priority: 1,
            ..routing.clone()
        };
        worker.enqueue(injection);
        let priority = || {
            let jobs = worker.state.jobs.lock().unwrap();
            assert_eq!(jobs.len(), 1);
            jobs[0].priority
        };
        assert_ne!(priority(), super::super::CANCEL_READ_PRIORITY);
        worker.enqueue(L3JobSpec {
            priority: super::super::CANCEL_READ_PRIORITY,
            ..routing
        });
        assert_eq!(priority(), super::super::CANCEL_READ_PRIORITY);
    }

    /// The `execution_gate` migration: `if_result_in` read the final answer,
    /// a `result` condition reads every level unless it names one. With an
    /// L2 attack that L3 finds benign, GLiNER runs under a gate without
    /// `level` and is skipped under one with `level: l3`.
    #[test]
    fn a_dynamic_pii_gate_without_level_reads_l2_answers_too() {
        for (level, runs) in [(None, true), (Some("l3"), false)] {
            let requests = Arc::new(RequestRegistry::default());
            let worker = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
            let mut job = test_l3_spec(
                "rq",
                "dynamic-pii",
                7,
                ScanExecution::new(SecurityLevel::L3),
            );
            job.dynamic_pii_config = Some(crate::DynamicPiiConfig::default());
            let mut condition = serde_json::json!({"pipeline": "injection", "classes": ["attack"]});
            if let Some(level) = level {
                condition["level"] = level.into();
            }
            let mut state = RequestState::running();
            state.pending_l3_job_ids.extend([1, 7]);
            state
                .pending_l3_job_categories
                .insert(1, "injection".to_string());
            state.conditional = vec![serde_json::from_value(serde_json::json!({
                "level": "l3", "pipeline": "dynamic-pii", "when": {"result": condition}
            }))
            .unwrap()];
            state.results.push(GateResult {
                pipeline: "injection".to_string(),
                class_name: "attack".to_string(),
                confidence: 0.9,
                level: SecurityLevel::L2,
            });
            state.pending_dynamic_pii = Some(PendingDynamicPii { job });
            requests
                .state
                .lock()
                .unwrap()
                .requests
                .insert("rq".to_string(), state);
            let mut benign = test_result("injection", "benign", 0.99, "L3");
            benign.layers.push(crate::pipeline::l3_metadata_layer(
                "benign",
                "injection",
                0.99,
                1.0,
            ));
            finish_job(&worker, 1, "rq".to_string(), benign);
            assert_eq!(
                worker.jobs.lock().unwrap().len(),
                usize::from(runs),
                "{level:?}"
            );
        }
    }

    #[test]
    fn final_l3_ranges_preserve_overlapping_labels_and_l2_remainders() {
        use crate::ml::ntdb_executor::ByteSpan;
        let l2 = [
            test_l2_chunk_output(0, 120, "sensitive_document", true),
            test_l2_chunk_output(0, 120, "injection", true),
        ];
        let mut l3 = vec![
            (ByteSpan { start: 20, end: 70 }, "hr".to_string(), 0.8),
            (
                ByteSpan {
                    start: 60,
                    end: 100,
                },
                "other".to_string(),
                0.9,
            ),
            (ByteSpan { start: 20, end: 70 }, "hr".to_string(), 0.95),
            (ByteSpan { start: 20, end: 70 }, "finance".to_string(), 0.85),
        ];
        let summarize = |outputs: Vec<L2ChunkOutput>| {
            outputs
                .into_iter()
                .map(|output| {
                    (
                        output.span.start,
                        output.span.end,
                        output.class_name,
                        output.confidence,
                    )
                })
                .collect::<Vec<_>>()
        };
        let actual = summarize(final_l3_chunk_outputs(&l2, "sensitive_document", "l3", &l3));
        l3.reverse();
        assert_eq!(
            actual,
            summarize(final_l3_chunk_outputs(&l2, "sensitive_document", "l3", &l3))
        );
        assert_eq!(
            actual,
            vec![
                (0, 20, "attack".into(), 0.9),
                (20, 70, "finance".into(), 0.85),
                (20, 70, "hr".into(), 0.95),
                (60, 100, "other".into(), 0.9),
                (100, 120, "attack".into(), 0.9),
            ]
        );
    }

    fn test_l2_chunk_output(
        start: usize,
        end: usize,
        source_pipeline: &str,
        promoted: bool,
    ) -> crate::ml::ntdb_executor::L2ChunkOutput {
        crate::ml::ntdb_executor::L2ChunkOutput {
            span: crate::ml::ntdb_executor::ByteSpan { start, end },
            class_name: "attack".to_string(),
            confidence: 0.9,
            promoted,
            promote_score: Some(0.9),
            promote_threshold: Some(0.7),
            source_pipeline: source_pipeline.to_string(),
            source_model: source_pipeline.to_string(),
            embedding: Vec::new(),
            embedding_space: String::new(),
            token_ids: Vec::new(),
            tokenizer_family: String::new(),
            class_probabilities: Vec::new(),
            joint_v3_decision: None,
        }
    }

    fn test_decision(model: &str) -> crate::DecisionEnvelope {
        crate::DecisionEnvelope {
            schema_version: "ark.decision.v1".to_string(),
            final_result: crate::DecisionResult {
                class_name: "attack".to_string(),
                confidence: 0.91,
                source: "l3".to_string(),
            },
            decision_candidate: None,
            recommendation: crate::DecisionRecommendation {
                accepted: true,
                final_arbitration: "l3".to_string(),
                operating_point: "best_f1".to_string(),
                acceptance_threshold: None,
            },
            candidates: Vec::new(),
            terminality: crate::DecisionTerminality {
                completion: "complete".to_string(),
                degraded: false,
                degradation_reason: None,
            },
            provenance: crate::DecisionProvenance {
                ark_version: "test".to_string(),
                schema_version: "ark.decision.v1".to_string(),
                model: model.to_string(),
            },
        }
    }

    pub(super) fn test_job(
        request_id: &str,
        category: &str,
        priority: usize,
        sequence: u64,
    ) -> L3WorkerJob {
        L3WorkerJob {
            job_id: sequence,
            request_id: request_id.to_string(),
            category: category.to_string(),
            model: category.to_string(),
            input: L3WorkerInput::Text(Arc::<str>::from("test")),
            fallback: SecurityScanResult {
                native: patronus_ark_core::NativeResult {
                    category: category.to_string(),
                    class_name: "benign".to_string(),
                    confidence: 0.5,
                    level: "L2".to_string(),
                    model: category.to_string(),
                    duration_ms: 0.0,
                    layers: vec![LayerResult {
                        level: "L2".to_string(),
                        layer_type: "test".to_string(),
                        class_name: "benign".to_string(),
                        confidence: 0.5,
                        matched: false,
                        duration_ms: 0.0,
                        thresholds: HashMap::new(),
                        details: HashMap::new(),
                    }],
                    evidence_spans: Vec::new(),
                    label_scores: Vec::new(),
                    decision: None,
                },
                internal_l2_chunk_outputs: Vec::new(),
                module_decision: None,
            },
            priority,
            ttl_ms: 10_000,
            inference_timeout_ms: 10_000,
            estimated_cost_ms: 100,
            fairness_quantum_ms: 50,
            max_wait_ms: 2_000,
            enqueued_at: Instant::now(),
            execution: ScanExecution::new(SecurityLevel::L3),
            unified_run_key: None,
            unified_cache_key: None,
            l3_candidates: Vec::new(),
            l2_chunk_outputs: Vec::new().into(),
            dynamic_pii_config: None,
            dynamic_pii_inference_groups: Vec::new(),
            dynamic_pii_activated_rules: Vec::new(),
            pending: None,
            sequence,
            #[cfg(feature = "test-util")]
            test_delay_ms: None,
        }
    }

    pub(super) fn test_result(
        category: &str,
        class_name: &str,
        confidence: f64,
        level: &str,
    ) -> SecurityScanResult {
        SecurityScanResult {
            native: patronus_ark_core::NativeResult {
                category: category.to_string(),
                class_name: class_name.to_string(),
                confidence,
                level: level.to_string(),
                model: category.to_string(),
                duration_ms: 0.0,
                layers: Vec::new(),
                evidence_spans: Vec::new(),
                label_scores: Vec::new(),
                decision: None,
            },
            internal_l2_chunk_outputs: Vec::new(),
            module_decision: None,
        }
    }
}
