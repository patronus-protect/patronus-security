// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::HashMap;
use std::sync::Arc;

use patronus_ark_core::deprecation::deprecated_alias;
use patronus_ark_core::wolf::WolfConfig;
use patronus_ark_core::ScannerConfig;
use serde::{Deserialize, Serialize};

use crate::NtdbOperatingPoint;

pub type RequestId = String;

/// Lifecycle state for an accepted queued request until its terminal event is consumed.
/// How often a scan under Ark Core's `ScanControl` checks the control while
/// it waits; also the Python binding's period for the caller's control.
pub const CONTROL_POLL: std::time::Duration = std::time::Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityRequestState {
    /// At least one planned scanner or promoted L3 job can still publish an event.
    Running,
    /// All planned work has reached a terminal outcome.
    Finished(SecurityRequestCompletion),
}

/// Terminal outcome for one accepted queued request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityRequestCompletion {
    /// Every planned scanner completed without a failure.
    Complete,
    /// At least one usable result and at least one failure were produced.
    Degraded { failures: Vec<SecurityFailure> },
    /// No planned scanner produced a usable result.
    Failed { failures: Vec<SecurityFailure> },
}

/// Typed failure attached to one scanner stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityFailure {
    pub stage: SecurityFailureStage,
    pub level: Option<SecurityLevel>,
    pub detector_id: Option<String>,
    pub kind: SecurityFailureKind,
    pub retryable: bool,
    pub message: String,
}

/// Runtime stage at which a security operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityFailureStage {
    Warmup,
    Asset,
    Scanner,
    Inference,
    Queue,
    Worker,
}

/// Stable failure classification for product logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityFailureKind {
    NotReady,
    MissingAsset,
    IntegrityFailure,
    InitializationFailure,
    InferenceFailure,
    Timeout,
    QueueFull,
    /// The input or its findings exceed `max_input_bytes` or `max_findings`.
    LimitExceeded,
    WorkerUnavailable,
    Internal,
}

/// Readiness of the configured scanner runtime by security level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityRuntimeReadiness {
    pub l1: SecurityLevelReadiness,
    pub l2: SecurityLevelReadiness,
    pub l3: SecurityLevelReadiness,
}

/// Readiness of model assets on disk before runtime warmup.
///
/// Native L1 rule scanners require no model assets, so `l1` is configured only
/// for model-backed L1 categories such as `shell_command`. Runtime readiness
/// remains a separate contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityAssetReadiness {
    pub l1: SecurityLevelReadiness,
    pub l2: SecurityLevelReadiness,
    pub l3: SecurityLevelReadiness,
}

/// Progress emitted while configured model assets are downloaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityAssetProgress {
    /// Pipeline category whose assets are currently being prepared.
    pub category: SecurityCategory,
    /// Public model identifier from the asset manifest.
    pub model: String,
    /// Files already present or downloaded for this model.
    pub completed_files: usize,
    /// Total files required by this model.
    pub total_files: usize,
}

/// Thread-safe callback used by asset preparation workers.
pub type SecurityAssetProgressCallback =
    std::sync::Arc<dyn Fn(SecurityAssetProgress) + Send + Sync>;

/// Readiness of one security level before request execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityLevelReadiness {
    Ready,
    NotConfigured,
    NotReady { failures: Vec<SecurityFailure> },
}

impl std::fmt::Display for SecurityFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for SecurityFailure {}

impl SecurityFailureStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warmup => "warmup",
            Self::Asset => "asset",
            Self::Scanner => "scanner",
            Self::Inference => "inference",
            Self::Queue => "queue",
            Self::Worker => "worker",
        }
    }
}

impl SecurityFailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotReady => "not_ready",
            Self::MissingAsset => "missing_asset",
            Self::IntegrityFailure => "integrity_failure",
            Self::InitializationFailure => "initialization_failure",
            Self::InferenceFailure => "inference_failure",
            Self::Timeout => "timeout",
            Self::QueueFull => "queue_full",
            Self::LimitExceeded => "limit_exceeded",
            Self::WorkerUnavailable => "worker_unavailable",
            Self::Internal => "internal",
        }
    }
}

/// Ordered event published by the queue.
#[derive(Debug, Clone)]
pub enum QueuedSecurityEvent {
    /// One usable scanner result.
    Result(QueuedSecurityScanResult),
    /// Non-authoritative progress for UI status.
    Progress(QueuedSecurityProgress),
    /// Non-authoritative interim result for UI preview.
    Provisional(QueuedSecurityScanResult),
    /// The unique terminal event for an accepted request.
    Finished {
        request_id: RequestId,
        completion: SecurityRequestCompletion,
    },
}

impl QueuedSecurityEvent {
    /// Return the request id carried by this event.
    pub fn request_id(&self) -> &str {
        match self {
            Self::Result(queued) => &queued.request_id,
            Self::Progress(progress) => &progress.request_id,
            Self::Provisional(queued) => &queued.request_id,
            Self::Finished { request_id, .. } => request_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Progress emitted while L3 resolves a multi-chunk request.
pub struct QueuedSecurityProgress {
    pub request_id: RequestId,
    pub category: String,
    pub model: String,
    pub stage: String,
    pub completed_chunks: usize,
    pub total_chunks: usize,
    pub inferred_chunks: usize,
    pub propagated_chunks: usize,
    pub cache_hits: usize,
    pub early_exit: bool,
    pub coverage: f64,
    pub details: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
/// A completed queued scan result together with the request that produced it.
/// Serializes as the result with its `request_id`.
pub struct QueuedSecurityScanResult {
    /// Request id returned by `SecurityGateway::enqueue`.
    pub request_id: RequestId,
    /// Complete classifier result published by L1/L2 or the L3 worker.
    #[serde(flatten)]
    pub result: SecurityScanResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Public scan result returned by `SecurityGateway` methods: Core's
/// [`patronus_ark_core::NativeResult`] (category, class, confidence, level,
/// model, layers, evidence, label scores, decision envelope) plus what only
/// the layered gateway reports. It dereferences to the Core result.
pub struct SecurityScanResult {
    /// The result fields Ark Core defines; Ark serializes them flat.
    #[serde(flatten)]
    pub native: patronus_ark_core::NativeResult,
    /// Internal L2 chunk outputs reused by L3 planning. This field is cleared
    /// before results are published outside the gateway.
    #[doc(hidden)]
    #[serde(skip)]
    pub internal_l2_chunk_outputs: Vec<crate::ml::ntdb_executor::L2ChunkOutput>,
    /// The category's final answer as Core's
    /// [`patronus_ark_core::cascade::ModuleDecision`] (`outcome`, `decided_by`,
    /// `score`) on every result that gives it; `None` while a later layer
    /// still answers. On L1 results it is Core's L1
    /// decision: a detection at a lowered `detect_threshold` shows as
    /// `detected` even when the native class stays `safe`, and its `layers`
    /// are the L1 model's. An L2 or L3 result keeps its layer in its own
    /// `layers`. The synchronous `scan_*` reports move it to the report's
    /// `decision` list, once per module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_decision: Option<crate::ModuleDecision>,
}

impl std::ops::Deref for SecurityScanResult {
    type Target = patronus_ark_core::NativeResult;

    fn deref(&self) -> &Self::Target {
        &self.native
    }
}

impl std::ops::DerefMut for SecurityScanResult {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.native
    }
}

/// Lets Core's result passes, such as
/// [`patronus_ark_core::post_prediction::resolve_dlp_pii_overlaps`], work on
/// Ark results.
impl std::borrow::Borrow<patronus_ark_core::NativeResult> for SecurityScanResult {
    fn borrow(&self) -> &patronus_ark_core::NativeResult {
        &self.native
    }
}

impl std::borrow::BorrowMut<patronus_ark_core::NativeResult> for SecurityScanResult {
    fn borrow_mut(&mut self) -> &mut patronus_ark_core::NativeResult {
        &mut self.native
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// How model pipelines execute ONNX L3 fallback batches.
pub enum OnnxBatchMode {
    /// Keep the existing lazy per-text ONNX execution path.
    #[default]
    LazyBatches,
    /// Execute all L3 fallback texts as one ONNX tensor batch where possible.
    TensorBatch,
}

impl OnnxBatchMode {
    /// The deprecated spellings `lazy`, `lazybatches`, `tensor` and `tensorbatch`.
    const DEPRECATED_ALIASES: [(&'static str, &'static str, Self); 4] = [
        ("lazy", "lazy_batches", Self::LazyBatches),
        ("lazybatches", "lazy_batches", Self::LazyBatches),
        ("tensor", "tensor_batch", Self::TensorBatch),
        ("tensorbatch", "tensor_batch", Self::TensorBatch),
    ];

    /// Return the canonical snake_case mode string.
    pub fn as_str(self) -> &'static str {
        match self {
            OnnxBatchMode::LazyBatches => "lazy_batches",
            OnnxBatchMode::TensorBatch => "tensor_batch",
        }
    }
}

impl std::str::FromStr for OnnxBatchMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let name = s.to_lowercase().replace('-', "_");
        match name.as_str() {
            "lazy_batches" => Ok(OnnxBatchMode::LazyBatches),
            "tensor_batch" => Ok(OnnxBatchMode::TensorBatch),
            _ => deprecated_alias(&name, &Self::DEPRECATED_ALIASES)
                .ok_or_else(|| format!("Unknown ONNX batch mode: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
/// Physical L3 classifier topology. `Dedicated` is the default of every entry
/// point (Rust, Python and the Ark API server).
pub enum L3Strategy {
    /// Each promoted pipeline executes its own L3 model.
    #[default]
    Dedicated,
    /// Promoted classifier pipelines share one request-local multi-head model run.
    Multi,
}

patronus_ark_core::deserialize_from_str!(OnnxBatchMode, L3Strategy);
patronus_ark_core::serialize_as_str!(OnnxBatchMode, L3Strategy);

impl L3Strategy {
    /// The deprecated spellings `single`, `single_model`, `multitask` and `multi_task`.
    const DEPRECATED_ALIASES: [(&'static str, &'static str, Self); 4] = [
        ("single", "dedicated", Self::Dedicated),
        ("single_model", "dedicated", Self::Dedicated),
        ("multitask", "multi", Self::Multi),
        ("multi_task", "multi", Self::Multi),
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dedicated => "dedicated",
            Self::Multi => "multi",
        }
    }
}

impl std::str::FromStr for L3Strategy {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let name = value.trim().to_lowercase().replace('-', "_");
        match name.as_str() {
            "dedicated" => Ok(Self::Dedicated),
            "multi" => Ok(Self::Multi),
            _ => deprecated_alias(&name, &Self::DEPRECATED_ALIASES)
                .ok_or_else(|| format!("Unknown L3 strategy: {value}")),
        }
    }
}

#[derive(Debug, Clone)]
/// Effective execution state consumed by scan methods and model pipelines:
/// the Core [`LayerExecution`] (max level and gates, reached through `Deref`),
/// the gateway's Core config (its ONNX backend and runtime options) and
/// Ark's NTDB settings.
pub struct ScanExecution {
    layers: LayerExecution,
    /// The gateway's Core config; `backend` and `onnx_runtime_options` read it.
    core: Arc<ScannerConfig>,
    /// Ark's L3 batch mode; unset follows the backend.
    onnx_batch_mode: Option<OnnxBatchMode>,
    ntdb_operating_point: NtdbOperatingPoint,
    l3_strategy: L3Strategy,
    defer_l3: bool,
    chunk_overlap_tokens: usize,
    /// The dedicated injection L3: Core's Wolf config; unset window sizes
    /// and threshold follow the model card.
    wolf: WolfConfig,
    /// The categories whose L3 may run (`l3_categories`).
    l3_categories: L3Categories,
}

/// A ceiling of categories whose L3 may run: the gateway's `l3_categories`
/// and an API key's. Unset allows every category; a ceiling only lowers
/// another ([`Self::limit`]). Cloning shares the list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L3Categories(Option<Arc<[SecurityCategory]>>);

impl L3Categories {
    /// The categories under this ceiling; `None` allows every category.
    pub fn categories(&self) -> Option<&[SecurityCategory]> {
        self.0.as_deref()
    }

    /// Whether `category`'s L3 may run under this ceiling.
    pub fn allows(&self, category: SecurityCategory) -> bool {
        self.0
            .as_ref()
            .is_none_or(|categories| categories.contains(&category))
    }

    /// Lower this ceiling to `other`: the categories both allow, never one
    /// more. Sharing `other`'s list when it lies within this one, so a
    /// request under a key that stays within the gateway's ceiling copies
    /// nothing.
    pub fn limit(&mut self, other: &Self) {
        let Some(lower) = &other.0 else {
            return;
        };
        self.0 = Some(match self.0.take() {
            Some(kept) if !lower.iter().all(|category| kept.contains(category)) => kept
                .iter()
                .filter(|category| lower.contains(category))
                .copied()
                .collect(),
            _ => Arc::clone(lower),
        });
    }
}

impl From<Option<Vec<SecurityCategory>>> for L3Categories {
    fn from(categories: Option<Vec<SecurityCategory>>) -> Self {
        Self(categories.map(Into::into))
    }
}

impl std::ops::Deref for ScanExecution {
    type Target = LayerExecution;

    fn deref(&self) -> &LayerExecution {
        &self.layers
    }
}

impl std::ops::DerefMut for ScanExecution {
    fn deref_mut(&mut self) -> &mut LayerExecution {
        &mut self.layers
    }
}

impl ScanExecution {
    /// Create an execution with shared rule defaults up to `max_level`.
    pub fn new(max_level: SecurityLevel) -> Self {
        Self::with_gates(max_level, ScanGateMatrix::default())
    }

    /// Create an execution with explicit gates up to `max_level` and Core's
    /// default ONNX backend and runtime options.
    pub fn with_gates(max_level: SecurityLevel, gates: ScanGateMatrix) -> Self {
        Self::from_core(Arc::new(ScannerConfig {
            max_level,
            gates,
            ..ScannerConfig::default()
        }))
    }

    /// Create the execution of a gateway built from Core's `core` config: its
    /// max level and gates, its ONNX backend and runtime options. Wolf runs
    /// as its model card says until [`Self::set_wolf`].
    pub(crate) fn from_core(core: Arc<ScannerConfig>) -> Self {
        Self {
            layers: LayerExecution::with_gates(core.max_level, core.gates.clone()),
            core,
            onnx_batch_mode: None,
            ntdb_operating_point: NtdbOperatingPoint::default(),
            l3_strategy: L3Strategy::default(),
            defer_l3: false,
            chunk_overlap_tokens: 0,
            wolf: WolfConfig::default(),
            l3_categories: L3Categories::default(),
        }
    }

    /// Choose the Wolf model, export, threshold and windows; unset values
    /// follow the model card (2048-token windows, overlap 64, its threshold).
    /// Invalid sizes or an unknown `auto` precision override fail here, not
    /// on first use.
    pub fn set_wolf(&mut self, wolf: WolfConfig) -> Result<(), String> {
        wolf.validate().map_err(|e| e.to_string())?;
        self.wolf = wolf;
        Ok(())
    }

    /// The dedicated injection L3's Wolf config.
    pub fn wolf(&self) -> &WolfConfig {
        &self.wolf
    }

    /// Core's Tiger Guard config (`tiger_guard`): the L3 of
    /// `toxic_language` and `harmful_content` behind the cascade.
    pub(crate) fn tiger_guard(&self) -> Option<&patronus_ark_core::tiger_guard::TigerGuardConfig> {
        self.core.tiger_guard.as_ref()
    }

    /// Replace the ONNX batch execution mode.
    pub fn set_onnx_batch_mode(&mut self, mode: OnnxBatchMode) {
        self.onnx_batch_mode = Some(mode);
    }

    /// Select the calibrated NTDB operating point used by subsequent scans:
    /// the promoter plan and the decision thresholds of L2 and L3.
    pub fn set_ntdb_operating_point(&mut self, point: NtdbOperatingPoint) {
        self.ntdb_operating_point = point;
    }

    /// Select the physical L3 classifier topology.
    pub fn set_l3_strategy(&mut self, strategy: L3Strategy) {
        self.l3_strategy = strategy;
    }

    /// Set whether L3 should be marked pending instead of executed immediately.
    pub fn set_defer_l3(&mut self, defer_l3: bool) {
        self.defer_l3 = defer_l3;
    }

    /// Set the request-local overlap between adjacent classifier chunks.
    pub fn set_chunk_overlap_tokens(&mut self, overlap: usize) -> Result<(), String> {
        self.set_validated_chunk_overlap_tokens(crate::ChunkOverlapTokens::try_from(overlap)?);
        Ok(())
    }

    pub(crate) fn set_validated_chunk_overlap_tokens(
        &mut self,
        overlap: crate::ChunkOverlapTokens,
    ) {
        self.chunk_overlap_tokens = overlap.get();
    }

    /// Return a copy whose max-level cap is at most `max_level`: it only
    /// lowers the cap (the minimum of every cap set), never raises it.
    pub fn with_max_level(mut self, max_level: SecurityLevel) -> Self {
        self.layers.limit_max_level(max_level);
        self
    }

    /// Lower the ceiling of categories whose L3 may run to `ceiling`
    /// ([`L3Categories::limit`]): the gateway's `l3_categories` and an API
    /// key's set it.
    pub fn limit_l3_categories(&mut self, ceiling: &L3Categories) {
        self.l3_categories.limit(ceiling);
    }

    /// The `l3_categories` ceiling's categories; `None` allows every category.
    pub fn l3_categories(&self) -> Option<&[SecurityCategory]> {
        self.l3_categories.categories()
    }

    /// Whether `category`'s L3 may run under the `l3_categories` ceiling.
    pub fn allows_l3_category(&self, category: SecurityCategory) -> bool {
        self.l3_categories.allows(category)
    }

    /// Return the ONNX batch mode backing this execution: the set one, else
    /// lazy batches on the CPU and tensor batches on an accelerator.
    pub fn onnx_batch_mode(&self) -> OnnxBatchMode {
        self.onnx_batch_mode.unwrap_or(match self.backend() {
            ExecutionBackend::Auto | ExecutionBackend::Cpu => OnnxBatchMode::LazyBatches,
            ExecutionBackend::Gpu
            | ExecutionBackend::CoreMl
            | ExecutionBackend::Cuda
            | ExecutionBackend::DirectMl
            | ExecutionBackend::TensorRt => OnnxBatchMode::TensorBatch,
        })
    }

    /// Return Core's `execution_backend`.
    pub fn backend(&self) -> ExecutionBackend {
        self.core.execution_backend
    }

    /// Return Core's `onnx_runtime` session options.
    pub fn onnx_runtime_options(&self) -> OnnxRuntimeOptions {
        self.core.onnx_runtime.normalized()
    }

    /// Return the selected NTDB operating point.
    pub fn ntdb_operating_point(&self) -> NtdbOperatingPoint {
        self.ntdb_operating_point
    }

    /// Return the selected physical L3 classifier topology.
    pub fn l3_strategy(&self) -> L3Strategy {
        self.l3_strategy
    }

    /// Return whether L3 should be centrally scheduled.
    pub fn defer_l3(&self) -> bool {
        self.defer_l3
    }

    /// Return the overlap between adjacent classifier chunks.
    pub fn chunk_overlap_tokens(&self) -> usize {
        self.chunk_overlap_tokens
    }
}

impl Default for ScanExecution {
    fn default() -> Self {
        Self::new(SecurityLevel::L3)
    }
}

pub(crate) use patronus_ark_core::cascade::{LayerExecution, ScanGateMatrix, SecurityLevel};

pub(crate) use patronus_ark_core::SecurityCategory;

impl From<patronus_ark_core::NativeResult> for SecurityScanResult {
    fn from(native: patronus_ark_core::NativeResult) -> Self {
        Self {
            native,
            internal_l2_chunk_outputs: Vec::new(),
            module_decision: None,
        }
    }
}

pub(crate) use patronus_ark_core::{ExecutionBackend, OnnxRuntimeOptions};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wolf_runs_as_its_model_card_says_unless_wolf_sets_it() {
        // Unset: the model card's windows and threshold, as in Core.
        assert_eq!(
            *ScanExecution::default().wolf(),
            WolfConfig::default(),
            "no Ark serving profile"
        );
        let mut execution = ScanExecution::default();
        let wolf = WolfConfig {
            threshold: Some(0.7),
            execution: crate::WolfExecutionOptions {
                window_tokens: Some(256),
                batch_size: 4,
                ..Default::default()
            },
            ..WolfConfig::default()
        };
        execution.set_wolf(wolf.clone()).unwrap();
        assert_eq!(*execution.wolf(), wolf);
        assert!(execution
            .set_wolf(WolfConfig {
                execution: crate::WolfExecutionOptions {
                    window_tokens: Some(256),
                    overlap_tokens: Some(254),
                    ..Default::default()
                },
                ..WolfConfig::default()
            })
            .is_err());
    }

    #[test]
    fn backend_and_runtime_options_come_from_the_core_config() {
        let execution = ScanExecution::from_core(Arc::new(ScannerConfig {
            execution_backend: ExecutionBackend::CoreMl,
            onnx_runtime: OnnxRuntimeOptions {
                intra_threads: Some(0),
                inter_threads: Some(2),
                ..OnnxRuntimeOptions::default()
            },
            ..ScannerConfig::default()
        }));
        assert_eq!(execution.backend(), ExecutionBackend::CoreMl);
        assert_eq!(execution.onnx_runtime_options().intra_threads, None);
        assert_eq!(execution.onnx_runtime_options().inter_threads, Some(2));
        // Unset, the batch mode follows the backend; a set one wins.
        assert_eq!(execution.onnx_batch_mode(), OnnxBatchMode::TensorBatch);
        assert_eq!(
            ScanExecution::default().onnx_batch_mode(),
            OnnxBatchMode::LazyBatches
        );
        let mut execution = execution;
        execution.set_onnx_batch_mode(OnnxBatchMode::LazyBatches);
        assert_eq!(execution.onnx_batch_mode(), OnnxBatchMode::LazyBatches);
    }

    #[test]
    fn the_l3_category_ceiling_only_lowers() {
        use crate::SecurityCategory::{DynamicPii, Injection, Routing};
        let mut execution = ScanExecution::default();
        assert!(execution.allows_l3_category(Routing));
        execution.limit_l3_categories(&L3Categories::default());
        assert!(execution.allows_l3_category(Routing));
        execution.limit_l3_categories(&L3Categories::from(Some(vec![Injection, Routing])));
        // A second ceiling keeps only what both allow; it never adds one.
        execution.limit_l3_categories(&L3Categories::from(Some(vec![Injection, DynamicPii])));
        assert!(execution.allows_l3_category(Injection));
        assert!(!execution.allows_l3_category(Routing));
        assert!(!execution.allows_l3_category(DynamicPii));
        execution.limit_l3_categories(&L3Categories::default());
        assert!(!execution.allows_l3_category(Routing));
    }

    #[test]
    fn entry_points_share_one_default() {
        assert_eq!(L3Strategy::default(), L3Strategy::Dedicated);
        assert_eq!(
            NtdbOperatingPoint::default(),
            NtdbOperatingPoint::BestPromote
        );
        assert_eq!(ScanExecution::default().max_level(), SecurityLevel::L3);
    }

    /// One canonical name per value; the deprecated spellings still read as their value, from a
    /// string and from a config file.
    #[test]
    fn strategies_and_batch_modes_read_canonical_and_deprecated_names() {
        for (name, strategy) in [
            ("dedicated", L3Strategy::Dedicated),
            ("multi", L3Strategy::Multi),
            ("single", L3Strategy::Dedicated),
            ("single-model", L3Strategy::Dedicated),
            ("MultiTask", L3Strategy::Multi),
            ("multi_task", L3Strategy::Multi),
        ] {
            assert_eq!(name.parse::<L3Strategy>(), Ok(strategy), "{name}");
            assert_eq!(
                serde_json::from_value::<L3Strategy>(name.into()).unwrap(),
                strategy
            );
        }
        for (name, mode) in [
            ("lazy_batches", OnnxBatchMode::LazyBatches),
            ("tensor-batch", OnnxBatchMode::TensorBatch),
            ("lazy", OnnxBatchMode::LazyBatches),
            ("LazyBatches", OnnxBatchMode::LazyBatches),
            ("tensor", OnnxBatchMode::TensorBatch),
            ("tensorbatch", OnnxBatchMode::TensorBatch),
        ] {
            assert_eq!(name.parse::<OnnxBatchMode>(), Ok(mode), "{name}");
            assert_eq!(
                serde_json::from_value::<OnnxBatchMode>(name.into()).unwrap(),
                mode
            );
        }
        assert!("multiple".parse::<L3Strategy>().is_err());
        assert!("batch".parse::<OnnxBatchMode>().is_err());
    }
}
