// SPDX-License-Identifier: AGPL-3.0-only
//! Early exits inside one L3 encoder pass on ONNX Runtime.
//!
//! `scripts/l3_early_exit/segment_onnx.py` cuts the L3 ONNX at the exit layers of the model's
//! manifest into segment graphs and writes `segments.json`. [`SegmentedEncoder`] runs short
//! windows on the monolithic session and long ones on those segments in order: after each exit
//! layer it pools the hidden state (masked mean over the tokens) and lets the exit head score it
//! on its own thread while the next segment already runs; rows the head decided leave the batch
//! before the segment after that, which continues from the same hidden state, and keep the
//! result their exit head gave. The exit head of a layered-exit package ([`LayeredExitDecider`])
//! runs that package's heads and Benefit/Harm promoter at each exit; the older NTDB L2 head
//! ([`NtdbExitHead`]) scores the layer's pooled representation instead of the static embedding
//! mean. Rows decided before the encoder (exit 0) never enter the encoder. Segment 0
//! also returns the tensors every layer shares (attention masks, rotary tables); the later
//! segments take them as inputs, row-compacted with the batch, instead of recomputing them.
//!
//! [`SegmentedEncoder::load_on_device`] runs the same passes on an ONNX Runtime execution
//! provider ([`SegmentDevice`]: CUDA, ROCm, DirectML, CoreML, or the CPU) with IO binding: the
//! hidden state, the prefix tensors and the token inputs stay in the provider's memory between
//! the segments, the pooling (`pool.onnx`) and the row compaction (`compact.onnx`) run there as
//! well, and only the pooled rows for the exit head, the kept row indices and the final logits
//! cross to and from the host. The exit head stays on the host: the Rust NTDB head scores the
//! pooled rows faster than the head compiled into a device graph. CUDA runs with TF32 off, so the
//! device path computes the fp32 matrix products like the CPU path. A batch larger than the
//! device's attention budget ([`DEFAULT_DEVICE_ATTENTION_CELLS`]) runs in parts, and a window too
//! long for one row is refused before any session runs.
use std::{ffi::CStr, path::Path, sync::OnceLock};

use ort::{
    environment::Environment,
    ep::ExecutionProviderDispatch,
    memory::{AllocationDevice, AllocatorType, MemoryInfo, MemoryType},
    session::{
        builder::{GraphOptimizationLevel, SessionBuilder},
        RunOptions, Session, SessionInputValue,
    },
    value::{DynValue, Tensor},
    AsPointer,
};
use serde::Deserialize;

use super::ntdb_executor::layered_promoter::{ChunkHistory, LayeredExitModels};
use super::ntdb_executor::{ntdb_error, NtdbExecutor, NtdbResult};
use crate::NtdbOperatingPoint;

#[derive(Debug, Deserialize)]
struct SegmentsManifest {
    hidden_size: usize,
    logits: String,
    exit_layers: Vec<usize>,
    segments: Vec<SegmentSpec>,
    /// The exit before the encoder: the masked mean of the token embeddings.
    #[serde(default)]
    embedding_mean: Option<String>,
    #[serde(default)]
    device_graphs: Option<DeviceGraphsSpec>,
}

impl SegmentsManifest {
    fn read(dir: &Path) -> NtdbResult<Self> {
        let path = dir.join("segments.json");
        let json = std::fs::read_to_string(&path)
            .map_err(|error| ntdb_error(format!("failed to read {}: {error}", path.display())))?;
        serde_json::from_str(&json)
            .map_err(|error| ntdb_error(format!("invalid segments.json: {error}")))
    }
}

/// The pooling and row-compaction graphs of the device path.
#[derive(Debug, Deserialize)]
struct DeviceGraphsSpec {
    pool: String,
    compact: String,
    /// Batched tensors `compact` takes besides the hidden state, each returned as `<name>.kept`.
    compacted: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SegmentSpec {
    file: String,
    end_layer: usize,
    hidden_input: Option<String>,
    #[serde(default)]
    side_inputs: Vec<String>,
    graph_inputs: Vec<String>,
    output: String,
    #[serde(default)]
    side_outputs: Vec<SideOutput>,
}

#[derive(Debug, Deserialize)]
struct SideOutput {
    name: String,
    batched: bool,
}

/// A tensor segment 0 computes once for the later segments (attention masks, rotary tables).
/// It stays the ONNX Runtime value segment 0 returned and is only copied when rows leave.
struct SideTensor {
    name: String,
    batched: bool,
    value: DynValue,
}

impl SideTensor {
    fn keep_rows(&mut self, keep: &[usize]) -> NtdbResult<()> {
        if self.batched {
            self.value = compact(&self.value, keep)?;
        }
        Ok(())
    }
}

/// Rows `keep` of a batched f32 or bool tensor as a new tensor.
fn compact(value: &DynValue, keep: &[usize]) -> NtdbResult<DynValue> {
    if let Ok((shape, values)) = value.try_extract_tensor::<f32>() {
        let (shape, width) = kept_shape(shape, keep.len());
        return Ok(Tensor::from_array((shape, gather_rows(values, width, keep)))?.into_dyn());
    }
    let (shape, values) = value.try_extract_tensor::<bool>()?;
    let (shape, width) = kept_shape(shape, keep.len());
    Ok(Tensor::from_array((shape, gather_rows(values, width, keep)))?.into_dyn())
}

/// The shape with `rows` rows and the number of values per row.
fn kept_shape(shape: &[i64], rows: usize) -> (Vec<usize>, usize) {
    let mut shape = shape.iter().map(|dim| *dim as usize).collect::<Vec<_>>();
    let width = shape[1..].iter().product::<usize>();
    shape[0] = rows;
    (shape, width)
}

struct Segment {
    session: Session,
    spec: SegmentSpec,
}

/// Where a row of the batch was decided, and its result there.
#[derive(Debug, Clone, PartialEq)]
pub enum ExitOutcome {
    /// Decided by the exit after this 1-based encoder layer (0: before the encoder), with the
    /// result its exit head gave.
    Exited { layer: usize, result: Vec<f32> },
    /// Ran the whole encoder; the model's logits.
    Full { logits: Vec<f32> },
}

/// One row's decision at an exit: `Some(result)` when the row leaves with that result.
pub type ExitDecision = Option<Vec<f32>>;

/// Decides, per exit, which rows leave the batch.
pub trait ExitDecider {
    /// `pooled` holds the masked-mean hidden states of width `hidden_size` after the 1-based
    /// encoder layer `layer` of the batch rows `rows` (their indices in the batch, in order);
    /// returns one decision per row.
    fn decide(
        &mut self,
        layer: usize,
        pooled: Vec<f32>,
        rows: &[usize],
    ) -> NtdbResult<Vec<ExitDecision>>;

    /// Whether the exit after `layer` can decide anything; a disabled exit is neither pooled
    /// nor scored.
    fn enabled(&self, _layer: usize) -> bool {
        true
    }
}

/// The NTDB L2 head of one model as exit head: a row leaves when its promote score stays below
/// the threshold (the package's own promote threshold unless overridden for that exit layer).
/// An override of negative infinity turns the exit off. The head gives no class result, so a
/// row leaves with an empty one. Layered-exit packages decide with [`LayeredExitDecider`].
pub struct NtdbExitHead<'a> {
    pub executor: &'a mut NtdbExecutor,
    pub model_id: String,
    pub operating_point: NtdbOperatingPoint,
    /// `(layer, threshold)` overrides of the promote threshold.
    pub thresholds: Vec<(usize, f32)>,
}

impl NtdbExitHead<'_> {
    fn threshold(&self, layer: usize) -> Option<f32> {
        self.thresholds
            .iter()
            .find(|(exit, _)| *exit == layer)
            .map(|(_, threshold)| *threshold)
    }
}

impl ExitDecider for NtdbExitHead<'_> {
    fn enabled(&self, layer: usize) -> bool {
        self.threshold(layer) != Some(f32::NEG_INFINITY)
    }

    fn decide(
        &mut self,
        layer: usize,
        pooled: Vec<f32>,
        rows: &[usize],
    ) -> NtdbResult<Vec<ExitDecision>> {
        let threshold = self.threshold(layer);
        Ok(self
            .executor
            .promote_scores(&self.model_id, pooled, rows.len(), self.operating_point)?
            .into_iter()
            .map(|(score, own)| (score < threshold.unwrap_or(own)).then(Vec::new))
            .collect())
    }
}

impl<F> ExitDecider for F
where
    F: FnMut(usize, Vec<f32>, &[usize]) -> NtdbResult<Vec<ExitDecision>>,
{
    fn decide(
        &mut self,
        layer: usize,
        pooled: Vec<f32>,
        rows: &[usize],
    ) -> NtdbResult<Vec<ExitDecision>> {
        self(layer, pooled, rows)
    }
}

/// The heads and Benefit/Harm promoters of a layered-exit package as exit heads: at each of the
/// package's exits a row leaves when its promoter score is below the exit's threshold, with the
/// per-label head logits (rest, label for each label) as its result. Each row keeps its history
/// across the exits, as the promoter's features need it.
///
/// The package's exit at layer 0 reads the masked mean of the model's token embeddings
/// ([`EmbeddingMean`]), which needs no encoder: call [`ExitDecider::decide`] with layer 0 before
/// [`SegmentedEncoder::run`] and pass its decisions as the rows decided before the encoder. Every
/// other exit of the package must be an exit layer of the encoder. Without an encoder (L2 without
/// L3) every row leaves at layer 0.
pub struct LayeredExitDecider<'a> {
    models: &'a mut LayeredExitModels,
    /// `(layer, exit index)` of the package's exits this run uses.
    exits: Vec<(usize, usize)>,
    /// Whether an encoder runs after layer 0.
    encoder: bool,
    histories: Vec<ChunkHistory>,
    operating_point: String,
    hidden_size: usize,
}

impl<'a> LayeredExitDecider<'a> {
    /// The decider for a batch of `rows` rows of width `hidden_size`, run on an encoder with
    /// these exit layers ([`SegmentedEncoder::exit_layers`]), or on none.
    pub fn new(
        models: &'a mut LayeredExitModels,
        encoder_exit_layers: Option<&[usize]>,
        hidden_size: usize,
        rows: usize,
        operating_point: &str,
    ) -> NtdbResult<Self> {
        let exits: Vec<(usize, usize)> = models
            .exit_layers()
            .enumerate()
            .map(|(index, layer)| (layer, index))
            .filter(|(layer, _)| encoder_exit_layers.is_some() || *layer == 0)
            .collect();
        if exits.first().map(|(layer, _)| *layer) != Some(0) {
            return Err(ntdb_error("the package's first exit is at layer 0"));
        }
        if let Some((layer, _)) = exits.iter().find(|(layer, _)| {
            *layer != 0 && !encoder_exit_layers.is_some_and(|layers| layers.contains(layer))
        }) {
            return Err(ntdb_error(format!(
                "the package exits after layer {layer}, the encoder's segments do not"
            )));
        }
        Ok(Self {
            models,
            exits,
            encoder: encoder_exit_layers.is_some(),
            histories: vec![ChunkHistory::default(); rows],
            operating_point: operating_point.to_string(),
            hidden_size,
        })
    }

    fn exit(&self, layer: usize) -> Option<usize> {
        self.exits
            .iter()
            .find(|(exit, _)| *exit == layer)
            .map(|(_, index)| *index)
    }
}

impl ExitDecider for LayeredExitDecider<'_> {
    fn enabled(&self, layer: usize) -> bool {
        self.exit(layer).is_some()
    }

    fn decide(
        &mut self,
        layer: usize,
        pooled: Vec<f32>,
        rows: &[usize],
    ) -> NtdbResult<Vec<ExitDecision>> {
        let exit = self
            .exit(layer)
            .ok_or_else(|| ntdb_error(format!("the package has no exit after layer {layer}")))?;
        let mut histories = rows
            .iter()
            .map(|row| {
                self.histories
                    .get(*row)
                    .cloned()
                    .ok_or_else(|| ntdb_error("exit row outside the batch"))
            })
            .collect::<NtdbResult<Vec<_>>>()?;
        let readouts = self.models.exit_step(
            exit,
            &pooled,
            self.hidden_size,
            &mut histories,
            &self.operating_point,
        )?;
        for (row, history) in rows.iter().zip(histories) {
            self.histories[*row] = history;
        }
        let leave_all = !self.encoder;
        Ok(readouts
            .into_iter()
            .map(|readout| {
                (readout.exits || leave_all)
                    .then(|| readout.head_logits.into_iter().flatten().collect())
            })
            .collect())
    }
}

/// A padded batch of token ids (`rows` x `sequence`, row-major) and its attention mask.
pub struct TokenBatch {
    pub input_ids: Vec<i64>,
    pub attention_mask: Vec<i64>,
    pub rows: usize,
    pub sequence: usize,
}

/// ONNX Runtime CPU session with the settings the segments and the monolithic reference share.
/// The encoder's own sessions (`shared`) allocate from one CPU arena registered on the
/// environment instead of an arena of their own: they run one after another, so the arena holds
/// the peak of one run instead of one peak per session. They plan no memory pattern: the segments
/// run on a batch that shrinks after every exit (a plan per batch shape), and the pattern's one
/// large block per run would fragment the shared arena (2048 tokens x 8 rows: over 6 GB peak
/// resident memory with it, 4.7 GB without).
fn load_session_with(path: &Path, intra_threads: usize, shared: bool) -> NtdbResult<Session> {
    let error = |error: String| ntdb_error(format!("failed to configure ORT session: {error}"));
    let mut builder = Session::builder()
        .map_err(|e| error(e.to_string()))?
        .with_memory_pattern(!shared)
        .map_err(|e| error(e.to_string()))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| error(e.to_string()))?
        .with_intra_threads(intra_threads)
        .map_err(|e| error(e.to_string()))?
        .with_inter_threads(1)
        .map_err(|e| error(e.to_string()))?;
    if shared {
        register_shared_cpu_arena()?;
        builder = builder
            .with_env_allocators()
            .map_err(|e| error(e.to_string()))?;
    }
    crate::ml::onnx::commit_session(builder, path)
        .map_err(|error| ntdb_error(format!("failed to load {}: {error}", path.display())))
}

/// A standalone monolithic ONNX Runtime CPU session with its own arena.
pub fn load_session(path: &Path, intra_threads: usize) -> NtdbResult<Session> {
    load_session_with(path, intra_threads, false)
}

/// A session of the encoder: on the host it shares the CPU arena (see [`load_session_with`]); on
/// an execution provider it registers that provider (failing when it is unavailable) and, like
/// the shared host sessions, plans no memory pattern.
fn load_encoder_session(
    path: &Path,
    intra_threads: usize,
    device: Option<SegmentDevice>,
) -> NtdbResult<Session> {
    let Some(device) = device else {
        return load_session_with(path, intra_threads, true);
    };
    let error = |error: String| ntdb_error(format!("failed to configure ORT session: {error}"));
    let builder = Session::builder()
        .map_err(|e| error(e.to_string()))?
        .with_memory_pattern(false)
        .map_err(|e| error(e.to_string()))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| error(e.to_string()))?
        .with_intra_threads(intra_threads)
        .map_err(|e| error(e.to_string()))?
        .with_inter_threads(1)
        .map_err(|e| error(e.to_string()))?;
    crate::ml::onnx::commit_session(device.register(builder)?, path)
        .map_err(|error| ntdb_error(format!("failed to load {}: {error}", path.display())))
}

/// The ONNX Runtime execution provider of [`SegmentedEncoder::load_on_device`]. A GPU provider
/// needs its feature (`onnx-cuda`, `onnx-rocm`, `onnx-directml`, `onnx-coreml`); `Cpu` runs the
/// same IO-bound path on the CPU provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentDevice {
    Cpu,
    Cuda,
    Rocm,
    DirectMl,
    CoreMl,
}

impl SegmentDevice {
    pub const ALL: [SegmentDevice; 5] = [
        SegmentDevice::Cpu,
        SegmentDevice::Cuda,
        SegmentDevice::Rocm,
        SegmentDevice::DirectMl,
        SegmentDevice::CoreMl,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Cuda => "cuda",
            Self::Rocm => "rocm",
            Self::DirectMl => "directml",
            Self::CoreMl => "coreml",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|device| device.as_str() == name)
    }

    /// Memory the hidden state, the prefix tensors and the compacted rows live in between runs.
    /// ONNX Runtime has no CoreML device allocator; CoreML keeps them in CPU memory.
    fn memory(self) -> NtdbResult<MemoryInfo<'static>> {
        let device = match self {
            Self::Cuda => AllocationDevice::CUDA,
            Self::Rocm => AllocationDevice::HIP,
            Self::DirectMl => AllocationDevice::DIRECTML,
            Self::Cpu | Self::CoreMl => AllocationDevice::CPU,
        };
        Ok(MemoryInfo::new(
            device,
            0,
            AllocatorType::Device,
            MemoryType::Default,
        )?)
    }

    fn provider(self) -> Option<ExecutionProviderDispatch> {
        match self {
            // TF32 off: fp32 matrix products as on the CPU, so the exit decisions agree.
            #[cfg(feature = "onnx-cuda")]
            Self::Cuda => Some(ort::ep::CUDA::default().with_tf32(false).build()),
            #[cfg(feature = "onnx-rocm")]
            Self::Rocm => Some(ort::ep::ROCm::default().build()),
            #[cfg(feature = "onnx-directml")]
            Self::DirectMl => Some(ort::ep::DirectML::default().build()),
            #[cfg(feature = "onnx-coreml")]
            Self::CoreMl => Some(ort::ep::CoreML::default().build()),
            _ => None,
        }
    }

    fn register(self, builder: SessionBuilder) -> NtdbResult<SessionBuilder> {
        if self == Self::Cpu {
            return Ok(builder);
        }
        let provider = self.provider().ok_or_else(|| {
            ntdb_error(format!(
                "execution provider {} is not compiled in (feature onnx-{})",
                self.as_str(),
                self.as_str()
            ))
        })?;
        builder
            .with_execution_providers([provider.error_on_failure()])
            .map_err(|error| {
                ntdb_error(format!(
                    "execution provider {} is unavailable: {error}",
                    self.as_str()
                ))
            })
    }
}

/// Host memory for what crosses back: the pooled rows for the exit head and the final logits.
fn host_memory() -> NtdbResult<MemoryInfo<'static>> {
    Ok(MemoryInfo::new(
        AllocationDevice::CPU,
        0,
        AllocatorType::Device,
        MemoryType::Default,
    )?)
}

/// Where a device-path tensor lives. ONNX Runtime only reads an `OrtMemoryInfo` after creating
/// it, so moving one to another thread is sound; `ort` leaves it `!Send` only because it holds a
/// raw pointer. It is not `Sync`: the encoder that owns it sits behind the model slot's mutex.
struct DeviceMemory(MemoryInfo<'static>);

// SAFETY: see `DeviceMemory`; the descriptor is immutable and freed once, by its owner.
unsafe impl Send for DeviceMemory {}

/// The sessions and memory of the device path.
struct DeviceGraphs {
    memory: DeviceMemory,
    host: DeviceMemory,
    pool: Session,
    compact: Session,
    compacted: Vec<String>,
    /// Rows x tokens² one run may hold (see [`DEFAULT_DEVICE_ATTENTION_CELLS`]).
    attention_cells: usize,
}

/// Registers one CPU arena allocator on the ONNX Runtime environment, once per process.
fn register_shared_cpu_arena() -> NtdbResult<()> {
    static REGISTERED: OnceLock<Result<(), String>> = OnceLock::new();
    REGISTERED
        .get_or_init(|| {
            let environment = Environment::current().map_err(|error| error.to_string())?;
            let api = ort::api();
            let check = |status: ort::sys::OrtStatusPtr| -> Result<(), String> {
                if status.0.is_null() {
                    return Ok(());
                }
                // SAFETY: a non-null status from the ORT API carries a C string message and
                // is released exactly once here.
                let message = unsafe {
                    let text = CStr::from_ptr((api.GetErrorMessage)(status.0))
                        .to_string_lossy()
                        .into_owned();
                    (api.ReleaseStatus)(status.0);
                    text
                };
                Err(message)
            };
            let mut memory_info = std::ptr::null_mut();
            let mut arena = std::ptr::null_mut();
            // The arena grows by what a run requests (kSameAsRequested) instead of doubling, so
            // after a long window it does not hold up to twice that window's peak.
            let keys = [c"arena_extend_strategy".as_ptr()];
            let values = [1_usize];
            // SAFETY: plain ORT C API calls on valid out-pointers; the memory info and the arena
            // config are released after the registration copied them, and the environment
            // outlives the call.
            unsafe {
                check((api.CreateCpuMemoryInfo)(
                    ort::sys::OrtAllocatorType::OrtArenaAllocator,
                    ort::sys::OrtMemType::OrtMemTypeDefault,
                    &mut memory_info,
                ))?;
                if let Err(error) = check((api.CreateArenaCfgV2)(
                    keys.as_ptr(),
                    values.as_ptr(),
                    keys.len(),
                    &mut arena,
                )) {
                    (api.ReleaseMemoryInfo)(memory_info);
                    return Err(error);
                }
                let registered = check((api.CreateAndRegisterAllocator)(
                    environment.ptr().cast_mut(),
                    memory_info,
                    arena,
                ));
                (api.ReleaseArenaCfg)(arena);
                (api.ReleaseMemoryInfo)(memory_info);
                registered
            }
        })
        .clone()
        .map_err(|error| ntdb_error(format!("failed to register the shared CPU arena: {error}")))
}

/// The representation of the exit before the encoder (layer 0): the masked mean of the token
/// embeddings the encoder looks up for the batch, from the `embedding_mean.onnx` that
/// `segment_onnx.py` writes next to the segments. It runs without the encoder.
pub struct EmbeddingMean {
    session: Session,
    hidden_size: usize,
}

impl EmbeddingMean {
    /// Load the graph `dir/segments.json` names.
    pub fn load(dir: &Path, intra_threads: usize) -> NtdbResult<Self> {
        let manifest = SegmentsManifest::read(dir)?;
        let file = manifest.embedding_mean.ok_or_else(|| {
            ntdb_error("segments.json names no embedding_mean graph; re-run segment_onnx.py")
        })?;
        Ok(Self {
            session: load_encoder_session(&dir.join(file), intra_threads, None)?,
            hidden_size: manifest.hidden_size,
        })
    }

    pub fn hidden_size(&self) -> usize {
        self.hidden_size
    }

    /// One pooled row of width [`Self::hidden_size`] per row of the batch, row-major.
    pub fn pooled(&mut self, batch: &TokenBatch) -> NtdbResult<Vec<f32>> {
        let TokenBatch { rows, sequence, .. } = *batch;
        if batch.input_ids.len() != rows * sequence || batch.attention_mask.len() != rows * sequence
        {
            return Err(ntdb_error("token batch shape does not match its rows"));
        }
        let shape = [rows, sequence];
        let outputs = self.session.run(ort::inputs![
            "input_ids" => Tensor::from_array((shape, batch.input_ids.clone()))?,
            "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone()))?,
        ])?;
        let (_shape, values) = outputs["pooled"].try_extract_tensor::<f32>()?;
        if values.len() != rows * self.hidden_size {
            return Err(ntdb_error("embedding mean does not match the batch"));
        }
        Ok(values.to_vec())
    }
}

/// Windows shorter than this many tokens run the monolithic session by default: the segmented
/// path only pays off on long windows.
pub const DEFAULT_SEGMENTED_FROM_TOKENS: usize = 1024;

/// Rows x tokens² the device path runs at once by default. The attention holds that many scores
/// per head, so its memory grows with the product: Wolf small fp32 ran 128 x 512, 32 x 1024 and
/// 8 x 2048 tokens (2^25 each) on a 23 GB NVIDIA L4 and failed inside CUDA at 128 x 1024 and
/// 32 x 2048 (2^27). [`SegmentedEncoder::set_device_attention_cells`] adapts it to other devices
/// and models.
pub const DEFAULT_DEVICE_ATTENTION_CELLS: usize = 1 << 25;

/// Rows of `sequence` tokens that fit into `cells` rows x tokens²; an error when not even one does.
fn rows_per_run(cells: usize, sequence: usize) -> NtdbResult<usize> {
    let per_row = sequence.saturating_mul(sequence).max(1);
    match cells / per_row {
        0 => Err(ntdb_error(format!(
            "a window of {sequence} tokens needs {per_row} attention cells (tokens²) per row, more \
             than the device budget of {cells}; shorten the window or raise the budget with \
             set_device_attention_cells"
        ))),
        rows => Ok(rows),
    }
}

/// One L3 encoder as its monolithic session and its segment graphs. Windows shorter than
/// `segmented_from_tokens` run the monolithic session; longer ones run the segments in order with
/// speculative early exits.
pub struct SegmentedEncoder {
    monolithic: Session,
    logits: String,
    segments: Vec<Segment>,
    hidden_size: usize,
    exit_layers: Vec<usize>,
    segmented_from_tokens: usize,
    /// Set when the encoder runs on an execution provider with IO binding.
    device: Option<DeviceGraphs>,
}

impl SegmentedEncoder {
    /// Load the monolithic `model` and `dir/segments.json` with its segment graphs.
    pub fn load(
        model: &Path,
        dir: &Path,
        intra_threads: usize,
        segmented_from_tokens: usize,
    ) -> NtdbResult<Self> {
        Self::load_with(model, dir, intra_threads, segmented_from_tokens, None)
    }

    /// Like [`Self::load`], but every session runs on the execution provider `device`, and long
    /// windows keep the hidden state on it through IO binding (see the module docs).
    pub fn load_on_device(
        model: &Path,
        dir: &Path,
        intra_threads: usize,
        segmented_from_tokens: usize,
        device: SegmentDevice,
    ) -> NtdbResult<Self> {
        Self::load_with(
            model,
            dir,
            intra_threads,
            segmented_from_tokens,
            Some(device),
        )
    }

    fn load_with(
        model: &Path,
        dir: &Path,
        intra_threads: usize,
        segmented_from_tokens: usize,
        device: Option<SegmentDevice>,
    ) -> NtdbResult<Self> {
        let manifest = SegmentsManifest::read(dir)?;
        let ends = manifest
            .segments
            .iter()
            .map(|segment| segment.end_layer)
            .collect::<Vec<_>>();
        if ends.len() != manifest.exit_layers.len() + 1
            || ends[..manifest.exit_layers.len()] != manifest.exit_layers[..]
        {
            return Err(ntdb_error(
                "segments.json: segment ends do not match the exit layers",
            ));
        }
        let segments = manifest
            .segments
            .into_iter()
            .map(|spec| {
                Ok(Segment {
                    session: load_encoder_session(&dir.join(&spec.file), intra_threads, device)?,
                    spec,
                })
            })
            .collect::<NtdbResult<Vec<_>>>()?;
        let monolithic = load_encoder_session(model, intra_threads, device)?;
        let device = match device {
            Some(device) => {
                let spec = manifest.device_graphs.ok_or_else(|| {
                    ntdb_error("segments.json lists no device graphs; re-run segment_onnx.py")
                })?;
                Some(DeviceGraphs {
                    memory: DeviceMemory(device.memory()?),
                    host: DeviceMemory(host_memory()?),
                    pool: load_encoder_session(&dir.join(&spec.pool), intra_threads, Some(device))?,
                    compact: load_encoder_session(
                        &dir.join(&spec.compact),
                        intra_threads,
                        Some(device),
                    )?,
                    compacted: spec.compacted,
                    attention_cells: DEFAULT_DEVICE_ATTENTION_CELLS,
                })
            }
            None => None,
        };
        Ok(Self {
            monolithic,
            logits: manifest.logits,
            segments,
            hidden_size: manifest.hidden_size,
            exit_layers: manifest.exit_layers,
            segmented_from_tokens,
            device,
        })
    }

    /// 1-based encoder layers after which a row may leave.
    pub fn exit_layers(&self) -> &[usize] {
        &self.exit_layers
    }

    pub fn hidden_size(&self) -> usize {
        self.hidden_size
    }

    /// On a device: how many rows x tokens² one run may hold. Larger batches run in parts of
    /// as many rows as fit; a window where not even one row fits is refused before any session
    /// runs. No effect on the host path.
    pub fn set_device_attention_cells(&mut self, cells: usize) {
        if let Some(graphs) = &mut self.device {
            graphs.attention_cells = cells;
        }
    }

    /// Rows of `sequence` tokens one run takes: every row on the host, the device's budget there.
    fn rows_per_run(&self, sequence: usize) -> NtdbResult<usize> {
        match &self.device {
            Some(graphs) => rows_per_run(graphs.attention_cells, sequence),
            None => Ok(usize::MAX),
        }
    }

    /// Logits of every row of the batch from the monolithic session, one vector per row; on a
    /// device in parts that fit its budget.
    pub fn monolithic_logits(&mut self, batch: &TokenBatch) -> NtdbResult<Vec<Vec<f32>>> {
        let TokenBatch { rows, sequence, .. } = *batch;
        if rows == 0 || batch.input_ids.len() != rows * sequence {
            return Err(ntdb_error("token batch shape does not match its rows"));
        }
        let width = self.rows_per_run(sequence)?.saturating_mul(sequence);
        let mut logits = Vec::with_capacity(rows);
        for (input_ids, attention_mask) in batch
            .input_ids
            .chunks(width)
            .zip(batch.attention_mask.chunks(width))
        {
            let part = input_ids.len() / sequence;
            let shape = [part, sequence];
            let outputs = self.monolithic.run(ort::inputs![
                "input_ids" => Tensor::from_array((shape, input_ids.to_vec()))?,
                "attention_mask" => Tensor::from_array((shape, attention_mask.to_vec()))?,
            ])?;
            let (_shape, values) = outputs[self.logits.as_str()].try_extract_tensor::<f32>()?;
            if values.len() % part != 0 {
                return Err(ntdb_error("monolithic logits do not match the batch"));
            }
            logits.extend(values.chunks(values.len() / part).map(<[f32]>::to_vec));
        }
        Ok(logits)
    }

    /// Run the batch. `decided_before` holds, per row, its decision before the encoder (exit 0);
    /// decided rows skip the encoder. Outcomes come back in the order of the input rows.
    ///
    /// Windows of at least `segmented_from_tokens` tokens run the segments with speculative
    /// exits: while the exit head scores the rows after an exit layer on its own thread, the next
    /// segment already runs on all of them; the rows the head decided are then dropped from that
    /// segment's output (their speculative work discarded) before the following segment, and
    /// when the head decides every remaining row it terminates the speculative segment. The
    /// heads stay off the critical path, so a batch where no head fires costs the plain model.
    /// On a device, a batch larger than its budget runs in parts (see
    /// [`Self::set_device_attention_cells`]).
    pub fn run(
        &mut self,
        batch: &TokenBatch,
        decided_before: &[ExitDecision],
        decider: &mut (impl ExitDecider + Send),
    ) -> NtdbResult<Vec<ExitOutcome>> {
        let TokenBatch { rows, sequence, .. } = *batch;
        if batch.input_ids.len() != rows * sequence
            || batch.attention_mask.len() != rows * sequence
            || decided_before.len() != rows
        {
            return Err(ntdb_error("token batch shape does not match its rows"));
        }
        // Every row the encoder runs gets its own outcome below.
        let mut outcomes = decided_before
            .iter()
            .map(|decision| ExitOutcome::Exited {
                layer: 0,
                result: decision.clone().unwrap_or_default(),
            })
            .collect::<Vec<_>>();
        let active = (0..rows)
            .filter(|row| decided_before[*row].is_none())
            .collect::<Vec<_>>();
        if active.is_empty() {
            return Ok(outcomes);
        }
        let per_run = self.rows_per_run(sequence)?;
        for part in active.chunks(per_run) {
            self.run_rows(batch, part.to_vec(), &mut outcomes, decider)?;
        }
        Ok(outcomes)
    }

    /// [`Self::run`] on the rows `active` of the batch, all in one run.
    fn run_rows(
        &mut self,
        batch: &TokenBatch,
        mut active: Vec<usize>,
        outcomes: &mut [ExitOutcome],
        decider: &mut (impl ExitDecider + Send),
    ) -> NtdbResult<()> {
        let sequence = batch.sequence;
        let mut input_ids = gather_rows(&batch.input_ids, sequence, &active);
        let mut attention_mask = gather_rows(&batch.attention_mask, sequence, &active);
        if sequence < self.segmented_from_tokens {
            let logits = self.monolithic_logits(&TokenBatch {
                input_ids,
                attention_mask,
                rows: active.len(),
                sequence,
            })?;
            for (row, logits) in active.into_iter().zip(logits) {
                outcomes[row] = ExitOutcome::Full { logits };
            }
            return Ok(());
        }
        if self.device.is_some() {
            let (ids, mask) = (input_ids, attention_mask);
            return self.run_on_device(ids, mask, sequence, active, outcomes, decider);
        }
        let hidden_size = self.hidden_size;
        let width = sequence * hidden_size;
        let mut sides: Vec<SideTensor> = Vec::new();
        let (first, rest) = self
            .segments
            .split_first_mut()
            .ok_or_else(|| ntdb_error("segments.json lists no segment"))?;
        let mut hidden = first.run(
            &input_ids,
            &attention_mask,
            None,
            &mut sides,
            sequence,
            &RunOptions::new()?,
        )?;
        let mut layer = first.spec.end_layer;
        for segment in rest {
            let count = active.len();
            let options = RunOptions::new()?;
            let (output, decided) = {
                let (_shape, values) = hidden.try_extract_tensor::<f32>()?;
                if values.len() != count * width {
                    return Err(ntdb_error(
                        "segment output does not match the hidden state shape",
                    ));
                }
                if decider.enabled(layer) {
                    let mask = &attention_mask;
                    let rows = &active[..];
                    let decider = &mut *decider;
                    let options = &options;
                    std::thread::scope(|scope| {
                        let head = scope.spawn(move || {
                            let pooled = masked_mean(values, mask, count, sequence, hidden_size);
                            let decided = decider.decide(layer, pooled, rows)?;
                            // Every row is decided: stop the speculative segment.
                            if decided.len() == count && decided.iter().all(Option::is_some) {
                                options.terminate()?;
                            }
                            NtdbResult::Ok(decided)
                        });
                        let output = segment.run(
                            &input_ids,
                            &attention_mask,
                            Some(&hidden),
                            &mut sides,
                            sequence,
                            options,
                        );
                        let decided = head
                            .join()
                            .map_err(|_| ntdb_error("exit head panicked"))??;
                        if decided.len() == count && decided.iter().all(Option::is_some) {
                            return Ok((None, decided));
                        }
                        NtdbResult::Ok((Some(output?), decided))
                    })?
                } else {
                    let output = segment.run(
                        &input_ids,
                        &attention_mask,
                        Some(&hidden),
                        &mut sides,
                        sequence,
                        &options,
                    )?;
                    (Some(output), vec![None; count])
                }
            };
            if decided.len() != count {
                return Err(ntdb_error("exit head returned a wrong number of decisions"));
            }
            let keep = (0..count)
                .filter(|position| decided[*position].is_none())
                .collect::<Vec<_>>();
            for (row, result) in active.iter().zip(decided) {
                if let Some(result) = result {
                    outcomes[*row] = ExitOutcome::Exited { layer, result };
                }
            }
            let Some(output) = output.filter(|_| !keep.is_empty()) else {
                return Ok(());
            };
            hidden = output;
            if keep.len() < count {
                hidden = compact(&hidden, &keep)?;
                input_ids = gather_rows(&input_ids, sequence, &keep);
                attention_mask = gather_rows(&attention_mask, sequence, &keep);
                for side in &mut sides {
                    side.keep_rows(&keep)?;
                }
                active = keep.into_iter().map(|position| active[position]).collect();
            }
            layer = segment.spec.end_layer;
        }
        // `hidden` now holds the logits of the last segment for the rows still active.
        let (_shape, values) = hidden.try_extract_tensor::<f32>()?;
        let classes = values.len() / active.len();
        for (position, row) in active.iter().enumerate() {
            outcomes[*row] = ExitOutcome::Full {
                logits: values[position * classes..(position + 1) * classes].to_vec(),
            };
        }
        Ok(())
    }
}

impl SegmentedEncoder {
    /// The segmented pass of [`Self::run`] on the execution provider: the same speculative exits,
    /// with the hidden state, the token inputs and the prefix tensors bound to device memory.
    /// After an exit segment, `pool.onnx` pools on the device and only the pooled rows go to the
    /// host for the head, which scores them while the next segment runs; the indices of the rows
    /// that stay go back, and `compact.onnx` drops the decided rows on the device;
    /// the last segment's logits are already on the host and are compacted there.
    fn run_on_device(
        &mut self,
        input_ids: Vec<i64>,
        attention_mask: Vec<i64>,
        sequence: usize,
        mut active: Vec<usize>,
        outcomes: &mut [ExitOutcome],
        decider: &mut (impl ExitDecider + Send),
    ) -> NtdbResult<()> {
        let Self {
            segments,
            device,
            hidden_size,
            ..
        } = self;
        let graphs = device
            .as_mut()
            .ok_or_else(|| ntdb_error("the encoder is not on a device"))?;
        let rows = active.len();
        // Token inputs and prefix tensors by name; the last segment's logits go to the host.
        let mut values: Vec<(String, DynValue)> = vec![
            (
                "input_ids".to_string(),
                Tensor::from_array(([rows, sequence], input_ids))?.into_dyn(),
            ),
            (
                "attention_mask".to_string(),
                Tensor::from_array(([rows, sequence], attention_mask))?.into_dyn(),
            ),
        ];
        let last = segments.len().saturating_sub(1);
        let (first, rest) = segments
            .split_first_mut()
            .ok_or_else(|| ntdb_error("segments.json lists no segment"))?;
        let memory = if last == 0 {
            &graphs.host.0
        } else {
            &graphs.memory.0
        };
        let mut hidden = first.run_bound(
            &mut values,
            None,
            memory,
            &graphs.memory.0,
            &RunOptions::new()?,
        )?;
        let mut layer = first.spec.end_layer;
        for (index, segment) in rest.iter_mut().enumerate() {
            let count = active.len();
            let options = RunOptions::new()?;
            let pooled = if decider.enabled(layer) {
                let pooled = graphs.pool(&hidden, &values)?;
                let (_shape, pooled) = pooled.try_extract_tensor::<f32>()?;
                if pooled.len() != count * *hidden_size {
                    return Err(ntdb_error(
                        "pooled hidden state does not match the batch shape",
                    ));
                }
                Some(pooled.to_vec())
            } else {
                None
            };
            let memory = if index + 1 == last {
                &graphs.host.0
            } else {
                &graphs.memory.0
            };
            let (output, decided) = if let Some(pooled) = pooled {
                let decider = &mut *decider;
                let rows = &active[..];
                let options = &options;
                let device_memory = &graphs.memory.0;
                let values = &mut values;
                let hidden = &hidden;
                std::thread::scope(|scope| {
                    let head = scope.spawn(move || {
                        let decided = decider.decide(layer, pooled, rows)?;
                        // Every row is decided: stop the speculative segment.
                        if decided.len() == count && decided.iter().all(Option::is_some) {
                            options.terminate()?;
                        }
                        NtdbResult::Ok(decided)
                    });
                    let output =
                        segment.run_bound(values, Some(hidden), memory, device_memory, options);
                    let decided = head
                        .join()
                        .map_err(|_| ntdb_error("exit head panicked"))??;
                    if decided.len() == count && decided.iter().all(Option::is_some) {
                        return Ok((None, decided));
                    }
                    NtdbResult::Ok((Some(output?), decided))
                })?
            } else {
                let output = segment.run_bound(
                    &mut values,
                    Some(&hidden),
                    memory,
                    &graphs.memory.0,
                    &options,
                )?;
                (Some(output), vec![None; count])
            };
            if decided.len() != count {
                return Err(ntdb_error("exit head returned a wrong number of decisions"));
            }
            let keep = (0..count)
                .filter(|position| decided[*position].is_none())
                .collect::<Vec<_>>();
            for (row, result) in active.iter().zip(decided) {
                if let Some(result) = result {
                    outcomes[*row] = ExitOutcome::Exited { layer, result };
                }
            }
            let Some(output) = output.filter(|_| !keep.is_empty()) else {
                return Ok(());
            };
            hidden = output;
            if keep.len() < count {
                // The last segment's logits are already on the host: compact them there.
                hidden = if index + 1 == last {
                    compact(&hidden, &keep)?
                } else {
                    graphs.compact(&hidden, &mut values, &keep)?
                };
                active = keep.into_iter().map(|position| active[position]).collect();
            }
            layer = segment.spec.end_layer;
        }
        // `hidden` now holds the host logits of the last segment for the rows still active.
        let (_shape, values) = hidden.try_extract_tensor::<f32>()?;
        let classes = values.len() / active.len();
        for (position, row) in active.iter().enumerate() {
            outcomes[*row] = ExitOutcome::Full {
                logits: values[position * classes..(position + 1) * classes].to_vec(),
            };
        }
        Ok(())
    }
}

impl DeviceGraphs {
    /// Masked mean of `hidden` on the device; the pooled rows come back to the host for the
    /// exit head.
    fn pool(&mut self, hidden: &DynValue, values: &[(String, DynValue)]) -> NtdbResult<DynValue> {
        let mut binding = self.pool.create_binding()?;
        binding.bind_input("hidden", hidden)?;
        binding.bind_input("attention_mask", named(values, "attention_mask")?)?;
        binding.bind_output_to_device("pooled", &self.host.0)?;
        let mut outputs = self.pool.run_binding(&binding)?;
        outputs
            .remove("pooled")
            .ok_or_else(|| ntdb_error("pool output is missing"))
    }

    /// Rows `keep` of the hidden state and of every batched tensor in `values`, on the device;
    /// replaces them in `values` and returns the compacted hidden state.
    fn compact(
        &mut self,
        hidden: &DynValue,
        values: &mut [(String, DynValue)],
        keep: &[usize],
    ) -> NtdbResult<DynValue> {
        let keep = Tensor::from_array((
            [keep.len()],
            keep.iter().map(|row| *row as i64).collect::<Vec<_>>(),
        ))?;
        let mut binding = self.compact.create_binding()?;
        binding.bind_input("keep", &keep)?;
        binding.bind_input("hidden", hidden)?;
        binding.bind_output_to_device("hidden.kept", &self.memory.0)?;
        for name in &self.compacted {
            binding.bind_input(name.as_str(), named(values, name)?)?;
            binding.bind_output_to_device(format!("{name}.kept"), &self.memory.0)?;
        }
        let mut outputs = self.compact.run_binding(&binding)?;
        let mut take = |name: &str| {
            outputs
                .remove(format!("{name}.kept"))
                .ok_or_else(|| ntdb_error(format!("compacted {name} is missing")))
        };
        for (name, value) in values.iter_mut() {
            if self.compacted.contains(name) {
                *value = take(name)?;
            }
        }
        take("hidden")
    }
}

/// The value called `name` among the token inputs and prefix tensors.
fn named<'v>(values: &'v [(String, DynValue)], name: &str) -> NtdbResult<&'v DynValue> {
    values
        .iter()
        .find(|(candidate, _)| candidate == name)
        .map(|(_, value)| value)
        .ok_or_else(|| ntdb_error(format!("segment input {name} is missing")))
}

impl Segment {
    /// Runs the segment with IO binding: its inputs are the device values of `values` (token
    /// inputs, prefix tensors) and `hidden`; its main output is bound to `memory`, and the
    /// prefix tensors segment 0 returns are bound to `device` and added to `values`.
    fn run_bound(
        &mut self,
        values: &mut Vec<(String, DynValue)>,
        hidden: Option<&DynValue>,
        memory: &MemoryInfo<'_>,
        device: &MemoryInfo<'_>,
        options: &RunOptions,
    ) -> NtdbResult<DynValue> {
        let mut binding = self.session.create_binding()?;
        for name in self.spec.side_inputs.iter().chain(&self.spec.graph_inputs) {
            binding.bind_input(name.as_str(), named(values, name)?)?;
        }
        if let Some(name) = &self.spec.hidden_input {
            let hidden = hidden.ok_or_else(|| ntdb_error("segment hidden input is missing"))?;
            binding.bind_input(name.as_str(), hidden)?;
        }
        binding.bind_output_to_device(self.spec.output.as_str(), memory)?;
        for side in &self.spec.side_outputs {
            binding.bind_output_to_device(side.name.as_str(), device)?;
        }
        let mut outputs = self.session.run_binding_with_options(&binding, options)?;
        let mut take = |name: &str| {
            outputs
                .remove(name)
                .ok_or_else(|| ntdb_error(format!("segment output {name} is missing")))
        };
        let output = take(&self.spec.output)?;
        for side in &self.spec.side_outputs {
            let value = take(&side.name)?;
            values.retain(|(name, _)| *name != side.name);
            values.push((side.name.clone(), value));
        }
        Ok(output)
    }

    /// Runs the segment and returns its main output; segment 0 also replaces `sides`. The hidden
    /// state and the side tensors go in as the values the previous segment returned, uncopied.
    fn run(
        &mut self,
        input_ids: &[i64],
        attention_mask: &[i64],
        hidden: Option<&DynValue>,
        sides: &mut Vec<SideTensor>,
        sequence: usize,
        options: &RunOptions,
    ) -> NtdbResult<DynValue> {
        let rows = input_ids.len() / sequence;
        let mut inputs = Vec::<(String, SessionInputValue<'_>)>::with_capacity(
            1 + self.spec.side_inputs.len() + self.spec.graph_inputs.len(),
        );
        for name in &self.spec.side_inputs {
            let side = sides
                .iter()
                .find(|side| side.name == *name)
                .ok_or_else(|| ntdb_error(format!("segment side input {name} is missing")))?;
            inputs.push((name.clone(), (&side.value).into()));
        }
        if let Some(name) = &self.spec.hidden_input {
            let hidden = hidden.ok_or_else(|| ntdb_error("segment hidden input is missing"))?;
            inputs.push((name.clone(), hidden.into()));
        }
        for name in &self.spec.graph_inputs {
            let values = match name.as_str() {
                "input_ids" => input_ids,
                "attention_mask" => attention_mask,
                other => return Err(ntdb_error(format!("unknown segment input {other}"))),
            };
            inputs.push((
                name.clone(),
                Tensor::from_array(([rows, sequence], values.to_vec()))?.into(),
            ));
        }
        let mut outputs = self.session.run_with_options(inputs, options)?;
        let mut take = |name: &str| {
            outputs
                .remove(name)
                .ok_or_else(|| ntdb_error(format!("segment output {name} is missing")))
        };
        let output = take(&self.spec.output)?;
        if !self.spec.side_outputs.is_empty() {
            *sides = self
                .spec
                .side_outputs
                .iter()
                .map(|spec| {
                    Ok(SideTensor {
                        name: spec.name.clone(),
                        batched: spec.batched,
                        value: take(&spec.name)?,
                    })
                })
                .collect::<NtdbResult<_>>()?;
        }
        Ok(output)
    }
}

/// Rows `keep` of a row-major matrix with rows of `width` values.
fn gather_rows<T: Copy>(values: &[T], width: usize, keep: &[usize]) -> Vec<T> {
    let mut out = Vec::with_capacity(keep.len() * width);
    for row in keep {
        out.extend_from_slice(&values[row * width..(row + 1) * width]);
    }
    out
}

/// Mean of the hidden states over the tokens the attention mask keeps, one row per text.
fn masked_mean(
    hidden: &[f32],
    attention_mask: &[i64],
    rows: usize,
    sequence: usize,
    hidden_size: usize,
) -> Vec<f32> {
    let mut pooled = vec![0.0_f32; rows * hidden_size];
    for row in 0..rows {
        let target = &mut pooled[row * hidden_size..(row + 1) * hidden_size];
        let mut count = 0_usize;
        for token in 0..sequence {
            if attention_mask[row * sequence + token] == 0 {
                continue;
            }
            count += 1;
            let start = (row * sequence + token) * hidden_size;
            for (sum, value) in target.iter_mut().zip(&hidden[start..start + hidden_size]) {
                *sum += value;
            }
        }
        if count > 0 {
            for value in target.iter_mut() {
                *value /= count as f32;
            }
        }
    }
    pooled
}

#[cfg(test)]
mod tests {
    use ort::value::Tensor;

    use super::{compact, gather_rows, masked_mean, rows_per_run};

    #[test]
    fn a_device_run_takes_the_rows_its_attention_budget_holds() {
        // The batches Wolf small ran on a 23 GB NVIDIA L4 fit; the ones that failed are split.
        let budget = super::DEFAULT_DEVICE_ATTENTION_CELLS;
        assert_eq!(rows_per_run(budget, 512).unwrap(), 128);
        assert_eq!(rows_per_run(budget, 1024).unwrap(), 32);
        assert_eq!(rows_per_run(budget, 2048).unwrap(), 8);
        assert_eq!(rows_per_run(49, 7).unwrap(), 1);
        assert_eq!(rows_per_run(100, 0).unwrap(), 100);
        let error = rows_per_run(48, 7).unwrap_err().to_string();
        assert!(
            error.contains("7 tokens needs 49 attention cells"),
            "{error}"
        );
        assert!(error.contains("set_device_attention_cells"), "{error}");
    }

    #[test]
    fn gather_rows_keeps_the_listed_rows_in_order() {
        let values = [1, 1, 2, 2, 3, 3];
        assert_eq!(gather_rows(&values, 2, &[2, 0]), vec![3, 3, 1, 1]);
        assert!(gather_rows(&values, 2, &[]).is_empty());
    }

    #[test]
    fn compact_keeps_the_listed_rows_of_f32_and_bool_tensors() {
        let floats = Tensor::from_array(([3_usize, 1, 2], vec![1.0_f32, 1.5, 2.0, 2.5, 3.0, 3.5]))
            .unwrap()
            .into_dyn();
        let kept = compact(&floats, &[2, 0]).unwrap();
        let (shape, values) = kept.try_extract_tensor::<f32>().unwrap();
        assert_eq!(&shape[..], &[2, 1, 2]);
        assert_eq!(values, &[3.0, 3.5, 1.0, 1.5]);

        let flags = Tensor::from_array(([2_usize, 2], vec![true, false, false, true]))
            .unwrap()
            .into_dyn();
        let kept = compact(&flags, &[1]).unwrap();
        let (shape, values) = kept.try_extract_tensor::<bool>().unwrap();
        assert_eq!(&shape[..], &[1, 2]);
        assert_eq!(values, &[false, true]);
    }

    #[test]
    fn masked_mean_ignores_padding() {
        // Two rows, three tokens, width two; the second row pads its last token.
        let hidden = [
            1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 1.0, 1.0, 3.0, 3.0, 100.0, 100.0,
        ];
        let mask = [1, 1, 1, 1, 1, 0];
        assert_eq!(
            masked_mean(&hidden, &mask, 2, 3, 2),
            vec![3.0, 4.0, 2.0, 2.0]
        );
    }
}
