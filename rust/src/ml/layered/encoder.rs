// SPDX-License-Identifier: AGPL-3.0-only
//! Early exits inside one L3 encoder pass on ONNX Runtime.
//!
//! [`SegmentedEncoder`] cuts the L3 model's ONNX file at the exit layers when it loads
//! ([`crate::ml::layered::cut`]; exit 0 is the token embedding lookup, before the encoder) and runs
//! the segments in order: after each exit layer it pools the hidden state (masked mean over the
//! tokens) and lets the exit head score it (on the host on its own thread while the next segment
//! already runs); rows the head decided leave the batch before the segment after that, which
//! continues from the same hidden state, and keep the result their exit head gave. The exit head
//! of a layered-exit package ([`LayeredExitDecider`]) runs that package's heads and Benefit/Harm
//! promoter at each exit. The first segment that runs encoder layers also returns the tensors every
//! layer shares (attention masks, rotary tables); the later segments take them as inputs,
//! row-compacted with the batch, instead of recomputing them.
//!
//! On an ONNX Runtime execution provider ([`SegmentDevice`]: CUDA, TensorRT, ROCm, DirectML,
//! CoreML, or the CPU) the same passes run with IO binding: the hidden state, the shared tensors and the
//! token inputs stay in the provider's memory between the segments, the pooling and the row
//! compaction run there as well, and only the pooled rows for the exit head, the kept row
//! indices and the final logits cross to and from the host. The exit head stays on the host and
//! decides before the next segment runs (no speculative segment on a device). CUDA runs the fp32
//! matrix products in TF32, as Ark Core's own Wolf session does. On TensorRT each segment is one
//! engine for batches of up to the rows of one full window's attention budget (8 rows of 2048
//! tokens by default), built for the shapes the probe batches at load show and cached next to
//! the model; pooling and compaction run on CUDA. A batch
//! larger than the device's attention budget ([`DEFAULT_DEVICE_ATTENTION_CELLS`]) runs in parts,
//! and a window too long for one row is refused before any session runs.
use std::{
    collections::BTreeSet,
    ffi::CStr,
    path::Path,
    sync::{Arc, Mutex, OnceLock, PoisonError},
};

use ort::{
    environment::Environment,
    ep::ExecutionProviderDispatch,
    memory::{AllocationDevice, Allocator, AllocatorType, MemoryInfo, MemoryType},
    session::{builder::SessionBuilder, RunOptions, Session, SessionInputValue},
    value::{DynTensor, DynValue, Tensor},
    AsPointer,
};
use patronus_ark_core::onnx::{ProfileDim, TensorRtModel, TensorRtProfile};
use patronus_ark_core::{OnnxRuntimeOptions, ScanControl};

use super::cut::{kept_name, ATTENTION_MASK, HIDDEN, INPUT_IDS, KEEP, POOLED};
use super::manifest::ModelShape;
use super::promoter::{ChunkHistory, LayeredExitModels};
use crate::ml::ntdb_executor::{ntdb_error, NtdbResult};

/// How a segment connects to the others (see [`crate::ml::layered::cut::SegmentGraph`]).
struct SegmentSpec {
    end_layer: usize,
    hidden_input: Option<String>,
    side_inputs: Vec<String>,
    graph_inputs: Vec<String>,
    output: String,
    side_outputs: Vec<SideOutput>,
}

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

/// Rows `keep` of a batched host tensor of any element type as a new tensor: the rows are
/// copied byte for byte, as the device path's Gather does.
fn compact(value: &DynValue, keep: &[usize]) -> NtdbResult<DynValue> {
    let (Some(element), Some(shape)) = (value.dtype().tensor_type(), value.dtype().tensor_shape())
    else {
        return Err(ntdb_error("a batched segment value is not a tensor"));
    };
    let rows = shape.first().map_or(0, |rows| *rows as usize);
    let (kept, width) = kept_shape(shape, keep.len());
    // Whole bytes per element: no string or 4-bit tensors, whose rows have no byte layout.
    let row_bytes = match (element.byte_size(1), element.byte_size(width)) {
        (Some(1..), Some(bytes)) => bytes,
        _ => {
            return Err(ntdb_error(format!(
                "cannot compact the rows of a {element:?} tensor"
            )))
        }
    };
    if !value.memory_info().is_cpu_accessible() {
        return Err(ntdb_error(
            "host compaction of a tensor outside host memory",
        ));
    }
    if keep.iter().any(|row| *row >= rows) {
        return Err(ntdb_error("a kept row lies outside the batch"));
    }
    let mut out = DynTensor::new(&Allocator::default(), element, kept)?;
    if row_bytes > 0 && !keep.is_empty() {
        // SAFETY: both tensors are in host memory (checked above for `value`; `out` comes from
        // the default CPU allocator) with whole-byte elements, so `value` holds `rows` rows of
        // `row_bytes` bytes and `out` `keep.len()` of them; every kept row is below `rows`.
        let (source, target) = unsafe {
            (
                std::slice::from_raw_parts(value.data_ptr().cast::<u8>(), rows * row_bytes),
                std::slice::from_raw_parts_mut(
                    out.data_ptr_mut().cast::<u8>(),
                    keep.len() * row_bytes,
                ),
            )
        };
        for (target, row) in target.chunks_exact_mut(row_bytes).zip(keep) {
            target.copy_from_slice(&source[row * row_bytes..(row + 1) * row_bytes]);
        }
    }
    Ok(out.into_dyn())
}

/// The number of values of a tensor, from its shape.
fn elements(value: &DynValue) -> usize {
    value
        .dtype()
        .tensor_shape()
        .map_or(0, |shape| shape.iter().map(|dim| *dim as usize).product())
}

/// Run options for one segment run that `control` terminates when the request is cancelled or
/// times out, and the registration that does so while it lives.
fn abortable(
    control: &ScanControl,
) -> NtdbResult<(Arc<RunOptions>, patronus_ark_core::AbortRegistration)> {
    let options = Arc::new(RunOptions::new()?);
    let terminate = Arc::clone(&options);
    let registration = control.register_abort(move || {
        let _ = terminate.terminate();
    })?;
    Ok((options, registration))
}

/// The `[benign, injection]` logits of one row of the L3 model's output: two logits, or one
/// injection logit against an implicit zero (a scalar export, as Ark Core reads it).
pub fn row_logits(logits: &[f32]) -> NtdbResult<[f32; 2]> {
    match logits {
        [benign, injection] => Ok([*benign, *injection]),
        [injection] => Ok([0.0, *injection]),
        _ => Err(ntdb_error("the L3 model gives one or two logits per row")),
    }
}

/// The values of an f32 tensor, or of an f16 one (fp16 exports) widened to f32.
fn float_values(value: &DynValue) -> NtdbResult<std::borrow::Cow<'_, [f32]>> {
    if let Ok((_shape, values)) = value.try_extract_tensor::<f32>() {
        return Ok(std::borrow::Cow::Borrowed(values));
    }
    let (_shape, values) = value.try_extract_tensor::<half::f16>()?;
    Ok(values.iter().map(|value| value.to_f32()).collect())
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
/// Every exit of the package must be an exit layer of the encoder; the first, at layer 0 (see
/// [`super::manifest::LayeredExitManifest::validate`]), reads the masked mean of the model's
/// token embeddings. Exit 0 is Ark's L2 ([`super::engine::LayeredExit0`]), which answered
/// before: the rows here are the ones it let go on, so at exit 0 the heads only give each row
/// its history there, and no row leaves.
pub struct LayeredExitDecider<'a> {
    models: &'a mut LayeredExitModels,
    /// `(layer, exit index)` of the package's exits.
    exits: Vec<(usize, usize)>,
    histories: Vec<ChunkHistory>,
    operating_point: String,
    hidden_size: usize,
    /// Set when the rows come with their first exit's decision ([`Self::start_after_first_exit`]):
    /// that exit is neither pooled nor scored again.
    after_first_exit: bool,
}

impl<'a> LayeredExitDecider<'a> {
    /// The decider for a batch of `rows` rows of width `hidden_size`, run on an encoder with
    /// these exit layers ([`SegmentedEncoder::exit_layers`]).
    pub fn new(
        models: &'a mut LayeredExitModels,
        encoder_exit_layers: &[usize],
        hidden_size: usize,
        rows: usize,
        operating_point: &str,
    ) -> NtdbResult<Self> {
        let exits: Vec<(usize, usize)> = models
            .exit_layers()
            .enumerate()
            .map(|(index, layer)| (layer, index))
            .collect();
        if let Some((layer, _)) = exits
            .iter()
            .find(|(layer, _)| !encoder_exit_layers.contains(layer))
        {
            return Err(ntdb_error(format!(
                "the package exits after layer {layer}, the encoder's segments do not"
            )));
        }
        Ok(Self {
            models,
            exits,
            histories: vec![ChunkHistory::default(); rows],
            operating_point: operating_point.to_string(),
            hidden_size,
            after_first_exit: false,
        })
    }

    /// Start every row after the package's first exit (exit 0, Ark's L2), with the decision
    /// it took there (`decisions`, one per row): the first exit is disabled, and the later
    /// promoters read these decisions as the rows' history.
    pub fn start_after_first_exit(&mut self, decisions: &[usize]) -> NtdbResult<()> {
        if decisions.len() != self.histories.len() {
            return Err(ntdb_error(format!(
                "{} first-exit decisions for {} rows",
                decisions.len(),
                self.histories.len()
            )));
        }
        self.histories = decisions
            .iter()
            .map(|decision| ChunkHistory::after_first_exit(*decision))
            .collect();
        self.after_first_exit = true;
        Ok(())
    }

    fn exit(&self, layer: usize) -> Option<usize> {
        self.exits
            .iter()
            .find(|(exit, _)| *exit == layer)
            .map(|(_, index)| *index)
            .filter(|index| !(self.after_first_exit && *index == 0))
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
        Ok(readouts
            .into_iter()
            .map(|readout| (layer != 0 && readout.exits).then(|| readout.result()))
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

/// A standalone ONNX Runtime CPU session of the model at `path` with its own arena: the
/// reference the tests check the segments against.
#[cfg(feature = "test-util")]
pub fn load_session(path: &Path, intra_threads: usize) -> NtdbResult<Session> {
    let builder = patronus_ark_core::onnx::session_builder(OnnxRuntimeOptions {
        intra_threads: Some(intra_threads),
        inter_threads: Some(1),
        spinning: None,
    })?;
    crate::ml::onnx::commit_session(builder, path)
        .map_err(|error| ntdb_error(format!("failed to load {}: {error}", path.display())))
}

/// The encoder's sessions allocate from one CPU arena registered on the environment instead of
/// an arena of their own: they run one after another, so the arena holds the peak of one run
/// instead of one peak per session. They plan no memory pattern: the segments run on a batch
/// that shrinks after every exit (a plan per batch shape), and the pattern's one large block per
/// run would fragment the shared arena (2048 tokens x 8 rows: over 6 GB peak resident memory
/// with it, 4.7 GB without).
/// A session of the encoder on the in-memory graph `model`, whose external weights lie in `dir`
/// (ONNX Runtime memory-maps them, one copy for every graph cut from the same model). On the
/// host it shares the CPU arena (see [`register_shared_cpu_arena`]); on an execution provider it
/// registers that provider (failing when it is unavailable), or TensorRT as `tensorrt` says,
/// and, like the shared host sessions, plans no memory pattern. Threads follow `options`, as for
/// Ark Core's own Wolf session: each session gets its own thread pool of
/// `options.intra_threads` threads. (On the process's global ONNX Runtime pool, which Ark sets up
/// before the first session, a segment would ignore `options` and use every core, while Wolf
/// alone runs on its configured threads.)
fn load_encoder_session(
    model: &[u8],
    dir: &Path,
    options: OnnxRuntimeOptions,
    device: Option<SegmentDevice>,
    tensorrt: Option<&TensorRtModel>,
) -> NtdbResult<Session> {
    let error = |error: String| ntdb_error(format!("failed to configure ORT session: {error}"));
    let mut builder = patronus_ark_core::onnx::session_builder(options)
        .map_err(|e| error(e.to_string()))?
        .with_independent_thread_pool()
        .map_err(|e| error(e.to_string()))?
        .with_memory_pattern(false)
        .map_err(|e| error(e.to_string()))?;
    builder = match (device, tensorrt) {
        (_, Some(model)) => register_tensorrt(builder, dir, model)?,
        (Some(device), None) => device.register(builder)?,
        (None, None) => {
            register_shared_cpu_arena()?;
            builder
                .with_env_allocators()
                .map_err(|e| error(e.to_string()))?
        }
    };
    crate::ml::layered::cut::commit(builder, model, dir)
        .map_err(|error| ntdb_error(format!("failed to load a segment of the L3 model: {error}")))
}

/// The ONNX Runtime execution provider [`SegmentedEncoder::load`] runs the segments on. A GPU provider
/// needs its feature (`onnx-cuda`, `onnx-tensorrt`, `onnx-rocm`, `onnx-directml`,
/// `onnx-coreml`); `Cpu` runs the same IO-bound path on the CPU provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentDevice {
    Cpu,
    Cuda,
    /// TensorRT engines for windows of up to `max_tokens` tokens, on CUDA memory.
    TensorRt {
        max_tokens: usize,
    },
    Rocm,
    DirectMl,
    CoreMl,
}

/// The window [`SegmentDevice::parse`] gives TensorRT: Wolf's 2048 tokens.
const PARSED_TENSORRT_TOKENS: usize = 2048;

impl SegmentDevice {
    pub const ALL: [SegmentDevice; 6] = [
        SegmentDevice::Cpu,
        SegmentDevice::Cuda,
        SegmentDevice::TensorRt {
            max_tokens: PARSED_TENSORRT_TOKENS,
        },
        SegmentDevice::Rocm,
        SegmentDevice::DirectMl,
        SegmentDevice::CoreMl,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Cuda => "cuda",
            Self::TensorRt { .. } => "tensorrt",
            Self::Rocm => "rocm",
            Self::DirectMl => "directml",
            Self::CoreMl => "coreml",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|device| device.as_str() == name)
    }

    /// The device of an encoder next to an L3 model on the ONNX Runtime provider `provider` (the
    /// name Ark Core reports) whose longest window has `window_tokens` tokens; `None` on the CPU
    /// or another provider.
    pub fn for_provider(provider: &str, window_tokens: usize) -> Option<Self> {
        match provider {
            "tensorrt" => Some(Self::TensorRt {
                max_tokens: window_tokens,
            }),
            "cpu" => None,
            other => Self::parse(other),
        }
    }

    /// Memory the hidden state, the prefix tensors and the compacted rows live in between runs.
    /// ONNX Runtime has no CoreML device allocator; CoreML keeps them in CPU memory.
    fn memory(self) -> NtdbResult<MemoryInfo<'static>> {
        let device = match self {
            Self::Cuda | Self::TensorRt { .. } => AllocationDevice::CUDA,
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
            // TF32 on, as for Ark Core's own Wolf session: the segments compute what Wolf alone
            // computes, and TF32 off costs about 15 % per window.
            #[cfg(feature = "onnx-cuda")]
            Self::Cuda => Some(ort::ep::CUDA::default().with_tf32(true).build()),
            // The pooling and compaction graphs, and the segments until the probe has run.
            #[cfg(feature = "onnx-tensorrt")]
            Self::TensorRt { .. } => Some(ort::ep::CUDA::default().with_tf32(true).build()),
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

/// `builder` on TensorRT for `model` (see [`TensorRtModel`]), its engines cached in `dir`.
#[cfg(feature = "onnx-tensorrt")]
fn register_tensorrt(
    builder: SessionBuilder,
    dir: &Path,
    model: &TensorRtModel,
) -> NtdbResult<SessionBuilder> {
    builder
        .with_execution_providers(patronus_ark_core::onnx::tensorrt_providers(
            Some(dir),
            model,
        ))
        .map_err(|error| {
            ntdb_error(format!(
                "execution provider tensorrt is unavailable: {error}"
            ))
        })
}

#[cfg(not(feature = "onnx-tensorrt"))]
fn register_tensorrt(
    _builder: SessionBuilder,
    _dir: &Path,
    _model: &TensorRtModel,
) -> NtdbResult<SessionBuilder> {
    Err(ntdb_error(
        "execution provider tensorrt is not compiled in (feature onnx-tensorrt)",
    ))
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
    /// Row compaction graphs, the one for every shared tensor first. With an exit at layer 0
    /// the shared tensors do not exist yet when that exit decides, so a second graph compacts
    /// only the token inputs there.
    compactors: Vec<Compactor>,
    /// Rows x tokens² one run may hold (see [`DEFAULT_DEVICE_ATTENTION_CELLS`]).
    attention_cells: usize,
    /// Rows one run may hold whatever the window: the largest batch of the TensorRT engines.
    max_rows: usize,
}

/// One row compaction graph and the tensors it compacts besides the hidden state.
struct Compactor {
    session: Session,
    names: Vec<String>,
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

/// The first segment of an L3 encoder on its own, on the host: the token embeddings that exit 0
/// reads. Ark's L2 runs exit 0 with it on the CPU, without the encoder of the L3 worker. A copy
/// shares the session: an encoder on the host loaded with it ([`SegmentedEncoder::load`]) runs
/// its first segment on it, so the embedding table is in memory once.
#[derive(Clone)]
pub struct TokenEmbeddings {
    segment: Arc<Mutex<Segment>>,
    hidden_size: usize,
    /// The encoder layers of the model the embeddings are cut from.
    layers: usize,
}

impl TokenEmbeddings {
    /// Cut the ONNX model at `model` after layer 0 and load the first segment with the ONNX
    /// Runtime `options`.
    pub fn load(model: &Path, options: OnnxRuntimeOptions) -> NtdbResult<Self> {
        let bytes = crate::ml::layered::cut::model_bytes(model)
            .map_err(|error| ntdb_error(format!("failed to read {}: {error}", model.display())))?;
        let cut_error = |error: String| {
            ntdb_error(format!(
                "failed to cut the token embeddings from {}: {error}",
                model.display()
            ))
        };
        let cut = crate::ml::layered::cut::cut(&bytes, &[0]).map_err(cut_error)?;
        let graph = cut
            .segments()
            .next()
            .ok_or_else(|| ntdb_error("the model has no token embeddings"))?
            .map_err(cut_error)?;
        let dir = model.parent().unwrap_or(Path::new("."));
        let mut segment = Segment::load(graph, dir, options, None)?;
        let hidden_size = probe(&mut segment, &mut [])?.hidden_size;
        Ok(Self {
            segment: Arc::new(Mutex::new(segment)),
            hidden_size,
            layers: cut.layers(),
        })
    }

    pub fn hidden_size(&self) -> usize {
        self.hidden_size
    }

    /// The shape of the model the embeddings are cut from.
    pub fn shape(&self) -> ModelShape {
        ModelShape {
            layers: self.layers,
            hidden_size: self.hidden_size,
        }
    }

    /// The masked mean of the token embeddings of every row of `batch`, `hidden_size` values
    /// per row, as the encoder pools them for exit 0; a cancelled or timed-out `control` stops
    /// the run.
    pub fn pooled(&mut self, batch: &TokenBatch, control: &ScanControl) -> NtdbResult<Vec<f32>> {
        let TokenBatch { rows, sequence, .. } = *batch;
        if rows == 0
            || batch.input_ids.len() != rows * sequence
            || batch.attention_mask.len() != rows * sequence
        {
            return Err(ntdb_error("token batch shape does not match its rows"));
        }
        let (options, _abort) = abortable(control)?;
        // A session is left as it was by a panic in a run: the next run takes it over.
        let output = self
            .segment
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .run(
                &batch.input_ids,
                &batch.attention_mask,
                None,
                &mut Vec::new(),
                sequence,
                &options,
            );
        control.check()?;
        let hidden = output?;
        masked_mean(
            hidden_values(&hidden)?,
            &batch.attention_mask,
            rows,
            sequence,
            self.hidden_size,
        )
    }
}

/// One L3 encoder as segment graphs cut from its model file at the exit layers (see
/// [`crate::ml::layered::cut`]). The segments run in order with early exits; without an exit that
/// decides, they give the model's own logits.
pub struct SegmentedEncoder {
    /// The first segment, the token embeddings; on the host it may be shared with Ark's L2
    /// ([`TokenEmbeddings`]).
    first: Arc<Mutex<Segment>>,
    /// The segments after the first.
    segments: Vec<Segment>,
    hidden_size: usize,
    exit_layers: Vec<usize>,
    /// Set when the encoder runs on an execution provider with IO binding.
    device: Option<DeviceGraphs>,
}

/// Token ids of the probe batches [`SegmentedEncoder::load`] runs to tell which shared tensors
/// have the batch as first dimension.
const PROBE_TOKENS: usize = 4;

impl SegmentedEncoder {
    /// Cut the ONNX model at `model` after each of `exit_layers` (0: the token embeddings,
    /// before the encoder) and load the segments with the ONNX Runtime `options`, on the
    /// execution provider `device` (with IO binding, see the module docs) or on the host when
    /// `None`. The segments share the model's external weights file when asset preparation wrote
    /// one, so the weights are in memory once. On the host the first segment is `embeddings`
    /// when given (cut from the same model file), so the embedding table is in memory once also
    /// with the weights inside the model file.
    pub fn load(
        model: &Path,
        exit_layers: &[usize],
        options: OnnxRuntimeOptions,
        device: Option<SegmentDevice>,
        embeddings: Option<&TokenEmbeddings>,
    ) -> NtdbResult<Self> {
        let bytes = crate::ml::layered::cut::model_bytes(model)
            .map_err(|error| ntdb_error(format!("failed to read {}: {error}", model.display())))?;
        let cut_error = |error: String| {
            ntdb_error(format!(
                "failed to cut {} at its exit layers: {error}",
                model.display()
            ))
        };
        let cut = crate::ml::layered::cut::cut(&bytes, exit_layers).map_err(cut_error)?;
        let dir = model.parent().unwrap_or(Path::new("."));
        let shared = embeddings
            .filter(|_| device.is_none())
            .map(|embeddings| Arc::clone(&embeddings.segment));
        let mut first = None;
        let mut segments = Vec::new();
        // One segment graph at a time: each is cut, loaded and dropped before the next.
        for graph in cut.segments() {
            let graph = graph.map_err(cut_error)?;
            if first.is_none() {
                first = Some(match &shared {
                    Some(segment) => Arc::clone(segment),
                    None => Arc::new(Mutex::new(Segment::load(graph, dir, options, device)?)),
                });
            } else {
                segments.push(Segment::load(graph, dir, options, device)?);
            }
        }
        let first = first.ok_or_else(|| ntdb_error("the encoder has no segment"))?;
        let probe = probe(
            &mut first.lock().unwrap_or_else(PoisonError::into_inner),
            &mut segments,
        )?;
        for segment in &mut segments {
            for side in &mut segment.spec.side_outputs {
                side.batched = probe.batched.contains(&side.name);
            }
        }
        // On TensorRT the segments ran on CUDA for the probe; now each becomes one engine for
        // the shapes the probe showed.
        let max_rows = match device {
            Some(SegmentDevice::TensorRt { max_tokens }) => {
                let max_rows = rows_per_run(DEFAULT_DEVICE_ATTENTION_CELLS, max_tokens)?;
                let hidden = vec![
                    ProfileDim::Rows,
                    ProfileDim::Tokens,
                    ProfileDim::Fixed(probe.hidden_size),
                ];
                let first_output = first
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .spec
                    .output
                    .clone();
                let shapes: Vec<(String, Vec<ProfileDim>)> = probe
                    .side_dims
                    .iter()
                    .filter_map(|(name, dims)| Some((name.clone(), dims.clone()?)))
                    .chain(
                        std::iter::once(first_output)
                            .chain(segments.iter().map(|segment| segment.spec.output.clone()))
                            .map(|name| (name, hidden.clone())),
                    )
                    .collect();
                for (index, graph) in cut.shaped_segments(&shapes).enumerate() {
                    let graph = graph.map_err(cut_error)?;
                    let model = TensorRtModel {
                        profile: Some(segment_profile(&graph, &probe, max_rows, max_tokens)?),
                        fp16: cut.half_precision(),
                        cache_prefix: Some(format!("segment_{index}")),
                    };
                    let session =
                        load_encoder_session(&graph.model, dir, options, device, Some(&model))?;
                    match index.checked_sub(1) {
                        None => {
                            first.lock().unwrap_or_else(PoisonError::into_inner).session = session
                        }
                        Some(rest) => segments[rest].session = session,
                    }
                }
                max_rows
            }
            _ => usize::MAX,
        };
        let (batched, hidden_size) = (probe.batched, probe.hidden_size);
        let device = match device {
            Some(device) => {
                let mut sets = vec![batched];
                if exit_layers.first() == Some(&0) {
                    sets.push(BTreeSet::new());
                }
                let compactors = sets
                    .iter()
                    .map(|set| {
                        let (graph, names) = cut.compact(set);
                        Ok(Compactor {
                            session: load_encoder_session(
                                &graph,
                                dir,
                                options,
                                Some(device),
                                None,
                            )?,
                            names,
                        })
                    })
                    .collect::<NtdbResult<Vec<_>>>()?;
                Some(DeviceGraphs {
                    memory: DeviceMemory(device.memory()?),
                    host: DeviceMemory(host_memory()?),
                    pool: load_encoder_session(&cut.pool, dir, options, Some(device), None)?,
                    compactors,
                    attention_cells: DEFAULT_DEVICE_ATTENTION_CELLS,
                    max_rows,
                })
            }
            None => None,
        };
        Ok(Self {
            first,
            segments,
            hidden_size,
            exit_layers: exit_layers.to_vec(),
            device,
        })
    }

    /// The tensors the first encoder segment shares with the later ones that have the batch as
    /// their first dimension, as the probe batches at load showed.
    pub fn batched_side_tensors(&self) -> BTreeSet<String> {
        self.segments
            .iter()
            .flat_map(|segment| &segment.spec.side_outputs)
            .filter(|side| side.batched)
            .map(|side| side.name.clone())
            .collect()
    }

    /// 1-based encoder layers after which a row may leave.
    pub fn exit_layers(&self) -> &[usize] {
        &self.exit_layers
    }

    pub fn hidden_size(&self) -> usize {
        self.hidden_size
    }

    /// The encoder layers of the model, which a row that runs every segment goes through.
    pub fn layers(&self) -> usize {
        match self.segments.last() {
            Some(segment) => segment.spec.end_layer,
            None => {
                self.first
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .spec
                    .end_layer
            }
        }
    }

    /// The shape of the model the encoder is cut from.
    pub fn shape(&self) -> ModelShape {
        ModelShape {
            layers: self.layers(),
            hidden_size: self.hidden_size,
        }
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
            Some(graphs) => {
                Ok(rows_per_run(graphs.attention_cells, sequence)?.min(graphs.max_rows))
            }
            None => Ok(usize::MAX),
        }
    }

    /// The model's logits for every row of the batch, one vector per row: the segments run in
    /// order without an exit, and stop when `control` is cancelled or times out.
    pub fn logits(
        &mut self,
        batch: &TokenBatch,
        control: &ScanControl,
    ) -> NtdbResult<Vec<Vec<f32>>> {
        struct NoExit;
        impl ExitDecider for NoExit {
            fn enabled(&self, _layer: usize) -> bool {
                false
            }
            fn decide(
                &mut self,
                _: usize,
                _: Vec<f32>,
                _: &[usize],
            ) -> NtdbResult<Vec<ExitDecision>> {
                Err(ntdb_error("no exit decides here"))
            }
        }
        self.run(batch, &mut NoExit, control)?
            .into_iter()
            .map(|outcome| match outcome {
                ExitOutcome::Full { logits } => Ok(logits),
                ExitOutcome::Exited { .. } => Err(ntdb_error("a row exited without an exit")),
            })
            .collect()
    }

    /// Run the batch; outcomes come back in the order of the input rows.
    ///
    /// On the host the exits are speculative, per window: each row (one window of the text) runs
    /// on its own, and while the exit head scores it after an exit layer on its own thread, the
    /// next segment already runs on it; when the head decides the row, it terminates that
    /// speculative segment. A row that exits thus stops its own work at once, whatever the other
    /// windows of the text do. (Run as one batch, a segment could only stop when every row
    /// exited, and a window exiting next to one that stays saved nothing at that exit.) Without
    /// an enabled exit the rows run as one batch. On a device the head decides first and the
    /// next segment runs on the rows that stay, and a batch larger than its budget runs in parts
    /// (see [`Self::set_device_attention_cells`]).
    ///
    /// When `control` is cancelled or times out, the segment that runs is terminated and the run
    /// returns `control`'s error; `control` is checked after every segment.
    pub fn run(
        &mut self,
        batch: &TokenBatch,
        decider: &mut (impl ExitDecider + Send),
        control: &ScanControl,
    ) -> NtdbResult<Vec<ExitOutcome>> {
        let TokenBatch { rows, sequence, .. } = *batch;
        if rows == 0
            || batch.input_ids.len() != rows * sequence
            || batch.attention_mask.len() != rows * sequence
        {
            return Err(ntdb_error("token batch shape does not match its rows"));
        }
        // Every row gets its own outcome below.
        let mut outcomes = vec![ExitOutcome::Full { logits: Vec::new() }; rows];
        let active = (0..rows).collect::<Vec<_>>();
        let speculative =
            self.device.is_none() && self.exit_layers.iter().any(|layer| decider.enabled(*layer));
        let per_run = if speculative {
            1
        } else {
            self.rows_per_run(sequence)?
        };
        for part in active.chunks(per_run) {
            self.run_rows(batch, part.to_vec(), &mut outcomes, decider, control)?;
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
        control: &ScanControl,
    ) -> NtdbResult<()> {
        let sequence = batch.sequence;
        let mut input_ids = gather_rows(&batch.input_ids, sequence, &active);
        let mut attention_mask = gather_rows(&batch.attention_mask, sequence, &active);
        if self.device.is_some() {
            let (ids, mask) = (input_ids, attention_mask);
            return self.run_on_device(ids, mask, sequence, active, outcomes, decider, control);
        }
        let hidden_size = self.hidden_size;
        let width = sequence * hidden_size;
        let mut sides: Vec<SideTensor> = Vec::new();
        let (mut hidden, mut layer) = {
            let (options, _abort) = abortable(control)?;
            // Locked for this run only: Ark's L2 may share the segment.
            let mut first = self.first.lock().unwrap_or_else(PoisonError::into_inner);
            let output = first.run(
                &input_ids,
                &attention_mask,
                None,
                &mut sides,
                sequence,
                &options,
            );
            control.check()?;
            (output?, first.spec.end_layer)
        };
        for segment in &mut self.segments {
            let count = active.len();
            if elements(&hidden) != count * width {
                return Err(ntdb_error(
                    "segment output does not match the hidden state shape",
                ));
            }
            let (options, _abort) = abortable(control)?;
            // The segment's output (`None` when the exit head decided every row) and the
            // decisions at this exit.
            let (output, decided) = if decider.enabled(layer) {
                // fp16 hidden states are widened only token by token, where the exit pools them.
                let values = hidden_values(&hidden)?;
                let mask = &attention_mask;
                let rows = &active[..];
                let decider = &mut *decider;
                let options = &*options;
                std::thread::scope(|scope| {
                    let head = scope.spawn(move || {
                        let pooled = masked_mean(values, mask, count, sequence, hidden_size)?;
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
                    NtdbResult::Ok((Some(output), decided))
                })?
            } else {
                let output = segment.run(
                    &input_ids,
                    &attention_mask,
                    Some(&hidden),
                    &mut sides,
                    sequence,
                    &options,
                );
                (Some(output), vec![None; count])
            };
            control.check()?;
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
            hidden = output?;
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
        full_outcomes(&hidden, &active, outcomes)
    }
}

/// The logits of the last segment, `logits`, as the outcomes of the rows `active`.
fn full_outcomes(
    logits: &DynValue,
    active: &[usize],
    outcomes: &mut [ExitOutcome],
) -> NtdbResult<()> {
    let values = float_values(logits)?;
    let classes = values.len() / active.len().max(1);
    for (position, row) in active.iter().enumerate() {
        outcomes[*row] = ExitOutcome::Full {
            logits: values[position * classes..(position + 1) * classes].to_vec(),
        };
    }
    Ok(())
}

/// The encoder in Wolf's runner (`WolfRunner::with_encoder`): Wolf-only requests run the
/// segments without an exit, so Wolf is in memory once, as segments.
impl patronus_ark_core::wolf::WolfEncoder for SegmentedEncoder {
    fn logits(
        &mut self,
        input_ids: Vec<i64>,
        attention_mask: Vec<i64>,
        rows: usize,
        sequence: usize,
        control: &ScanControl,
    ) -> Result<Vec<[f32; 2]>, String> {
        let batch = TokenBatch {
            input_ids,
            attention_mask,
            rows,
            sequence,
        };
        SegmentedEncoder::logits(self, &batch, control)
            .and_then(|rows| rows.iter().map(|logits| row_logits(logits)).collect())
            .map_err(|error| error.to_string())
    }
}

impl SegmentedEncoder {
    /// The segmented pass of [`Self::run`] on the execution provider, with the hidden state, the
    /// token inputs and the prefix tensors bound to device memory. After an exit segment,
    /// `pool.onnx` pools on the device and only the pooled rows go to the host for the head; the
    /// indices of the rows that stay go back, `compact.onnx` drops the decided rows on the
    /// device, and only then does the next segment run, on the rows that stay. No segment runs
    /// speculatively here: measured on an NVIDIA L4, deciding first was as fast or faster.
    #[allow(clippy::too_many_arguments)]
    fn run_on_device(
        &mut self,
        input_ids: Vec<i64>,
        attention_mask: Vec<i64>,
        sequence: usize,
        mut active: Vec<usize>,
        outcomes: &mut [ExitOutcome],
        decider: &mut impl ExitDecider,
        control: &ScanControl,
    ) -> NtdbResult<()> {
        let Self {
            first,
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
                INPUT_IDS.to_string(),
                Tensor::from_array(([rows, sequence], input_ids))?.into_dyn(),
            ),
            (
                ATTENTION_MASK.to_string(),
                Tensor::from_array(([rows, sequence], attention_mask))?.into_dyn(),
            ),
        ];
        // The segments after the first; the last one's logits go to the host.
        let last = segments.len();
        let memory = if last == 0 {
            &graphs.host.0
        } else {
            &graphs.memory.0
        };
        let (mut hidden, mut layer) = {
            let (options, _abort) = abortable(control)?;
            let mut first = first.lock().unwrap_or_else(PoisonError::into_inner);
            let output = first.run_bound(&mut values, None, memory, &graphs.memory.0, &options);
            control.check()?;
            (output?, first.spec.end_layer)
        };
        for (index, segment) in segments.iter_mut().enumerate() {
            if decider.enabled(layer) {
                let count = active.len();
                let pooled = graphs.pool(&hidden, &values)?;
                let (_shape, pooled) = pooled.try_extract_tensor::<f32>()?;
                if pooled.len() != count * *hidden_size {
                    return Err(ntdb_error(
                        "pooled hidden state does not match the batch shape",
                    ));
                }
                let decided = decider.decide(layer, pooled.to_vec(), &active)?;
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
                if keep.is_empty() {
                    return Ok(());
                }
                if keep.len() < count {
                    hidden = graphs.compact(&hidden, &mut values, &keep)?;
                    active = keep.into_iter().map(|position| active[position]).collect();
                }
            }
            let memory = if index + 1 == last {
                &graphs.host.0
            } else {
                &graphs.memory.0
            };
            let (options, _abort) = abortable(control)?;
            let output = segment.run_bound(
                &mut values,
                Some(&hidden),
                memory,
                &graphs.memory.0,
                &options,
            );
            control.check()?;
            hidden = output?;
            layer = segment.spec.end_layer;
        }
        // `hidden` now holds the host logits of the last segment for the rows still active.
        full_outcomes(&hidden, &active, outcomes)
    }
}

impl DeviceGraphs {
    /// Masked mean of `hidden` on the device; the pooled rows come back to the host for the
    /// exit head.
    fn pool(&mut self, hidden: &DynValue, values: &[(String, DynValue)]) -> NtdbResult<DynValue> {
        let mut binding = self.pool.create_binding()?;
        binding.bind_input(HIDDEN, hidden)?;
        binding.bind_input(ATTENTION_MASK, named(values, ATTENTION_MASK)?)?;
        binding.bind_output_to_device(POOLED, &self.host.0)?;
        let mut outputs = self.pool.run_binding(&binding)?;
        outputs
            .remove(POOLED)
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
        // The first graph whose tensors all exist at this exit.
        let compactor = self
            .compactors
            .iter_mut()
            .find(|compactor| {
                compactor
                    .names
                    .iter()
                    .all(|name| values.iter().any(|(candidate, _)| candidate == name))
            })
            .ok_or_else(|| ntdb_error("no compaction graph fits the tensors at this exit"))?;
        let mut binding = compactor.session.create_binding()?;
        binding.bind_input(KEEP, &keep)?;
        binding.bind_input(HIDDEN, hidden)?;
        binding.bind_output_to_device(kept_name(HIDDEN), &self.memory.0)?;
        for name in &compactor.names {
            binding.bind_input(name.as_str(), named(values, name)?)?;
            binding.bind_output_to_device(kept_name(name), &self.memory.0)?;
        }
        let mut outputs = compactor.session.run_binding(&binding)?;
        let mut take = |name: &str| {
            outputs
                .remove(kept_name(name))
                .ok_or_else(|| ntdb_error(format!("compacted {name} is missing")))
        };
        for (name, value) in values.iter_mut() {
            if compactor.names.contains(name) {
                *value = take(name)?;
            }
        }
        take(HIDDEN)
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
    /// The session of the segment graph `graph` (see [`load_encoder_session`]).
    fn load(
        graph: crate::ml::layered::cut::SegmentGraph,
        dir: &Path,
        options: OnnxRuntimeOptions,
        device: Option<SegmentDevice>,
    ) -> NtdbResult<Self> {
        Ok(Self {
            session: load_encoder_session(&graph.model, dir, options, device, None)?,
            spec: SegmentSpec {
                end_layer: graph.end_layer,
                hidden_input: graph.hidden_input,
                side_inputs: graph.side_inputs,
                graph_inputs: graph.graph_inputs,
                output: graph.output,
                side_outputs: graph
                    .side_outputs
                    .into_iter()
                    .map(|name| SideOutput {
                        name,
                        batched: false,
                    })
                    .collect(),
            },
        })
    }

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
                INPUT_IDS => input_ids,
                ATTENTION_MASK => attention_mask,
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

/// What the probe batches at load show (see [`probe`]).
struct Probe {
    /// The shared tensors whose first dimension is the batch.
    batched: BTreeSet<String>,
    /// The width of the hidden state.
    hidden_size: usize,
    /// The dimensions of each shared tensor as a TensorRT profile states them; `None` for a
    /// tensor with a dimension that follows neither the rows nor the tokens and is not fixed.
    side_dims: Vec<(String, Option<Vec<ProfileDim>>)>,
}

/// The probe batches, rows x tokens: the first two differ in rows, the first and the third in
/// tokens.
const PROBES: [(usize, usize); 3] = [(2, PROBE_TOKENS), (3, PROBE_TOKENS), (2, PROBE_TOKENS + 1)];

/// The segments up to the one that returns the shared tensors run on the [`PROBES`]: a shared
/// tensor is batched when its first dimension follows the rows; each dimension of it follows the
/// rows, the tokens, or stays fixed; the width is the last dimension of the first segment's
/// output (exports with a quantized embedding table do not state it).
fn probe(first: &mut Segment, rest: &mut [Segment]) -> NtdbResult<Probe> {
    let mut shapes: Vec<Vec<(String, Vec<i64>)>> = Vec::new();
    let mut hidden_size = 0;
    for (rows, tokens) in PROBES {
        let ids = vec![1_i64; rows * tokens];
        let mask = vec![1_i64; rows * tokens];
        let mut sides = Vec::new();
        let mut hidden: Option<DynValue> = None;
        for segment in std::iter::once(&mut *first).chain(rest.iter_mut()) {
            if !sides.is_empty() {
                break;
            }
            let output = segment.run(
                &ids,
                &mask,
                hidden.as_ref(),
                &mut sides,
                tokens,
                &RunOptions::new()?,
            )?;
            if hidden.is_none() {
                hidden_size = output.shape().last().copied().unwrap_or(0) as usize;
            }
            hidden = Some(output);
        }
        shapes.push(
            sides
                .iter()
                .map(|side| Ok((side.name.clone(), side.value.shape().to_vec())))
                .collect::<NtdbResult<_>>()?,
        );
    }
    if hidden_size == 0 {
        return Err(ntdb_error("the first segment gives no hidden state"));
    }
    let batched = shapes[0]
        .iter()
        .zip(&shapes[1])
        .filter(|((_, two), (_, three))| two.first() == Some(&2) && three.first() == Some(&3))
        .map(|((name, _), _)| name.clone())
        .collect();
    let side_dims = shapes[0]
        .iter()
        .zip(&shapes[1])
        .zip(&shapes[2])
        .map(|(((name, a), (_, b)), (_, c))| (name.clone(), profile_dims([a, b, c])))
        .collect();
    Ok(Probe {
        batched,
        hidden_size,
        side_dims,
    })
}

/// The profile dimensions of a tensor with the shapes `shapes` at the [`PROBES`]; `None` when a
/// dimension is neither the rows, the tokens nor fixed, or the rank changes.
fn profile_dims(shapes: [&[i64]; 3]) -> Option<Vec<ProfileDim>> {
    let [a, b, c] = shapes;
    if a.len() != b.len() || a.len() != c.len() {
        return None;
    }
    let size = |value: usize| value as i64;
    a.iter()
        .zip(b)
        .zip(c)
        .map(|((&a, &b), &c)| {
            let dims = [a, b, c];
            if dims == PROBES.map(|(rows, _)| size(rows)) {
                Some(ProfileDim::Rows)
            } else if dims == PROBES.map(|(_, tokens)| size(tokens)) {
                Some(ProfileDim::Tokens)
            } else if a == b && b == c && a >= 0 {
                Some(ProfileDim::Fixed(a as usize))
            } else {
                None
            }
        })
        .collect()
}

/// The TensorRT profile of the segment `graph`: its token inputs, its hidden state of `probe`'s
/// width and the shared tensors it reads, for up to `max_rows` rows of `max_tokens` tokens.
fn segment_profile(
    graph: &crate::ml::layered::cut::SegmentGraph,
    probe: &Probe,
    max_rows: usize,
    max_tokens: usize,
) -> NtdbResult<TensorRtProfile> {
    let mut inputs: Vec<(String, Vec<ProfileDim>)> = graph
        .graph_inputs
        .iter()
        .map(|name| (name.clone(), vec![ProfileDim::Rows, ProfileDim::Tokens]))
        .collect();
    if let Some(name) = &graph.hidden_input {
        inputs.push((
            name.clone(),
            vec![
                ProfileDim::Rows,
                ProfileDim::Tokens,
                ProfileDim::Fixed(probe.hidden_size),
            ],
        ));
    }
    for name in &graph.side_inputs {
        let dims = probe
            .side_dims
            .iter()
            .find(|(side, _)| side == name)
            .and_then(|(_, dims)| dims.clone())
            .ok_or_else(|| {
                ntdb_error(format!(
                    "shared tensor {name} has a shape no TensorRT profile can state"
                ))
            })?;
        inputs.push((name.clone(), dims));
    }
    Ok(TensorRtProfile {
        inputs,
        max_rows,
        max_tokens,
    })
}

/// Rows `keep` of a row-major matrix with rows of `width` values.
fn gather_rows<T: Copy>(values: &[T], width: usize, keep: &[usize]) -> Vec<T> {
    let mut out = Vec::with_capacity(keep.len() * width);
    for row in keep {
        out.extend_from_slice(&values[row * width..(row + 1) * width]);
    }
    out
}

/// The values of a hidden state as the exits pool them: fp32, or fp16 from a half-precision
/// model, read in place.
#[derive(Clone, Copy)]
enum HiddenValues<'a> {
    F32(&'a [f32]),
    F16(&'a [half::f16]),
}

impl HiddenValues<'_> {
    fn len(self) -> usize {
        match self {
            Self::F32(values) => values.len(),
            Self::F16(values) => values.len(),
        }
    }
}

/// The values of `value`, an fp32 or fp16 tensor, without a copy.
fn hidden_values(value: &DynValue) -> NtdbResult<HiddenValues<'_>> {
    if let Ok((_shape, values)) = value.try_extract_tensor::<f32>() {
        return Ok(HiddenValues::F32(values));
    }
    let (_shape, values) = value.try_extract_tensor::<half::f16>()?;
    Ok(HiddenValues::F16(values))
}

/// Mean of the hidden states over the tokens the attention mask keeps, one row per text; an
/// error when the hidden states or the mask do not hold `rows` × `sequence` tokens. fp16 states
/// are widened one kept token at a time (with the CPU's conversion instructions where it has
/// them), never as a whole fp32 copy of the batch.
fn masked_mean(
    hidden: HiddenValues<'_>,
    attention_mask: &[i64],
    rows: usize,
    sequence: usize,
    hidden_size: usize,
) -> NtdbResult<Vec<f32>> {
    use half::slice::HalfFloatSliceExt;
    if hidden.len() != rows * sequence * hidden_size || attention_mask.len() != rows * sequence {
        return Err(ntdb_error(
            "segment output does not match the hidden state shape",
        ));
    }
    let mut pooled = vec![0.0_f32; rows * hidden_size];
    let mut widened = match hidden {
        HiddenValues::F32(_) => Vec::new(),
        HiddenValues::F16(_) => vec![0.0_f32; hidden_size],
    };
    for row in 0..rows {
        let target = &mut pooled[row * hidden_size..(row + 1) * hidden_size];
        let mut count = 0_usize;
        for token in 0..sequence {
            if attention_mask[row * sequence + token] == 0 {
                continue;
            }
            count += 1;
            let tokens =
                (row * sequence + token) * hidden_size..(row * sequence + token + 1) * hidden_size;
            let values = match hidden {
                HiddenValues::F32(values) => &values[tokens],
                HiddenValues::F16(values) => {
                    values[tokens].convert_to_f32_slice(&mut widened);
                    &widened[..]
                }
            };
            for (sum, value) in target.iter_mut().zip(values) {
                *sum += value;
            }
        }
        if count > 0 {
            for value in target.iter_mut() {
                *value /= count as f32;
            }
        }
    }
    Ok(pooled)
}

#[cfg(test)]
mod tests {
    use ort::value::Tensor;

    use super::{compact, gather_rows, masked_mean, row_logits, rows_per_run, HiddenValues};

    /// Regression: on the host an encoder loaded with L2's token embeddings runs its first
    /// segment on their session, so the embedding table is in memory once; on a device it loads
    /// its own.
    #[test]
    fn a_host_encoder_shares_the_token_embeddings_of_l2() {
        let model = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/l3_early_exit/model.onnx");
        let options = crate::OnnxRuntimeOptions {
            intra_threads: Some(1),
            ..Default::default()
        };
        let embeddings = super::TokenEmbeddings::load(&model, options).unwrap();
        let host =
            super::SegmentedEncoder::load(&model, &[0, 2, 4], options, None, Some(&embeddings))
                .unwrap();
        assert!(std::sync::Arc::ptr_eq(&host.first, &embeddings.segment));
        let device = super::SegmentedEncoder::load(
            &model,
            &[0, 2, 4],
            options,
            Some(super::SegmentDevice::Cpu),
            Some(&embeddings),
        )
        .unwrap();
        assert!(!std::sync::Arc::ptr_eq(&device.first, &embeddings.segment));
    }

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

    /// Host compaction copies rows of any element type, as the device path's Gather does.
    #[test]
    fn compact_keeps_the_listed_rows_of_integer_tensors() {
        let ids = Tensor::from_array(([3_usize, 2], vec![1_i64, 2, 3, 4, i64::MAX, -6]))
            .unwrap()
            .into_dyn();
        let kept = compact(&ids, &[2, 0]).unwrap();
        let (shape, values) = kept.try_extract_tensor::<i64>().unwrap();
        assert_eq!(&shape[..], &[2, 2]);
        assert_eq!(values, &[i64::MAX, -6, 1, 2]);

        let bytes = Tensor::from_array(([2_usize, 3], vec![1_u8, 2, 3, 4, 5, 6]))
            .unwrap()
            .into_dyn();
        let kept = compact(&bytes, &[1]).unwrap();
        assert_eq!(kept.try_extract_tensor::<u8>().unwrap().1, &[4, 5, 6]);
        assert!(compact(&bytes, &[2]).is_err());
    }

    /// Two logits per row, or one injection logit against zero (a scalar export).
    #[test]
    fn row_logits_read_two_logits_or_a_scalar() {
        assert_eq!(row_logits(&[-1.0, 2.0]).unwrap(), [-1.0, 2.0]);
        assert_eq!(row_logits(&[2.5]).unwrap(), [0.0, 2.5]);
        assert!(row_logits(&[]).is_err());
        assert!(row_logits(&[1.0, 2.0, 3.0]).is_err());
    }

    #[test]
    fn masked_mean_ignores_padding() {
        // Two rows, three tokens, width two; the second row pads its last token.
        let hidden = [
            1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 1.0, 1.0, 3.0, 3.0, 100.0, 100.0,
        ];
        let mask = [1, 1, 1, 1, 1, 0];
        assert_eq!(
            masked_mean(HiddenValues::F32(&hidden), &mask, 2, 3, 2).unwrap(),
            vec![3.0, 4.0, 2.0, 2.0]
        );
        // An fp16 state (exact in fp16 here) pools to the same means, read in place.
        let half: Vec<half::f16> = hidden.iter().map(|v| half::f16::from_f32(*v)).collect();
        assert_eq!(
            masked_mean(HiddenValues::F16(&half), &mask, 2, 3, 2).unwrap(),
            vec![3.0, 4.0, 2.0, 2.0]
        );
        // An output shorter than its shape is an error, not a panic.
        assert!(masked_mean(HiddenValues::F32(&hidden[..10]), &mask, 2, 3, 2).is_err());
        assert!(masked_mean(HiddenValues::F16(&half[..10]), &mask, 2, 3, 2).is_err());
        assert!(masked_mean(HiddenValues::F32(&hidden), &mask[..5], 2, 3, 2).is_err());
    }

    /// Wolf's shared tensors at the probe batches: an attention mask [rows, 1, tokens, tokens]
    /// and a rotary table [1, 1, tokens, 64].
    #[test]
    fn probe_shapes_give_rows_tokens_and_fixed_dimensions() {
        use super::{profile_dims, PROBES};
        use patronus_ark_core::onnx::ProfileDim::{Fixed, Rows, Tokens};
        let mask = PROBES.map(|(rows, tokens)| vec![rows as i64, 1, tokens as i64, tokens as i64]);
        assert_eq!(
            profile_dims([&mask[0], &mask[1], &mask[2]]),
            Some(vec![Rows, Fixed(1), Tokens, Tokens])
        );
        let rotary = PROBES.map(|(_, tokens)| vec![1, 1, tokens as i64, 64]);
        assert_eq!(
            profile_dims([&rotary[0], &rotary[1], &rotary[2]]),
            Some(vec![Fixed(1), Fixed(1), Tokens, Fixed(64)])
        );
        // A dimension that follows neither, or a rank that changes, has no profile.
        assert_eq!(profile_dims([&[6], &[9], &[7]]), None);
        assert_eq!(profile_dims([&[2, 4], &[3, 4], &[2]]), None);
    }

    #[test]
    fn a_segment_profile_states_tokens_hidden_state_and_shared_tensors() {
        use super::{segment_profile, Probe};
        use patronus_ark_core::onnx::ProfileDim::{Fixed, Rows, Tokens};
        let probe = Probe {
            batched: Default::default(),
            hidden_size: 384,
            side_dims: vec![
                ("mask".into(), Some(vec![Rows, Fixed(1), Tokens, Tokens])),
                ("odd".into(), None),
            ],
        };
        let graph = |side_inputs: Vec<String>| crate::ml::layered::cut::SegmentGraph {
            model: Vec::new(),
            end_layer: 4,
            hidden_input: Some("hidden_3".into()),
            side_inputs,
            graph_inputs: vec!["attention_mask".into()],
            output: "hidden_4".into(),
            side_outputs: Vec::new(),
        };
        let profile = segment_profile(&graph(vec!["mask".into()]), &probe, 8, 2048).unwrap();
        assert_eq!(
            profile.min_opt_max()[2],
            "attention_mask:8x2048,hidden_3:8x2048x384,mask:8x1x2048x2048"
        );
        let error = segment_profile(&graph(vec!["odd".into()]), &probe, 8, 2048).unwrap_err();
        assert!(error.to_string().contains("odd"), "{error}");
    }
}
