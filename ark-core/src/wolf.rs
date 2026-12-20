//! Offline Wolf inference over existing assets, with optional integrity metadata.
use crate::{
    aggregation::ClassPool, ml::mmbert_tokenizer::MmbertPairTokenizer, ScanControl, ScanError,
};
use ort::session::Session;
mod assets;
mod inference;
mod models;
mod published;
#[cfg(feature = "wolf-triton")]
mod remote;
mod session_pool;
#[cfg(feature = "wolf-triton")]
pub use remote::{
    triton_request_error, wolf_triton_model, TritonClient, TritonInput, TritonOutputs,
    TRITON_MAX_ROWS,
};
#[cfg(test)]
mod tests;
mod triton;
pub use triton::{TritonConfig, TritonEndpoint, TritonVars, TRITON_MAX_TIMEOUT_MS, WOLF_TRITON};
mod windows;
use crate::{wolf_options::WolfWindows, L3WindowOptions};
pub use assets::graph_candidates;
use assets::verified_file;
pub(crate) use assets::{asset_manifest_at, model_paths, precision_order};
pub use models::{
    spec_of_revision, WolfModel, WolfModelSpec, WolfPrecision, PRECISION_ENV, SUPPORT_FILES,
    TIGER_GUARD_SMALL, WOLF_MODELS,
};
use published::Published;
pub use published::POOLING_FILE;
use serde::{Deserialize, Serialize};
use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
pub use windows::WolfWindow;

/// The Wolf Defender L3 of the injection module: model size, precision,
/// bundle, document windows and the attack-probability threshold it
/// detects at. Everything unset follows the bundle's published settings
/// (`POOLING.json`): Wolf Defender detects strictly above 0.5 over
/// 2048-token windows with 64 overlap.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WolfConfig {
    /// The model's bundle directory; unset takes the model's directory below
    /// the model cache root ([`crate::warmup::wolf_bundle_dir`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_dir: Option<PathBuf>,
    /// Attack-probability threshold; unset takes the bundle's published one.
    #[serde(default)]
    pub threshold: Option<f64>,
    #[serde(default)]
    pub model: WolfModel,
    #[serde(default)]
    pub precision: WolfPrecision,
    /// Document windows and batching; unset sizes follow the bundle.
    #[serde(default)]
    pub execution: L3WindowOptions,
    /// The Triton server that runs Wolf (the `wolf-triton` feature): `url` and `timeout_ms`,
    /// each unset key read from `PATRONUS_WOLF_TRITON_URL` and
    /// `PATRONUS_WOLF_TRITON_TIMEOUT_MS` ([`WOLF_TRITON`]). Unset: Wolf runs in process.
    #[serde(default, skip_serializing_if = "is_default")]
    pub triton: TritonConfig,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFile {
    pub path: String,
    pub blake3: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogitOutput {
    Scalar,
    BinaryMargin,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParityCase {
    #[serde(default)]
    pub text: Option<String>,
    pub token_ids: Vec<u32>,
    pub expected_logit: f64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentCase {
    pub text: String,
    pub expected_logit: f64,
    pub windows: u64,
}
/// An export contract produced alongside a training-verified FP16 export.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WolfManifest {
    pub schema_version: u32,
    pub model_id: String,
    pub revision: String,
    pub precision: String,
    pub model: BundleFile,
    pub tokenizer: BundleFile,
    pub output_name: String,
    pub output: LogitOutput,
    pub content_tokens: usize,
    pub sequence_tokens: usize,
    /// Window overlap the document cases were recorded with.
    #[serde(default)]
    pub overlap_tokens: usize,
    #[serde(default)]
    pub dynamic_sequence: bool,
    pub pad_id: u32,
    pub reference: String,
    pub parity_cases: Vec<ParityCase>,
    #[serde(default)]
    pub document_cases: Vec<DocumentCase>,
    pub logit_tolerance: f64,
    #[serde(default)]
    pub relative_tolerance: f64,
    #[serde(default = "default_probability_tolerance")]
    pub probability_tolerance: f64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WolfResult {
    pub document_logit: f64,
    pub attack_probability: f64,
    pub threshold: f64,
    pub matched: bool,
    pub windows: u64,
    pub model_id: String,
    pub revision: String,
    pub precision: String,
    /// The windows the answer pooled, for the layer's `details.pooled_windows`.
    #[serde(skip)]
    pub pooled: crate::aggregation::PooledWindows,
}

/// Wolf's answer as the injection L3 layer (`layer_type` `wolf`): attack when
/// it detects, its attack probability as the score.
pub fn layer_output(result: &WolfResult, duration_ms: f64) -> crate::cascade::LayerOutput {
    crate::cascade::LayerOutput {
        result: crate::LayerResult {
            level: crate::cascade::SecurityLevel::L3.as_str().into(),
            layer_type: "wolf".into(),
            class_name: result.pooled.class(result.matched).into(),
            confidence: result.attack_probability,
            matched: result.matched,
            duration_ms,
            thresholds: std::collections::HashMap::from([(
                "attack_probability".into(),
                result.threshold,
            )]),
            details: pooled_details(result),
        },
        escalation: None,
    }
}

/// A pooled L3 answer's `details`: the windows it pooled
/// ([`crate::aggregation::PooledWindows::DETAIL`]), which a host that split a
/// text pools again over all parts.
pub(crate) fn pooled_details(
    result: &WolfResult,
) -> std::collections::HashMap<String, serde_json::Value> {
    std::collections::HashMap::from([(
        crate::aggregation::PooledWindows::DETAIL.into(),
        result.pooled.detail(),
    )])
}
/// Non-authoritative progress over the windows processed so far.
#[derive(Debug, Clone, Copy)]
pub struct WolfProgress {
    pub windows: u64,
    pub total_windows: u64,
    /// Absent before the first inference; otherwise the running pooled logit.
    pub document_logit: Option<f64>,
}
/// One loaded Wolf graph, shared through [`crate::shared_models`] by every
/// runner of the process that loads the same graph on the same backend; concurrent
/// scans run on sessions of their own ([`session_pool`]).
struct WolfSession {
    sessions: session_pool::SessionPool<Session>,
    execution_provider: String,
}

/// Caps the sessions of one Wolf graph a process loads ([`session_limit`]) when the config's
/// `execution.max_sessions` is unset: a positive integer, to bound the memory each further
/// session adds.
pub const MAX_SESSIONS_ENV: &str = "PATRONUS_WOLF_MAX_SESSIONS";

/// The key under which runners share a loaded Wolf graph: its file, backend, ONNX Runtime
/// options and session cap ([`max_sessions`]), and on TensorRT the engine's shape profile, which
/// bounds the batches and windows the session accepts. Runners with larger windows or batches get
/// their own session.
fn session_key(
    model: &Path,
    backend: crate::ExecutionBackend,
    runtime_options: crate::OnnxRuntimeOptions,
    max_sessions: Option<NonZeroUsize>,
    tensorrt: Option<&crate::onnx::TensorRtModel>,
) -> String {
    format!(
        "{}|{:?}|{:?}|{:?}|{:?}",
        model.display(),
        backend,
        runtime_options,
        max_sessions,
        tensorrt
    )
}

/// The session cap of one runner: the config's `execution.max_sessions` when set, else
/// [`MAX_SESSIONS_ENV`]'s value `env`, a positive integer.
fn max_sessions(
    configured: Option<NonZeroUsize>,
    env: Option<&str>,
) -> Result<Option<NonZeroUsize>, ScanError> {
    if configured.is_some() {
        return Ok(configured);
    }
    env.map(|value| {
        value.trim().parse::<NonZeroUsize>().map_err(|_| {
            ScanError::Config(format!(
                "{MAX_SESSIONS_ENV} must be a positive integer, not {value:?}"
            ))
        })
    })
    .transpose()
}

/// The most sessions of one Wolf graph a process loads: on the CPU as many as the
/// machine's cores fit runs of `options.intra_threads` threads (one when ONNX Runtime
/// picks the count and uses every core), at most `cap` ([`max_sessions`]); one on an
/// accelerator, which runs one batch at a time anyway.
fn session_limit(
    execution_provider: &str,
    options: crate::OnnxRuntimeOptions,
    cap: Option<NonZeroUsize>,
) -> usize {
    if execution_provider != "cpu" {
        return 1;
    }
    let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let limit = options
        .intra_threads
        .map_or(1, |threads| (cores / threads.max(1)).max(1));
    cap.map_or(limit, |cap| limit.min(cap.get()))
}

/// A Wolf encoder a caller loads in place of the runner's own ONNX session (see
/// [`WolfRunner::with_encoder`]): it gets the padded window batch the session would get and
/// returns the model's two logits (benign, injection) per row.
pub trait WolfEncoder: Send {
    fn logits(
        &mut self,
        input_ids: Vec<i64>,
        attention_mask: Vec<i64>,
        rows: usize,
        sequence: usize,
        control: &ScanControl,
    ) -> Result<Vec<[f32; 2]>, String>;
}

/// A [`WolfEncoder`] shared between the runner and its owner.
pub type SharedWolfEncoder = Arc<std::sync::Mutex<dyn WolfEncoder>>;

/// What a [`WolfEncoder`] offered to [`WolfRunner::with_encoder`] is loaded for.
pub struct EncoderTarget<'a> {
    /// The bundle's model file.
    pub model: &'a Path,
    /// The ONNX Runtime execution provider of the runner's backend (`cpu`, `cuda`, ...).
    pub provider: &'a str,
    /// The longest window the runner sends, special tokens included.
    pub window_tokens: usize,
}

/// Loads a [`WolfEncoder`] for an [`EncoderTarget`].
pub(crate) type EncoderFactory<'f> =
    Box<dyn FnOnce(&EncoderTarget<'_>) -> Result<SharedWolfEncoder, String> + 'f>;

enum WolfBackend {
    Local(Arc<WolfSession>),
    Encoder(SharedWolfEncoder),
    #[cfg(feature = "wolf-triton")]
    Triton(remote::RemoteWolf),
}

/// The shared full mmBERT tokenizer and the fixed remap of its ids to a pruned model
/// vocabulary (Wolf Defender Edge).
struct SharedTokenizer {
    tokenizer: Arc<MmbertPairTokenizer>,
    remap: Arc<crate::ml::pruned_vocab::PrunedVocabRemap>,
    /// Tokens this instance scanned so far whose full-vocabulary token the model's
    /// vocabulary lacks.
    outside_tokens: std::sync::atomic::AtomicU64,
}

impl Clone for SharedTokenizer {
    /// The same tokenizers; a copy counts the tokens it scans itself, from zero.
    fn clone(&self) -> Self {
        Self {
            tokenizer: Arc::clone(&self.tokenizer),
            remap: Arc::clone(&self.remap),
            outside_tokens: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// What a [`WolfRunner`] loads: a registered model's bundle and its settings.
pub(crate) struct RunnerBundle<'a> {
    pub(crate) spec: &'static WolfModelSpec,
    pub(crate) dir: PathBuf,
    pub(crate) precision: WolfPrecision,
    /// Probability threshold; unset takes the bundle's published one.
    pub(crate) threshold: Option<f64>,
    pub(crate) execution: L3WindowOptions,
    /// The cache root of the shared full mmBERT tokenizer a pruned vocabulary (Wolf
    /// Edge) tokenizes with; see [`WolfConfig::shared_tokenizer_root`].
    pub(crate) shared_tokenizer_root: Option<PathBuf>,
    /// Wolf's own config, whose model a Triton server may serve (with the `wolf-triton`
    /// feature).
    pub(crate) wolf: Option<&'a WolfConfig>,
}

/// Wolf's tokenizer on its own, without a model session: what the injection
/// L1 model's chunks in front of Wolf count tokens with
/// ([`crate::cascade::ChunkTokenizer`]), so a host chunks on a CPU while Wolf
/// runs elsewhere. Cheap to clone; one instance per tokenizer file serves the
/// process.
#[derive(Clone)]
pub struct WolfTokenizer(Arc<MmbertPairTokenizer>);

impl std::fmt::Debug for WolfTokenizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WolfTokenizer").finish_non_exhaustive()
    }
}

impl WolfTokenizer {
    /// The tokenizer a runner of `config` chunks with
    /// ([`WolfRunner::chunk_tokenizer`]), read from the bundle without its
    /// model graph: the shared full mmBERT tokenizer for a pruned vocabulary
    /// (Wolf Edge) when it is prepared, else the bundle's own.
    pub fn load(config: &WolfConfig) -> Result<Self, ScanError> {
        config.validate()?;
        let dir = config.dir(None)?;
        let manifest =
            assets::manifest_without_graph_at(&dir, config.model.spec(), config.precision)?;
        let bundle = bundle_tokenizer_path(&dir, &manifest)?;
        let shared = config
            .shared_tokenizer_root()?
            .and_then(|root| shared_tokenizer_json(&root, &bundle));
        let tokenizer = match shared {
            Some(full_json) => load_full_tokenizer(&full_json)?,
            None => crate::ml::tokenizer_store::global_tokenizer_store()
                .load_mmbert(&bundle)
                .map_err(asset)?,
        };
        Ok(Self(tokenizer))
    }

    /// The id and the byte range of each token of `text`, into `ids` and
    /// `offsets` (both cleared first; `offsets` as
    /// [`crate::cascade::ChunkTokenizer::token_offsets`] gives them): the
    /// token stream the L1 cut reads, which [`WolfWindowing::stream_windows`]
    /// turns into Wolf's windows without tokenizing the text again. `false`
    /// as for [`crate::cascade::ChunkTokenizer::token_offsets`].
    pub fn tokens(
        &self,
        text: &str,
        ids: &mut Vec<u32>,
        offsets: &mut Vec<std::ops::Range<usize>>,
    ) -> bool {
        ids.clear();
        offsets.clear();
        self.visit(text, |id, bytes| {
            ids.push(id);
            offsets.push(bytes);
        })
    }

    /// Each token's id and byte range of `text`; `false` when the tokenizer
    /// does not read `text`.
    fn visit(&self, text: &str, mut each: impl FnMut(u32, std::ops::Range<usize>)) -> bool {
        // The visitor never fails: the tokenizer's only error is such a piece.
        self.0
            .visit_tokens(text, |token| {
                each(token.id, token.start..token.end);
                Ok(())
            })
            .is_ok()
    }
}

impl crate::cascade::ChunkTokenizer for WolfTokenizer {
    /// `false` when the tokenizer does not read `text`: a piece over 128 KiB
    /// without a space, which Wolf's own scan refuses too.
    fn token_offsets(&self, text: &str, offsets: &mut Vec<std::ops::Range<usize>>) -> bool {
        offsets.clear();
        self.visit(text, |_, bytes| offsets.push(bytes))
    }
}

/// The bundle's tokenizer file named by `manifest`, checked against its hash
/// when the manifest carries integrity metadata.
fn bundle_tokenizer_path(bundle_dir: &Path, manifest: &WolfManifest) -> Result<PathBuf, ScanError> {
    if manifest.model.blake3.is_empty() {
        Ok(bundle_dir.join(&manifest.tokenizer.path))
    } else {
        verified_file(bundle_dir, &manifest.tokenizer)
    }
}

/// The shared full mmBERT `tokenizer.json` below the cache root `root` that a
/// bundle with its tokenizer at `bundle_tokenizer` (a pruned vocabulary)
/// tokenizes with; `None` when it is not prepared or the bundle ships no
/// `tokenizer.json` to remap to.
fn shared_tokenizer_json(root: &Path, bundle_tokenizer: &Path) -> Option<PathBuf> {
    let full_json = crate::model_assets::MMBERT_TOKENIZER.path(root);
    (full_json.is_file() && bundle_tokenizer.with_extension("json").is_file()).then_some(full_json)
}

/// The full mmBERT tokenizer of `full_json`, from the compact copy next to it
/// when there is one (it loads without a conversion).
fn load_full_tokenizer(full_json: &Path) -> Result<Arc<MmbertPairTokenizer>, ScanError> {
    let compact = full_json.with_extension("mmbpe");
    crate::ml::tokenizer_store::global_tokenizer_store()
        .load_mmbert(if compact.is_file() {
            &compact
        } else {
            full_json
        })
        .map_err(asset)
}

/// Wolf's windows of a text, the model inputs of a batch of them and their
/// pooling, as a [`WolfRunner`] cuts, feeds and pools them
/// ([`WolfRunner::windowing`]), without the model: a host that runs a part
/// of Wolf's model on its own (exit 0 of a layered NTDB engine) reads the
/// same windows. Cheap to clone: the tokenizers are shared.
#[derive(Clone)]
pub struct WolfWindowing {
    tokenizer: Arc<MmbertPairTokenizer>,
    shared: Option<SharedTokenizer>,
    pad_id: u32,
    temperature: f64,
    windows: WolfWindows,
    fixed_width: Option<usize>,
}

pub struct WolfRunner {
    backend: WolfBackend,
    windowing: WolfWindowing,
    tokenizer_path: PathBuf,
    manifest: WolfManifest,
    threshold: f64,
    /// The published rule: detect only above the threshold.
    strict: bool,
    /// The classes the model's layer answers with ([`WolfModelSpec::classes`]).
    classes: [&'static str; 2],
    model_path: PathBuf,
    execution_provider: String,
    options: L3WindowOptions,
}
impl WolfRunner {
    /// Construct and warm a runner on `backend` with `runtime_options` (the
    /// config's `execution_backend` and `onnx_runtime`); execution sizes are
    /// validated against the local export. Unset sizes and threshold follow
    /// the bundle's `POOLING.json`.
    pub fn new(
        config: &WolfConfig,
        backend: crate::ExecutionBackend,
        runtime_options: crate::OnnxRuntimeOptions,
    ) -> Result<Self, ScanError> {
        config.validate()?;
        Self::open(
            &RunnerBundle {
                spec: config.model.spec(),
                dir: config.dir(None)?,
                precision: config.precision,
                threshold: config.threshold,
                execution: config.execution,
                shared_tokenizer_root: config.shared_tokenizer_root()?,
                wolf: Some(config),
            },
            backend,
            runtime_options,
            None,
        )
    }

    /// Like [`Self::new`], but the runner runs its windows on the encoder `encoder` loads from
    /// the bundle's model file and the execution provider of `backend`, instead of an ONNX
    /// session of its own: one copy of the model serves the runner and the caller. Tokenizer,
    /// windows, pooling and threshold stay the runner's; it checks the encoder against the
    /// bundle's references as it checks its own session. With a Triton server
    /// (`wolf.triton`, the `wolf-triton` feature) the runner runs there and
    /// `encoder` is not called.
    pub fn with_encoder(
        config: &WolfConfig,
        backend: crate::ExecutionBackend,
        runtime_options: crate::OnnxRuntimeOptions,
        encoder: impl FnOnce(&EncoderTarget<'_>) -> Result<SharedWolfEncoder, String>,
    ) -> Result<Self, ScanError> {
        config.validate()?;
        Self::open(
            &RunnerBundle {
                spec: config.model.spec(),
                dir: config.dir(None)?,
                precision: config.precision,
                threshold: config.threshold,
                execution: config.execution,
                shared_tokenizer_root: config.shared_tokenizer_root()?,
                wolf: Some(config),
            },
            backend,
            runtime_options,
            Some(Box::new(encoder)),
        )
    }

    /// Construct and warm a runner for `bundle`, any registered model (a Wolf size
    /// or Tiger Guard), as [`Self::new`] does for Wolf; on the encoder `encoder` loads when
    /// one is given.
    pub(crate) fn open(
        bundle: &RunnerBundle<'_>,
        backend: crate::ExecutionBackend,
        runtime_options: crate::OnnxRuntimeOptions,
        encoder: Option<EncoderFactory<'_>>,
    ) -> Result<Self, ScanError> {
        let options = bundle.execution;
        let bundle_dir = bundle.dir.clone();
        let published = Published::read(&bundle_dir)?;
        let windows = options.resolve(published.window_tokens, published.overlap_tokens)?;
        #[cfg(feature = "wolf-triton")]
        let remote_configured = bundle
            .wolf
            .is_some_and(|wolf| wolf.triton.enabled(&WOLF_TRITON));
        #[cfg(not(feature = "wolf-triton"))]
        let (remote_configured, _) = (false, bundle.wolf);
        #[cfg(feature = "wolf-triton")]
        let manifest = if remote_configured {
            assets::manifest_without_graph_at(&bundle_dir, bundle.spec, bundle.precision)?
        } else {
            asset_manifest_at(&bundle_dir, bundle.spec, bundle.precision)?
        };
        #[cfg(not(feature = "wolf-triton"))]
        let manifest = asset_manifest_at(&bundle_dir, bundle.spec, bundle.precision)?;
        let model = if remote_configured {
            bundle_dir.join(&manifest.model.path)
        } else {
            bundle_model_path(&bundle_dir, &manifest)?
        };
        let tokenizer_path = bundle_tokenizer_path(&bundle_dir, &manifest)?;
        #[cfg(feature = "wolf-triton")]
        let remote = match bundle.wolf {
            Some(config) => remote::RemoteWolf::new(config, &manifest, windows.batch_size)?,
            None => None,
        };
        let local_backend = || -> Result<_, ScanError> {
            // Preserve Ark's process-wide environment policy for local Wolf.
            crate::onnx::warmup_runtime();
            // On TensorRT one engine for every batch the runner sends, in fp16 for an fp16 graph.
            let tensorrt = crate::onnx::selects_tensorrt(backend)
                .then(|| {
                    Ok::<_, ScanError>(crate::onnx::TensorRtModel {
                        profile: Some(
                            crate::onnx::TensorRtProfile::of_token_model(
                                &model,
                                windows.batch_size,
                                windows.window_tokens,
                            )
                            .map_err(inference)?,
                        ),
                        fp16: manifest.precision == WolfPrecision::Fp16.as_str(),
                        cache_prefix: None,
                    })
                })
                .transpose()?;
            let cap = max_sessions(
                options.max_sessions,
                std::env::var(MAX_SESSIONS_ENV).ok().as_deref(),
            )?;
            let key = session_key(&model, backend, runtime_options, cap, tensorrt.as_ref());
            let session = crate::shared_models::shared(&key, || {
                // Sessions of one graph share the weights ONNX Runtime prepacks. ort rc.10 (the
                // macOS Intel wheel) cannot send them to another thread: each session packs its own.
                #[cfg(not(ort_rc_10))]
                let weights = ort::session::builder::PrepackedWeights::new();
                let (directory, graph) = (bundle_dir.clone(), model.clone());
                let load = move || -> Result<(Session, String), ScanError> {
                    let (builder, execution_provider) = crate::onnx::configured_session_builder(
                        backend,
                        Some(&directory),
                        runtime_options,
                        tensorrt.as_ref(),
                    )
                    .map_err(inference)?;
                    let builder = builder.with_independent_thread_pool().map_err(inference)?;
                    #[cfg(not(ort_rc_10))]
                    let builder = builder
                        .with_prepacked_weights(&weights)
                        .map_err(inference)?;
                    // A plugin execution provider (ONNX Runtime keeps the CPU provider
                    // behind it) replaces the CPU run only; a GPU provider stays as chosen.
                    let session = if execution_provider == "cpu"
                        && crate::onnx::plugin_ep().is_some()
                    {
                        let builder = crate::onnx::with_plugin_ep(builder).map_err(inference)?;
                        let model = crate::onnx::plugin_model(&graph).map_err(inference)?;
                        let dir = graph.parent().unwrap_or(&directory);
                        crate::onnx::commit_model_in(builder, &model, dir).map_err(inference)?
                    } else {
                        crate::onnx::commit_session(builder, &graph).map_err(inference)?
                    };
                    Ok((session, execution_provider))
                };
                let (first, execution_provider) = load()?;
                let limit = session_limit(&execution_provider, runtime_options, cap);
                Ok::<_, ScanError>(WolfSession {
                    sessions: session_pool::SessionPool::new(
                        first,
                        limit,
                        Box::new(move || load().map(|(session, _)| session)),
                    ),
                    execution_provider,
                })
            })?;
            let fixed_width = inference::validate_session(
                &*session.sessions.checkout(&ScanControl::default())?,
                &bundle_dir,
                windows,
                &manifest,
            )?;
            let execution_provider = session.execution_provider.clone();
            Ok((WolfBackend::Local(session), fixed_width, execution_provider))
        };
        let external_backend = |encoder: EncoderFactory<'_>| -> Result<_, ScanError> {
            crate::onnx::warmup_runtime();
            let (_, execution_provider) = crate::onnx::configured_session_builder(
                backend,
                Some(&bundle_dir),
                runtime_options,
                None,
            )
            .map_err(inference)?;
            let fixed_width = inference::validate_windows(&bundle_dir, windows, &manifest)?;
            let encoder = encoder(&EncoderTarget {
                model: &model,
                provider: &execution_provider,
                window_tokens: windows.window_tokens,
            })
            .map_err(inference)?;
            Ok((
                WolfBackend::Encoder(encoder),
                fixed_width,
                execution_provider,
            ))
        };
        // With a Triton server Wolf runs there, even when an encoder was offered.
        #[cfg(feature = "wolf-triton")]
        let (backend, fixed_width, execution_provider) = if let Some(remote) = remote {
            // Each batch as wide as its longest window, as on the CPU.
            (
                WolfBackend::Triton(remote),
                None,
                "Triton/TensorRT".to_string(),
            )
        } else if let Some(encoder) = encoder {
            external_backend(encoder)?
        } else {
            local_backend()?
        };
        #[cfg(not(feature = "wolf-triton"))]
        let (backend, fixed_width, execution_provider) = match encoder {
            Some(encoder) => external_backend(encoder)?,
            None => local_backend()?,
        };
        let mut windowing =
            WolfWindowing::new(&tokenizer_path, &manifest, &published, windows, fixed_width)?;
        windowing.share_tokenizer(
            bundle.shared_tokenizer_root.as_deref(),
            &tokenizer_path,
            &manifest.model_id,
        )?;
        let mut runner = Self {
            backend,
            windowing,
            tokenizer_path,
            manifest,
            threshold: bundle.threshold.unwrap_or(published.threshold),
            strict: published.strict,
            classes: bundle.spec.classes,
            model_path: model,
            execution_provider,
            options,
        };
        // Always execute the actual backend before declaring the scanner ready.
        runner.infer(&[], &ScanControl::default())?;
        // Integrity/reference metadata is opt-in; ordinary Ark FP16 assets need none.
        runner.verify_reference_cases()?;
        Ok(runner)
    }
    fn verify_reference_cases(&mut self) -> Result<(), ScanError> {
        if self.manifest.content_tokens != self.windowing.windows.content_tokens()
            || self.manifest.sequence_tokens != self.windowing.windows.window_tokens
        {
            // Manifests of another window still verify file integrity, but
            // their references are not evidence for this profile.
            log::debug!("Wolf references skipped for a different execution profile");
            return Ok(());
        }
        for case in self.manifest.parity_cases.clone() {
            if case.token_ids.len() > self.windowing.windows.content_tokens() {
                continue;
            }
            if !case.expected_logit.is_finite() {
                return Err(ScanError::Asset("non-finite reference logit".into()));
            }
            if let Some(text) = &case.text {
                let mut actual_tokens = Vec::new();
                self.windowing
                    .tokenizer
                    .visit_tokens(text, |token| {
                        actual_tokens.push(token.id);
                        Ok(())
                    })
                    .map_err(asset)?;
                if actual_tokens != case.token_ids {
                    return Err(ScanError::Asset(
                        "compact tokenizer differs from reference text token IDs".into(),
                    ));
                }
            }
            let actual = self.infer(&case.token_ids, &ScanControl::default())?;
            if (actual - case.expected_logit).abs()
                > self.manifest.logit_tolerance
                    + self.manifest.relative_tolerance * case.expected_logit.abs()
                || (crate::aggregation::sigmoid(actual)
                    - crate::aggregation::sigmoid(case.expected_logit))
                .abs()
                    > self.manifest.probability_tolerance
            {
                return Err(ScanError::Asset(format!(
                    "Wolf parity mismatch: {actual} versus {}",
                    case.expected_logit
                )));
            }
        }
        // Document references also depend on the overlap they were recorded
        // with. Short raw-logit/tokenizer references above remain valid for
        // custom batching.
        if self.windowing.windows.overlap_tokens != self.manifest.overlap_tokens
            || self.windowing.windows.batch_size != 1
        {
            return Ok(());
        }
        for case in self.manifest.document_cases.clone() {
            let actual = self.scan(&case.text)?;
            if !case.expected_logit.is_finite()
                || actual.windows != case.windows
                || (actual.document_logit - case.expected_logit).abs()
                    > self.manifest.logit_tolerance
                        + self.manifest.relative_tolerance * case.expected_logit.abs()
                || (actual.attack_probability - crate::aggregation::sigmoid(case.expected_logit))
                    .abs()
                    > self.manifest.probability_tolerance
            {
                return Err(ScanError::Asset(
                    "Wolf document tokenization/pooling differs from reference".into(),
                ));
            }
        }
        Ok(())
    }
    /// Change the decision threshold without loading or warming another session.
    /// Internal (tests); set `wolf.threshold` instead. It becomes
    /// crate-internal in 0.3.0.
    #[doc(hidden)]
    pub fn set_threshold(&mut self, threshold: f64) -> Result<(), ScanError> {
        validate_threshold(threshold)?;
        self.threshold = threshold;
        Ok(())
    }

    pub fn execution_provider(&self) -> &str {
        &self.execution_provider
    }

    pub fn precision(&self) -> &str {
        &self.manifest.precision
    }

    /// The client of the Triton server the runner runs on, `None` when it runs in process.
    #[cfg(feature = "wolf-triton")]
    pub fn triton_client(&self) -> Option<&TritonClient> {
        match &self.backend {
            WolfBackend::Triton(remote) => Some(remote.client()),
            _ => None,
        }
    }

    pub fn model_id(&self) -> &str {
        &self.manifest.model_id
    }

    pub fn model_path(&self) -> &Path {
        &self.model_path
    }

    pub fn scan(&self, text: &str) -> Result<WolfResult, ScanError> {
        self.scan_inner(text, &ScanControl::default(), None)
    }

    /// Scan with cooperative cancellation and termination of active ONNX runs.
    pub fn scan_with_control(
        &self,
        text: &str,
        control: &ScanControl,
    ) -> Result<WolfResult, ScanError> {
        self.scan_inner(text, control, None)
    }

    /// Emit a start update and one update per window without retaining chunk outputs.
    /// Counting tokens first provides exact totals and uses bounded tokenizer memory.
    pub fn scan_with_progress(
        &self,
        text: &str,
        progress: &mut dyn FnMut(WolfProgress),
    ) -> Result<WolfResult, ScanError> {
        self.scan_inner(text, &ScanControl::default(), Some(progress))
    }

    pub fn scan_with_progress_and_control(
        &self,
        text: &str,
        control: &ScanControl,
        progress: &mut dyn FnMut(WolfProgress),
    ) -> Result<WolfResult, ScanError> {
        self.scan_inner(text, control, Some(progress))
    }

    /// Tokenize with the process-wide full mmBERT tokenizer at `full_json` and feed the
    /// model its ids through a fixed remap to this bundle's pruned vocabulary, built
    /// here once. Returns the number of full-vocabulary ids outside the bundle's
    /// vocabulary. The bundle must ship its `tokenizer.json`.
    pub fn use_shared_tokenizer(&mut self, full_json: &Path) -> Result<usize, ScanError> {
        self.windowing
            .use_shared_tokenizer(full_json, &self.tokenizer_path)
    }

    /// Go back to the bundle's own tokenizer; tests compare it with the shared one.
    #[cfg(test)]
    fn use_bundle_tokenizer(&mut self) {
        self.windowing.shared = None;
    }

    /// Whether the runner tokenizes with the process-wide shared full tokenizer.
    #[cfg(all(test, unix))] // only the Unix-only cache-layout test asks
    fn uses_shared_tokenizer(&self) -> bool {
        self.windowing.shared.is_some()
    }

    /// Scanned tokens outside the model's vocabulary since [`Self::use_shared_tokenizer`].
    pub fn outside_tokens(&self) -> u64 {
        self.windowing.shared.as_ref().map_or(0, |shared| {
            shared
                .outside_tokens
                .load(std::sync::atomic::Ordering::Relaxed)
        })
    }

    /// The tokenizer the injection L1 model's chunks in front of this runner
    /// count tokens with ([`WolfTokenizer`]): the full mmBERT tokenizer
    /// (Wolf Small's; the shared one of a pruned vocabulary).
    pub fn chunk_tokenizer(&self) -> WolfTokenizer {
        WolfTokenizer(Arc::clone(
            self.windowing
                .shared
                .as_ref()
                .map_or(&self.windowing.tokenizer, |shared| &shared.tokenizer),
        ))
    }

    /// The runner's windows, model inputs and pooling, to cut a text as the runner does
    /// without running it.
    pub fn windowing(&self) -> &WolfWindowing {
        &self.windowing
    }

    fn scan_inner(
        &self,
        text: &str,
        control: &ScanControl,
        progress: Option<&mut dyn FnMut(WolfProgress)>,
    ) -> Result<WolfResult, ScanError> {
        control.check()?;
        let mut pool = ClassPool::new(self.windowing.temperature);
        let parallel = self.parallel_batches();
        // With progress or batches on several sessions, the text is tokenized once into its
        // windows, which gives their count before the first one runs; without, the windows
        // stream from the tokenizer.
        if progress.is_some() || parallel > 1 {
            let windows = self.windowing.token_windows(text, control)?;
            let total = windows.len() as u64;
            // Batches of at most the batch size, few enough that every session gets one.
            let batch_size = windows
                .len()
                .div_ceil(parallel)
                .clamp(1, self.windowing.windows.batch_size);
            if windows.len() > batch_size {
                self.pool_in_parallel(
                    &windows, batch_size, parallel, &mut pool, total, control, progress,
                )?;
            } else {
                self.windowing.pool_windows(
                    &windows,
                    &mut pool,
                    total,
                    control,
                    progress,
                    |batch, control| self.infer_windows(batch, control),
                )?;
            }
            return self.document_result(&pool, control);
        }
        let mut windows = windows::Windows::new(self.windowing.windows);
        let mut batch = Vec::new();
        let scanned = self.windowing.visit_model_ids(text, |id, _| {
            control.check().map_err(|e| e.to_string())?;
            if let Some(window) = windows.push(id) {
                batch.push(window);
                if batch.len() == self.windowing.windows.batch_size {
                    self.consume_batch(&batch, control, &mut pool)
                        .map_err(|e| e.to_string())?;
                    batch.clear();
                }
            }
            Ok(())
        });
        control.check()?;
        scanned.map_err(inference)?;
        if let Some(window) = windows.finish() {
            batch.push(window);
        }
        if !batch.is_empty() {
            self.consume_batch(&batch, control, &mut pool)?;
        }
        self.document_result(&pool, control)
    }

    /// How many window batches of one scan run at once: one unless `execution.parallel_windows`
    /// is on; then on a local session as many as its graph loads sessions ([`session_limit`]:
    /// the cores on the CPU, one on an accelerator), and one on an encoder or Triton, which
    /// batch the windows themselves.
    fn parallel_batches(&self) -> usize {
        match &self.backend {
            WolfBackend::Local(local) if self.options.parallel_windows => local.sessions.limit(),
            _ => 1,
        }
    }

    /// The two logits of each window of `batch` ([`Self::infer_batch`]).
    fn infer_windows(
        &self,
        batch: &[WolfWindow],
        control: &ScanControl,
    ) -> Result<Vec<[f64; 2]>, ScanError> {
        let ids: Vec<&[u32]> = batch.iter().map(|window| &window.ids[..]).collect();
        self.infer_batch(&ids, control)
    }

    /// [`WolfWindowing::pool_windows`] over `windows` in batches of `batch_size`, with up to
    /// `parallel` batches inferred at once, each on a session of its own: the answers enter
    /// `pool` (and `progress`) in window order, as one batch after another would give them.
    #[allow(clippy::too_many_arguments)]
    fn pool_in_parallel(
        &self,
        windows: &[WolfWindow],
        batch_size: usize,
        parallel: usize,
        pool: &mut ClassPool,
        total: u64,
        control: &ScanControl,
        progress: Option<&mut dyn FnMut(WolfProgress)>,
    ) -> Result<(), ScanError> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let windowing = self.windowing.with_batch_size(batch_size);
        let batches: Vec<&[WolfWindow]> = windows.chunks(batch_size).collect();
        let (next, stop) = (AtomicUsize::new(0), AtomicBool::new(false));
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            for _ in 0..parallel.min(batches.len()) {
                let (sent, batches, next, stop) = (sent.clone(), &batches, &next, &stop);
                scope.spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(batch) = batches.get(index) else {
                            break;
                        };
                        if sent
                            .send((index, self.infer_windows(batch, control)))
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
            drop(sent);
            // Answers that arrived before the batches in front of them.
            let mut early = std::collections::HashMap::new();
            let mut index = 0;
            let pooled = windowing.pool_windows(windows, pool, total, control, progress, |_, _| {
                let logits = loop {
                    if let Some(logits) = early.remove(&index) {
                        break logits;
                    }
                    let (at, logits) = received
                        .recv()
                        .map_err(|_| inference("a Wolf batch ended without an answer"))?;
                    early.insert(at, logits);
                };
                index += 1;
                logits
            });
            // An error stops the batches not yet started; the scope waits for the running ones.
            stop.store(true, Ordering::Relaxed);
            pooled
        })
    }

    /// The document result over the windows pooled in `pool`: Core's
    /// smoothmax document decision ([`crate::aggregation::PooledWindows::decide`]),
    /// the one a host that split a text applies to all parts.
    fn document_result(
        &self,
        pool: &ClassPool,
        control: &ScanControl,
    ) -> Result<WolfResult, ScanError> {
        control.check()?;
        let pooled =
            crate::aggregation::PooledWindows::of(pool, self.threshold, self.strict, self.classes);
        let decision = crate::aggregation::PooledWindows::decide([&pooled]).map_err(inference)?;
        Ok(WolfResult {
            document_logit: decision.logit,
            attack_probability: decision.probability,
            threshold: self.threshold,
            matched: decision.matched,
            windows: decision.windows,
            model_id: self.manifest.model_id.clone(),
            revision: self.manifest.revision.clone(),
            precision: self.manifest.precision.clone(),
            pooled,
        })
    }
    /// The decision threshold this runner detects at.
    pub fn threshold(&self) -> f64 {
        self.threshold
    }

    /// The window and batch configuration this session was requested with;
    /// unset sizes run with the bundle's published ones.
    pub fn execution_options(&self) -> L3WindowOptions {
        self.options
    }

    /// The streaming scan's batch of window ids into `pool`.
    fn consume_batch(
        &self,
        batch: &[Vec<u32>],
        control: &ScanControl,
        pool: &mut ClassPool,
    ) -> Result<(), ScanError> {
        let ids: Vec<&[u32]> = batch.iter().map(Vec::as_slice).collect();
        for logits in self.infer_batch(&ids, control)? {
            control.check()?;
            pool.push(logits).map_err(inference)?;
        }
        Ok(())
    }

    /// The injection-minus-benign logit of one window.
    fn infer(&self, tokens: &[u32], control: &ScanControl) -> Result<f64, ScanError> {
        let [benign, injection] = self.infer_batch(&[tokens], control)?[0];
        Ok(injection - benign)
    }
}

impl WolfWindowing {
    /// Wolf's windows of `text`, as [`WolfRunner::scan`] cuts them (window and overlap from
    /// the runner's options), each with its model ids and the bytes of `text` it covers.
    pub fn token_windows(
        &self,
        text: &str,
        control: &ScanControl,
    ) -> Result<Vec<WolfWindow>, ScanError> {
        control.check()?;
        let mut tokens = Vec::new();
        let visited = self.visit_model_ids(text, |id, bytes| {
            control.check().map_err(|e| e.to_string())?;
            tokens.push((id, bytes));
            Ok(())
        });
        control.check()?;
        visited.map_err(inference)?;
        Ok(windows::with_bytes(tokens, self.windows))
    }

    /// Wolf's windows of a text from its token stream, each token's id in
    /// `ids` and its bytes in `offsets` ([`WolfTokenizer::tokens`] of a
    /// tokenizer this windowing reads with, [`Self::reads_with`]): the windows
    /// [`Self::token_windows`] cuts from the text, without tokenizing it
    /// again. An error when `ids` and `offsets` differ in length.
    pub fn stream_windows(
        &self,
        ids: &[u32],
        offsets: &[std::ops::Range<usize>],
        control: &ScanControl,
    ) -> Result<Vec<WolfWindow>, ScanError> {
        control.check()?;
        if ids.len() != offsets.len() {
            return Err(inference("the token stream has not one byte range per id"));
        }
        let mut model = Vec::with_capacity(ids.len());
        self.model_ids(
            |push| {
                ids.iter()
                    .zip(offsets)
                    .try_for_each(|(id, bytes)| push(*id, bytes.clone()))
            },
            |id, bytes| {
                model.push((id, bytes));
                Ok(())
            },
        )
        .map_err(inference)?;
        Ok(windows::with_bytes(model, self.windows))
    }

    /// Whether this windowing reads text with `tokenizer` (the same
    /// instance), so that tokenizer's stream ([`WolfTokenizer::tokens`])
    /// gives the windows of the text ([`Self::stream_windows`]).
    pub fn reads_with(&self, tokenizer: &WolfTokenizer) -> bool {
        Arc::ptr_eq(self.reading_tokenizer(), &tokenizer.0)
    }

    /// The tokenizer that reads the text: the shared one of a pruned vocabulary, else the
    /// bundle's own.
    fn reading_tokenizer(&self) -> &Arc<MmbertPairTokenizer> {
        self.shared
            .as_ref()
            .map_or(&self.tokenizer, |shared| &shared.tokenizer)
    }

    /// Visit the model ids of `text` with the bytes each covers ([`Self::model_ids`]).
    fn visit_model_ids(
        &self,
        text: &str,
        visitor: impl FnMut(u32, std::ops::Range<usize>) -> Result<(), String>,
    ) -> Result<(), String> {
        let reading = self.reading_tokenizer();
        self.model_ids(
            |push| reading.visit_tokens(text, |token| push(token.id, token.start..token.end)),
            visitor,
        )
    }

    /// Visit the model ids of the tokens `visit` gives (the reading tokenizer's,
    /// [`Self::reading_tokenizer`]) with the bytes each covers: unchanged for the bundle
    /// tokenizer, through the remap for the shared one, counting tokens outside the model's
    /// vocabulary.
    fn model_ids(
        &self,
        visit: impl FnOnce(
            &mut dyn FnMut(u32, std::ops::Range<usize>) -> Result<(), String>,
        ) -> Result<(), String>,
        mut visitor: impl FnMut(u32, std::ops::Range<usize>) -> Result<(), String>,
    ) -> Result<(), String> {
        let Some(shared) = &self.shared else {
            return visit(&mut visitor);
        };
        let mut remapper =
            crate::ml::pruned_vocab::PieceRemapper::new(&shared.remap, &self.tokenizer);
        visit(&mut |id, bytes| remapper.push(id, bytes, &mut visitor))?;
        remapper.finish(&mut visitor)?;
        shared.outside_tokens.fetch_add(
            remapper.stats.outside_tokens,
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(())
    }

    /// Temperature of the class-wise smoothmax over the windows (the bundle's `POOLING.json`).
    pub fn temperature(&self) -> f64 {
        self.temperature
    }

    /// Wolf's windowing of the bundle of `config` without its model graph, as
    /// [`WolfTokenizer::load`] reads the bundle: the windows of `config.execution` and the
    /// tokenizer a runner of `config` scans with. A host reads text with it where it runs a
    /// part of Wolf's model itself (exit 0 of a layered NTDB engine).
    pub fn load(config: &WolfConfig) -> Result<Self, ScanError> {
        config.validate()?;
        let dir = config.dir(None)?;
        let published = Published::read(&dir)?;
        let windows = config
            .execution
            .resolve(published.window_tokens, published.overlap_tokens)?;
        let manifest =
            assets::manifest_without_graph_at(&dir, config.model.spec(), config.precision)?;
        let tokenizer_path = bundle_tokenizer_path(&dir, &manifest)?;
        let fixed_width = inference::validate_windows(&dir, windows, &manifest)?;
        let mut windowing =
            Self::new(&tokenizer_path, &manifest, &published, windows, fixed_width)?;
        windowing.share_tokenizer(
            config.shared_tokenizer_root()?.as_deref(),
            &tokenizer_path,
            &manifest.model_id,
        )?;
        Ok(windowing)
    }

    /// The windowing of a bundle with its own tokenizer at `tokenizer_path`.
    fn new(
        tokenizer_path: &Path,
        manifest: &WolfManifest,
        published: &Published,
        windows: WolfWindows,
        fixed_width: Option<usize>,
    ) -> Result<Self, ScanError> {
        Ok(Self {
            tokenizer: crate::ml::tokenizer_store::global_tokenizer_store()
                .load_mmbert(tokenizer_path)
                .map_err(asset)?,
            shared: None,
            pad_id: manifest.pad_id,
            temperature: published.temperature,
            windows,
            fixed_width,
        })
    }

    /// The same windows and tokenizer, with `batch_size` windows per batch.
    pub fn with_batch_size(&self, batch_size: usize) -> Self {
        let mut windowing = self.clone();
        windowing.windows.batch_size = batch_size.max(1);
        windowing
    }

    /// A model on a pruned vocabulary (Edge, its own tokenizer at `tokenizer_path`)
    /// tokenizes with the process-wide shared full tokenizer below the cache root `root`
    /// through the remap, so one tokenizer instance serves every model of the process.
    /// Without the prepared shared copy it keeps its own tokenizer.
    fn share_tokenizer(
        &mut self,
        root: Option<&Path>,
        tokenizer_path: &Path,
        model_id: &str,
    ) -> Result<(), ScanError> {
        let Some(root) = root else {
            return Ok(());
        };
        let Some(full_json) = shared_tokenizer_json(root, tokenizer_path) else {
            log::warn!(
                "{model_id} keeps its own tokenizer: the shared mmBERT tokenizer is not prepared at {}",
                crate::model_assets::MMBERT_TOKENIZER.path(root).display()
            );
            return Ok(());
        };
        let outside = self.use_shared_tokenizer(&full_json, tokenizer_path)?;
        log::debug!(
            "{model_id} tokenizes with the shared mmBERT tokenizer; {outside} full ids are outside its vocabulary"
        );
        Ok(())
    }

    /// [`WolfRunner::use_shared_tokenizer`] for the bundle's own tokenizer at
    /// `tokenizer_path`.
    fn use_shared_tokenizer(
        &mut self,
        full_json: &Path,
        tokenizer_path: &Path,
    ) -> Result<usize, ScanError> {
        let tokenizer = load_full_tokenizer(full_json)?;
        let remap = crate::ml::pruned_vocab::PrunedVocabRemap::load_or_build(
            full_json,
            &tokenizer_path.with_extension("json"),
            &self.tokenizer,
        )
        .map_err(asset)?;
        let outside = remap.outside_count();
        self.shared = Some(SharedTokenizer {
            tokenizer,
            remap: Arc::new(remap),
            outside_tokens: std::sync::atomic::AtomicU64::new(0),
        });
        Ok(outside)
    }

    /// Wolf's loop over `windows` of a document, as a runner scans one: in batches of the
    /// batch size, the two logits (benign, attack) `infer` gives for each window of a batch,
    /// in order, go into `pool`, which may already hold the answers of chunks a layer before
    /// answered (see [`crate::cascade::ChunkLogits::pool`]). `progress` gets the windows in
    /// `pool` of `total_windows` and the running document logit: once before the first batch
    /// and after every window.
    pub fn pool_windows(
        &self,
        windows: &[WolfWindow],
        pool: &mut ClassPool,
        total_windows: u64,
        control: &ScanControl,
        mut progress: Option<&mut dyn FnMut(WolfProgress)>,
        mut infer: impl FnMut(&[WolfWindow], &ScanControl) -> Result<Vec<[f64; 2]>, ScanError>,
    ) -> Result<(), ScanError> {
        control.check()?;
        let mut report = |pool: &ClassPool| {
            if let Some(callback) = progress.as_mut() {
                callback(WolfProgress {
                    windows: pool.count(),
                    total_windows,
                    document_logit: pool.logit(),
                });
            }
        };
        report(pool);
        for batch in windows.chunks(self.windows.batch_size) {
            let logits = infer(batch, control)?;
            if logits.len() != batch.len() {
                return Err(inference("a Wolf batch gave a wrong number of rows"));
            }
            for logits in logits {
                control.check()?;
                pool.push(logits).map_err(inference)?;
                report(pool);
            }
        }
        Ok(())
    }
}

/// The bundle's model graph named by `manifest`, checked against its hash when the manifest
/// carries integrity metadata.
fn bundle_model_path(bundle_dir: &Path, manifest: &WolfManifest) -> Result<PathBuf, ScanError> {
    if manifest.model.blake3.is_empty() {
        Ok(bundle_dir.join(&manifest.model.path))
    } else {
        verified_file(bundle_dir, &manifest.model)
    }
}

fn asset(error: impl std::fmt::Display) -> ScanError {
    ScanError::Asset(error.to_string())
}
fn inference(error: impl std::fmt::Display) -> ScanError {
    ScanError::Inference(error.to_string())
}
fn default_probability_tolerance() -> f64 {
    0.005
}

#[cfg(not(ort_rc_10))]
fn session_input_names(session: &Session) -> Vec<String> {
    session
        .inputs()
        .iter()
        .map(|i| i.name().to_string())
        .collect()
}
#[cfg(ort_rc_10)]
fn session_input_names(session: &Session) -> Vec<String> {
    session.inputs.iter().map(|i| i.name.clone()).collect()
}

pub(crate) fn validate_threshold(threshold: f64) -> Result<(), ScanError> {
    if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
        return Err(ScanError::Config("Wolf threshold must be in [0,1]".into()));
    }
    Ok(())
}

impl WolfConfig {
    /// Refuse a threshold outside `[0,1]`, invalid window sizes, an
    /// unknown `auto` precision override and, in a build without the
    /// `wolf-triton` feature, a `triton` key it would ignore.
    pub fn validate(&self) -> Result<(), ScanError> {
        #[cfg(not(feature = "wolf-triton"))]
        if self.triton != TritonConfig::default() {
            return Err(ScanError::Config(
                "wolf.triton needs a build with Triton support (the wolf-triton feature)".into(),
            ));
        }
        self.threshold.map_or(Ok(()), validate_threshold)?;
        self.execution.validate()?;
        self.precision.resolve().map(drop)
    }

    pub fn new(bundle_dir: impl Into<PathBuf>, threshold: f64) -> Self {
        Self {
            bundle_dir: Some(bundle_dir.into()),
            threshold: Some(threshold),
            ..Self::default()
        }
    }

    /// The model graph a local runner of this config loads, checked against its hash when
    /// the bundle's manifest carries integrity metadata: what a host cuts a part of Wolf's
    /// model from ([`WolfWindowing::load`] reads its windows).
    pub fn model_path(&self) -> Result<PathBuf, ScanError> {
        let (dir, manifest) = self.bundle_manifest()?;
        bundle_model_path(&dir, &manifest)
    }

    /// [`Self::model_path`], only when the bundle holds the configured model at its pinned
    /// revision: the revision of its integrity manifest, or else the marker Core's model cache
    /// writes once the pinned files are in place. What a model named after the pin
    /// (`wolf_triton_model`) is built from; a local export or an earlier pin is refused.
    pub fn pinned_model_path(&self) -> Result<PathBuf, ScanError> {
        let (dir, manifest) = self.bundle_manifest()?;
        let spec = self.model.spec();
        if manifest.revision != spec.revision {
            return Err(asset(format!(
                "Wolf bundle {} holds {} at revision {}, not at the pinned {}",
                dir.display(),
                spec.id,
                manifest.revision,
                spec.revision
            )));
        }
        bundle_model_path(&dir, &manifest)
    }

    /// The bundle directory and its asset manifest at the configured precision.
    fn bundle_manifest(&self) -> Result<(PathBuf, WolfManifest), ScanError> {
        self.validate()?;
        let dir = self.dir(None)?;
        let manifest = asset_manifest_at(&dir, self.model.spec(), self.precision)?;
        Ok((dir, manifest))
    }

    /// The model cache root whose shared full mmBERT tokenizer
    /// ([`crate::model_assets::MMBERT_TOKENIZER`]) a model on a pruned copy of it
    /// (Edge) tokenizes with: the default root, or the root of a `bundle_dir` in the
    /// cache layout (`<root>/wolf/<model id>`). `None` for the models that ship the full
    /// tokenizer themselves and for a bundle outside the cache layout.
    pub fn shared_tokenizer_root(&self) -> Result<Option<PathBuf>, ScanError> {
        if self.model != WolfModel::Edge {
            return Ok(None);
        }
        let Some(dir) = &self.bundle_dir else {
            return crate::warmup::model_cache_root(None).map(Some);
        };
        Ok(dir
            .parent()
            .and_then(Path::parent)
            .filter(|root| crate::warmup::wolf_bundle_dir(root, self.model) == *dir)
            .map(Path::to_path_buf))
    }

    /// The bundle directory: `bundle_dir`, else the model's directory below
    /// the model cache root `root` (unset: the default cache root).
    pub fn dir(&self, root: Option<&Path>) -> Result<PathBuf, ScanError> {
        crate::warmup::bundle_dir_or_default(self.bundle_dir.as_deref(), root, |root| {
            crate::warmup::wolf_bundle_dir(root, self.model)
        })
    }

    /// This config with its bundle directory resolved ([`Self::dir`]).
    pub fn resolved(&self, root: Option<&Path>) -> Result<Self, ScanError> {
        Ok(Self {
            bundle_dir: Some(self.dir(root)?),
            ..self.clone()
        })
    }
}
