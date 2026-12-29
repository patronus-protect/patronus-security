//! Shared ONNX Runtime initialization and provider/session selection.
mod external_data;
pub mod proto;
mod tensorrt;
mod u8u8;

#[cfg(any(test, feature = "test-util"))]
pub use external_data::testing;
pub use external_data::{copy_graph, external_data_path, externalize_weights, has_inline_weights};
pub use tensorrt::{ProfileDim, TensorRtModel, TensorRtProfile};

use crate::{ExecutionBackend, OnnxRuntimeOptions};
#[cfg(ort_rc_10)]
use provider_api::CPUExecutionProvider;
use provider_api::ExecutionProvider;
#[cfg(not(ort_rc_10))]
use provider_api::CPU as CPUExecutionProvider;
// ORT rc.13 moved provider builders into `ep` and shortened their names.
// The rc.10 wheel path still uses the previous public module and names.
#[cfg(not(ort_rc_10))]
use ort::ep as provider_api;
#[cfg(ort_rc_10)]
use ort::execution_providers as provider_api;
use ort::{
    environment::GlobalThreadPoolOptions,
    session::{
        builder::{GraphOptimizationLevel, SessionBuilder},
        Session,
    },
};
#[cfg(feature = "onnx-coreml")]
use provider_api::ArbitrarilyConfigurableExecutionProvider;
#[cfg(all(feature = "onnx-cuda", ort_rc_10))]
use provider_api::CUDAExecutionProvider;
#[cfg(all(feature = "onnx-coreml", not(ort_rc_10)))]
use provider_api::CoreML as CoreMLExecutionProvider;
#[cfg(all(feature = "onnx-coreml", ort_rc_10))]
use provider_api::CoreMLExecutionProvider;
#[cfg(all(feature = "onnx-directml", not(ort_rc_10)))]
use provider_api::DirectML as DirectMLExecutionProvider;
#[cfg(all(feature = "onnx-directml", ort_rc_10))]
use provider_api::DirectMLExecutionProvider;
use provider_api::ExecutionProviderDispatch;
#[cfg(all(feature = "onnx-tensorrt", not(ort_rc_10)))]
use provider_api::TensorRT as TensorRTExecutionProvider;
#[cfg(all(feature = "onnx-tensorrt", ort_rc_10))]
use provider_api::TensorRTExecutionProvider;
#[cfg(all(feature = "onnx-cuda", not(ort_rc_10)))]
use provider_api::CUDA as CUDAExecutionProvider;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
static ACTIVE_EXECUTION_PROVIDERS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();

fn record_active_provider(provider: &str) {
    ACTIVE_EXECUTION_PROVIDERS
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .expect("active execution provider mutex poisoned")
        .insert(provider.to_string());
}

/// ONNX Runtime providers compiled into and discoverable by this process.
pub fn available_execution_providers() -> Vec<String> {
    let providers = vec!["cpu".to_string()];
    #[cfg(feature = "onnx-cuda")]
    let mut providers = providers;
    // rc.14 made availability an associated function of the provider type.
    #[cfg(all(feature = "onnx-cuda", ort_rc_10))]
    let available = CUDAExecutionProvider::default().is_available();
    #[cfg(all(feature = "onnx-cuda", not(ort_rc_10)))]
    let available = <CUDAExecutionProvider as ExecutionProvider>::is_available();
    #[cfg(feature = "onnx-cuda")]
    if available.unwrap_or(false) {
        providers.push("cuda".to_string());
    }
    providers
}

/// Providers successfully registered by warmed model sessions.
pub fn active_execution_providers() -> Vec<String> {
    ACTIVE_EXECUTION_PROVIDERS
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .expect("active execution provider mutex poisoned")
        .iter()
        .cloned()
        .collect()
}

/// Environment variable with the path of an ONNX Runtime plugin execution provider library
/// (for example the Patronus Runtime Engine) that Wolf's sessions and Ark's layered-exit segments
/// try first. Unset: they run on ONNX Runtime's CPU provider only.
pub const EP_LIBRARY_ENV: &str = "PATRONUS_ORT_EP_LIBRARY";
/// Environment variable with the name of the execution provider inside [`EP_LIBRARY_ENV`]'s
/// library, as ONNX Runtime lists its devices ([`DEFAULT_EP_NAME`] when unset).
pub const EP_NAME_ENV: &str = "PATRONUS_ORT_EP_NAME";
/// The execution provider name of the Patronus Runtime Engine.
pub const DEFAULT_EP_NAME: &str = "PatronusExecutionProvider";
/// The Patronus Runtime Engine's limit (MiB) up to which it keeps a run's working memory for the
/// next run, per thread that runs it. Its default on Linux and macOS is 0: every run frees its
/// buffers and the next allocates and touches them again, once per segment of a layered-exit
/// model. Ark sets [`ENGINE_KEEP_MB`] when the variable is unset.
pub const ENGINE_KEEP_MB_ENV: &str = "PATRONUS_EP_KEEP_MB";
/// The working memory Ark lets the engine keep: more than one run of 8 windows of 2048 tokens
/// needs. Measured with Wolf Small on 4 threads (Intel Xeon 8488C, 2048 tokens, 4 rows): four
/// segments took 3,069 ms against 2,585 ms for the whole model when the engine freed its buffers,
/// 2,491 against 2,498 ms when it kept them.
pub const ENGINE_KEEP_MB: &str = "4096";

/// A plugin execution provider library and the provider it registers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEp {
    pub library: PathBuf,
    pub name: String,
}

impl PluginEp {
    /// The plugin of the two settings; `None` without a library path. An empty name is unset.
    pub fn from_values(library: Option<OsString>, name: Option<String>) -> Option<Self> {
        let library = library.filter(|library| !library.is_empty())?;
        let name = name
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| DEFAULT_EP_NAME.to_string());
        Some(Self {
            library: library.into(),
            name,
        })
    }
}

/// The process's plugin: settled once, by [`configure_plugin_ep`] or at the first [`plugin_ep`].
static PLUGIN: OnceLock<Option<PluginEp>> = OnceLock::new();

/// The plugin of [`EP_LIBRARY_ENV`] and [`EP_NAME_ENV`].
fn plugin_from_env() -> Option<PluginEp> {
    PluginEp::from_values(
        std::env::var_os(EP_LIBRARY_ENV),
        std::env::var(EP_NAME_ENV).ok(),
    )
}

/// The process's plugin execution provider: the one [`configure_plugin_ep`] set, else the one
/// [`EP_LIBRARY_ENV`] and [`EP_NAME_ENV`] name; settled once per process, as ONNX Runtime
/// registers a library on its environment once, too.
pub fn plugin_ep() -> Option<&'static PluginEp> {
    PLUGIN.get_or_init(plugin_from_env).as_ref()
}

/// Make `plugin` the process's plugin execution provider, before the first session that would
/// take it. The environment variables still win: with [`EP_LIBRARY_ENV`] set, `plugin` is
/// ignored with a warning. Refused once the process settled on another plugin, or on none.
pub fn configure_plugin_ep(plugin: PluginEp) -> Result<(), String> {
    settle_plugin(&PLUGIN, plugin_from_env(), plugin)
}

fn settle_plugin(
    slot: &OnceLock<Option<PluginEp>>,
    from_env: Option<PluginEp>,
    plugin: PluginEp,
) -> Result<(), String> {
    let env_set = from_env.is_some();
    let settled = slot.get_or_init(|| from_env.or_else(|| Some(plugin.clone())));
    match settled {
        Some(settled) if *settled == plugin => Ok(()),
        Some(settled) if env_set => {
            log::warn!(
                "{EP_LIBRARY_ENV} ({}) wins over the configured plugin {}",
                settled.library.display(),
                plugin.library.display()
            );
            Ok(())
        }
        settled => Err(format!(
            "the plugin execution provider {} cannot be set: this process already runs {}",
            plugin.library.display(),
            settled.as_ref().map_or_else(
                || "without one".to_string(),
                |settled| settled.library.display().to_string()
            )
        )),
    }
}

/// `builder` with the configured plugin execution provider ([`plugin_ep`]) in front of the CPU
/// provider; unchanged when none is set. ONNX Runtime keeps the CPU provider for every node the
/// plugin does not take, so a graph the plugin refuses runs there, as without it. A library that
/// does not load, or that offers no device of the configured name, is an error, not a silent
/// fall back to the CPU.
pub fn with_plugin_ep(builder: SessionBuilder) -> Result<SessionBuilder, String> {
    match plugin_ep() {
        Some(plugin) => attach_plugin_ep(builder, plugin),
        None => Ok(builder),
    }
}

/// The wheel path on ort rc.10 has no plugin execution provider API.
#[cfg(ort_rc_10)]
fn attach_plugin_ep(_: SessionBuilder, plugin: &PluginEp) -> Result<SessionBuilder, String> {
    Err(format!(
        "{EP_LIBRARY_ENV}: {} needs a build on ort rc.13 or newer",
        plugin.library.display()
    ))
}

#[cfg(not(ort_rc_10))]
fn attach_plugin_ep(builder: SessionBuilder, plugin: &PluginEp) -> Result<SessionBuilder, String> {
    let environment = environment().map_err(|error| error.to_string())?;
    register_plugin_library(environment, plugin)?;
    let devices = environment
        .devices()
        .filter(|device| device.ep().is_ok_and(|name| name == plugin.name))
        .collect::<Vec<_>>();
    if devices.is_empty() {
        return Err(format!(
            "{} registered no execution provider named {} ({EP_NAME_ENV})",
            plugin.library.display(),
            plugin.name
        ));
    }
    let builder = builder
        .with_devices(devices, None)
        .map_err(|error| format!("execution provider {} failed: {error}", plugin.name))?;
    record_active_provider(&plugin.name);
    Ok(builder)
}

/// Registers `plugin`'s library on `environment`, once per name.
#[cfg(not(ort_rc_10))]
fn register_plugin_library(
    environment: &ort::environment::Environment,
    plugin: &PluginEp,
) -> Result<(), String> {
    static REGISTERED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let mut registered = REGISTERED.lock().map_err(|error| error.to_string())?;
    if registered.contains(&plugin.name) {
        return Ok(());
    }
    if !plugin.library.is_file() {
        return Err(format!(
            "{EP_LIBRARY_ENV}: {} is not a file",
            plugin.library.display()
        ));
    }
    if let Some(value) = engine_keep_mb(plugin, std::env::var_os(ENGINE_KEEP_MB_ENV).is_some()) {
        // Before the library loads: the engine reads it once, at its first run.
        std::env::set_var(ENGINE_KEEP_MB_ENV, value);
    }
    environment
        .register_ep_library(plugin.name.clone(), &plugin.library)
        .map_err(|error| {
            let error = error.to_string();
            format!(
                "{EP_LIBRARY_ENV}: {} did not load ({}): {error}",
                plugin.library.display(),
                load_hint(&error)
            )
        })?;
    registered.insert(plugin.name.clone());
    Ok(())
}

/// What most likely kept a plugin library from loading, by the loader's `error`: a C library
/// older than the one it was built for, else an ONNX Runtime too old for the plugin (a build
/// that loads its own through `ORT_DYLIB_PATH`).
#[cfg_attr(ort_rc_10, allow(dead_code))]
fn load_hint(error: &str) -> &'static str {
    if error.contains("GLIBC_") {
        "the system's glibc is older than the library needs"
    } else {
        "the Patronus Runtime Engine needs ONNX Runtime 1.31 or newer"
    }
}

/// The value Ark sets [`ENGINE_KEEP_MB_ENV`] to before it registers `plugin`: [`ENGINE_KEEP_MB`]
/// for the Patronus Runtime Engine; `None` for another provider, or when the variable `is_set`.
#[cfg_attr(ort_rc_10, allow(dead_code))]
fn engine_keep_mb(plugin: &PluginEp, is_set: bool) -> Option<&'static str> {
    (plugin.name == DEFAULT_EP_NAME && !is_set).then_some(ENGINE_KEEP_MB)
}

/// The model bytes ONNX Runtime loads for a session that has the plugin execution provider
/// ([`with_plugin_ep`]): the model at `path` as [`commit_session`] loads it, with the metadata the
/// engine needs to take it ([`engine_metadata`], from the `config.json` next to the model).
/// Weights in external data stay in their file: load the result with [`commit_model_in`].
pub fn plugin_model(path: &Path) -> Result<Vec<u8>, String> {
    let model = match u8u8_model(path).map_err(|error| error.to_string())? {
        Some(model) => model,
        None => std::fs::read(path).map_err(|error| error.to_string())?,
    };
    if plugin_ep().is_none() {
        return Ok(model);
    }
    with_engine_metadata(model, path)
}

/// Commit `builder` to the in-memory graph `model` whose external weights, if any, lie in `dir`:
/// ONNX Runtime memory-maps them, one copy for every graph cut from the same model.
pub fn commit_model_in(
    builder: SessionBuilder,
    model: &[u8],
    dir: &Path,
) -> Result<Session, String> {
    let dir = dir.to_str().ok_or("ONNX model directory is not UTF-8")?;
    builder
        .with_config_entry("session.model_external_initializers_file_folder_path", dir)
        .map_err(|error| error.to_string())?
        .commit_from_memory(model)
        .map_err(|error| error.to_string())
}

/// The metadata keys the engine reads from a ModernBERT model, from its Hugging Face
/// `config.json`; `None` for another architecture or a config without the attention layout.
pub fn engine_metadata(config: &serde_json::Value) -> Option<Vec<(&'static str, String)>> {
    if config.get("model_type")?.as_str()? != "modernbert" {
        return None;
    }
    let number = |key: &str| config.get(key).and_then(serde_json::Value::as_u64);
    let theta = |key: &str, layer_type: &str| {
        number(key)
            .or_else(|| {
                config
                    .pointer(&format!("/rope_parameters/{layer_type}/rope_theta"))
                    .and_then(serde_json::Value::as_u64)
            })
            .unwrap_or(160_000)
    };
    Some(vec![
        ("patronus.arch", "modernbert".to_string()),
        (
            "patronus.num_heads",
            number("num_attention_heads")?.to_string(),
        ),
        (
            "patronus.half_window",
            (number("local_attention").unwrap_or(128) / 2).to_string(),
        ),
        (
            "patronus.global_every",
            number("global_attn_every_n_layers")
                .unwrap_or(3)
                .to_string(),
        ),
        (
            "patronus.rope_theta_global",
            theta("global_rope_theta", "full_attention").to_string(),
        ),
        (
            "patronus.rope_theta_local",
            theta("local_rope_theta", "sliding_attention").to_string(),
        ),
    ])
}

/// `model` (the graph at `path`) with the engine's metadata appended as ModelProto
/// `metadata_props`, read from the `config.json` in the model's folder or the next two above
/// (a Wolf bundle keeps its graph in `onnx/onnx_fp32/`). Left as it is when the model has the
/// metadata already, or there is no ModernBERT config: the engine then refuses the graph and the
/// CPU provider runs it.
fn with_engine_metadata(mut model: Vec<u8>, path: &Path) -> Result<Vec<u8>, String> {
    use proto::{fields, write_len_field, ENTRY_KEY, ENTRY_VALUE, MODEL_METADATA_PROPS};
    let present = fields(&model)?
        .iter()
        .filter(|field| field.number == MODEL_METADATA_PROPS)
        .filter_map(|field| fields(field.payload).ok())
        .any(|entry| {
            entry.iter().any(|field| {
                field.number == ENTRY_KEY && field.payload.starts_with(b"patronus.arch")
            })
        });
    let config = path
        .ancestors()
        .skip(1)
        .take(3)
        .map(|dir| dir.join("config.json"))
        .find(|config| config.is_file());
    let metadata = config
        .and_then(|config| std::fs::read(config).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .and_then(|config| engine_metadata(&config));
    let Some(metadata) = metadata.filter(|_| !present) else {
        return Ok(model);
    };
    for (key, value) in metadata {
        let mut entry = Vec::new();
        write_len_field(&mut entry, ENTRY_KEY, key.as_bytes());
        write_len_field(&mut entry, ENTRY_VALUE, value.as_bytes());
        write_len_field(&mut model, MODEL_METADATA_PROPS, &entry);
    }
    Ok(model)
}

/// Ark's ONNX Runtime environment, built at first use with Ark's global thread pool (spinning
/// off). Every session Ark builds runs in it: ort allows one environment per process.
#[cfg(not(ort_rc_10))]
fn environment() -> ort::Result<&'static ort::environment::Environment> {
    static ENVIRONMENT: std::sync::LazyLock<Result<ort::environment::Environment, String>> =
        std::sync::LazyLock::new(|| {
            let threading = GlobalThreadPoolOptions::default()
                .with_spin_control(false)
                .map_err(|error| error.to_string())?;
            ort::init()
                .with_global_thread_pool(threading)
                .build()
                .map_err(|error| error.to_string())
        });
    ENVIRONMENT
        .as_ref()
        .map_err(|error| ort::Error::new(error.clone()))
}

/// Ark's ONNX Runtime environment as a raw pointer, for C API calls ort does not wrap.
pub fn environment_ptr() -> ort::Result<*mut ort::sys::OrtEnv> {
    use ort::AsPointer;
    #[cfg(ort_rc_10)]
    return ort::environment::get_environment().map(|environment| environment.ptr().cast_mut());
    #[cfg(not(ort_rc_10))]
    environment().map(|environment| environment.ptr().cast_mut())
}

/// Whether ONNX Runtime is ready to build sessions: builds the ONNX Runtime environment at the first call.
pub fn warmup_runtime() -> bool {
    #[cfg(ort_rc_10)]
    return GlobalThreadPoolOptions::default()
        .with_spin_control(false)
        .and_then(|threading| ort::init().with_global_thread_pool(threading).commit())
        .is_ok();
    #[cfg(not(ort_rc_10))]
    environment().is_ok()
}

/// A new session builder in Ark's ONNX Runtime environment.
pub fn new_session_builder() -> ort::Result<SessionBuilder> {
    #[cfg(ort_rc_10)]
    return Session::builder();
    #[cfg(not(ort_rc_10))]
    Session::builder(environment()?)
}

/// Commit `builder` to the ONNX model at `path`.
///
/// The model is loaded from its file, so ONNX Runtime memory-maps the weights of a graph that
/// asset preparation rewrote to external data (see [`externalize_weights`]), unless
/// [`u8u8_model`] gives a rewritten model to load instead.
pub fn commit_session(
    // ort rc.10 commits by value.
    #[cfg_attr(ort_rc_10, allow(unused_mut))] mut builder: SessionBuilder,
    path: &Path,
) -> Result<Session, Box<dyn std::error::Error>> {
    if let Some(model) = u8u8_model(path)? {
        return Ok(builder.commit_from_memory(&model)?);
    }
    Ok(builder.commit_from_file(path)?)
}

/// The model at `path` to load from memory instead of from its file, or `None` to load the
/// file as is.
///
/// On x86-64 CPUs without VNNI, ONNX Runtime's U8S8 `MatMulInteger` kernels saturate and our
/// dynamically quantized models return wrong logits; there the int8 weights are rewritten to
/// the equivalent uint8 form (see [`u8u8`]), on the inline model rebuilt from the graph and its
/// data file. Elsewhere, and for models without U8S8 weights, it is `None`; a failed rewrite is
/// logged and gives `None` too.
pub fn u8u8_model(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    if !u8u8::u8s8_saturates() {
        return Ok(None);
    }
    Ok(rewritten_model(path, &external_data::inline_model(path)?))
}

/// `model` (the inline model at `path`) with its U8S8 weights rewritten, or `None`.
fn rewritten_model(path: &Path, model: &[u8]) -> Option<Vec<u8>> {
    u8u8::rewrite_u8s8_weights(model).unwrap_or_else(|error| {
        log::warn!(
            "ONNX model {} left as is; U8U8 weight rewrite failed: {error}",
            path.display()
        );
        None
    })
}

/// A session builder with ONNX Runtime's graph optimizations and the thread settings of
/// `options`; unset settings stay ONNX Runtime's defaults.
pub fn session_builder(options: OnnxRuntimeOptions) -> ort::Result<SessionBuilder> {
    let mut builder =
        new_session_builder()?.with_optimization_level(GraphOptimizationLevel::Level3)?;
    let options = options.normalized();
    if let Some(threads) = options.intra_threads {
        builder = builder.with_intra_threads(threads)?;
    }
    if let Some(threads) = options.inter_threads {
        builder = builder.with_inter_threads(threads)?;
    }
    if let Some(enabled) = options.spinning {
        builder = builder.with_intra_op_spinning(enabled)?;
        builder = builder.with_inter_op_spinning(enabled)?;
    }
    Ok(builder)
}

/// The CPU settings of every session [`configured_session_builder`] builds (the L3 models:
/// Wolf, Tiger Guard, Orca, Panther, Threat, Lion and mGLiNERx): with ONNX Runtime's CPU memory
/// arena. Without it every run allocates its working memory again: Wolf Small on 20 long texts
/// took 91.5 s instead of 54.9 s (4 threads, Intel Xeon 8488C). The arena keeps the peak working
/// memory of a long text (about 600 MiB after one long Wolf window) for the life of the session.
fn cpu_provider() -> CPUExecutionProvider {
    CPUExecutionProvider::default().with_arena_allocator(true)
}

/// A session builder on the execution provider of `backend` for a model in `model_dir`; on
/// TensorRT it runs the model as `tensorrt` says (see [`TensorRtModel`]; `None`: an engine per
/// new input shape, cached in `model_dir`).
pub fn configured_session_builder(
    backend: ExecutionBackend,
    model_dir: Option<&Path>,
    options: OnnxRuntimeOptions,
    tensorrt: Option<&TensorRtModel>,
) -> Result<(SessionBuilder, String), Box<dyn std::error::Error>> {
    let mut builder = session_builder(options)?;
    cpu_provider().register(&mut builder)?;
    #[cfg(feature = "onnx-cuda")]
    if default_accelerator_provider(backend) == Some("cuda") {
        let cuda = CUDAExecutionProvider::default();
        match cuda.register(&mut builder) {
            Ok(()) => {
                record_active_provider("cuda");
                return Ok((builder, "cuda".to_string()));
            }
            Err(error) if backend == ExecutionBackend::Auto => {
                log::warn!("CUDA execution provider unavailable; falling back to CPU: {error}");
                record_active_provider("cpu");
                return Ok((builder, "cpu".to_string()));
            }
            Err(error) => return Err(error.into()),
        }
    }
    let plan = execution_provider_plan(backend, model_dir, tensorrt)?;
    if !plan.providers.is_empty() {
        builder = builder.with_execution_providers(plan.providers)?;
    }
    record_active_provider(&plan.name);
    Ok((builder, plan.name))
}

/// The prepacked weights the sessions of one graph share. ort rc.10 (the macOS Intel wheel)
/// cannot send them to another thread: there each session packs its own.
#[cfg(not(ort_rc_10))]
pub type SharedWeights = ort::session::builder::PrepackedWeights;
/// The prepacked weights the sessions of one graph share; ort rc.10 (the macOS Intel wheel)
/// cannot send them to another thread, so each session packs its own.
#[cfg(ort_rc_10)]
#[derive(Default)]
pub struct SharedWeights;
#[cfg(ort_rc_10)]
impl SharedWeights {
    pub fn new() -> Self {
        Self
    }
}

/// One session of an L3 graph `graph` in `dir`, built the same way for every L3 model (Wolf,
/// Tiger Guard, mGLiNERx): on `backend`'s provider ([`configured_session_builder`]) with a
/// thread pool of its own, sharing `weights` with the graph's other sessions, and on the CPU with
/// the plugin execution provider in front when one is set ([`plugin_ep`]; a GPU provider stays
/// as chosen). Returns the session and its execution provider.
pub fn l3_session(
    backend: ExecutionBackend,
    dir: &Path,
    options: OnnxRuntimeOptions,
    tensorrt: Option<&TensorRtModel>,
    graph: &Path,
    #[cfg_attr(ort_rc_10, allow(unused_variables))] weights: &SharedWeights,
) -> Result<(Session, String), String> {
    let (builder, execution_provider) =
        configured_session_builder(backend, Some(dir), options, tensorrt)
            .map_err(|error| error.to_string())?;
    let builder = builder
        .with_independent_thread_pool()
        .map_err(|error| error.to_string())?;
    #[cfg(not(ort_rc_10))]
    let builder = builder
        .with_prepacked_weights(weights)
        .map_err(|error| error.to_string())?;
    let session = if execution_provider == "cpu" && plugin_ep().is_some() {
        let builder = with_plugin_ep(builder)?;
        let model = plugin_model(graph)?;
        commit_model_in(builder, &model, graph.parent().unwrap_or(dir))?
    } else {
        commit_session(builder, graph).map_err(|error| error.to_string())?
    };
    Ok((session, execution_provider))
}

struct ExecutionProviderPlan {
    name: String,
    providers: Vec<ExecutionProviderDispatch>,
}

fn execution_provider_plan(
    backend: ExecutionBackend,
    model_dir: Option<&Path>,
    #[cfg_attr(not(feature = "onnx-tensorrt"), allow(unused_variables))] tensorrt: Option<
        &TensorRtModel,
    >,
) -> Result<ExecutionProviderPlan, Box<dyn std::error::Error>> {
    let provider = default_accelerator_provider(backend);

    if provider == Some("cpu") {
        return Ok(ExecutionProviderPlan {
            name: "cpu".to_string(),
            providers: Vec::new(),
        });
    }

    let Some(provider) = provider else {
        return Err("ONNX GPU backend is not available on this platform; enable and select one of: coreml, cuda, directml, tensorrt".to_string()
        .into());
    };

    #[cfg(feature = "onnx-tensorrt")]
    if provider == "tensorrt" {
        // Only an explicit backend selects TensorRT, so it never falls back silently.
        return Ok(ExecutionProviderPlan {
            name: provider.to_string(),
            providers: tensorrt_providers(model_dir, tensorrt.unwrap_or(&TensorRtModel::default())),
        });
    }
    let strict = backend != ExecutionBackend::Auto;
    let mut dispatch = match provider {
        "cuda" => unreachable!("CUDA is registered explicitly before building the provider plan"),
        "coreml" => coreml_provider(model_dir),
        #[cfg(feature = "onnx-directml")]
        "directml" => Some(DirectMLExecutionProvider::default().build()),
        _ => None,
    };

    let Some(provider_dispatch) = dispatch.take() else {
        return Err(format!("Unknown ONNX execution provider: {}", provider).into());
    };

    let provider_dispatch = if strict {
        provider_dispatch.error_on_failure()
    } else {
        provider_dispatch.fail_silently()
    };
    Ok(ExecutionProviderPlan {
        name: provider.to_string(),
        providers: vec![provider_dispatch],
    })
}

/// TensorRT for `model` (see [`TensorRtModel`]), with its engine and kernel timings cached next
/// to the model in `model_dir`, then CUDA for the nodes TensorRT does not take. CUDA keeps its
/// default TF32 matrix products, as for a model on CUDA alone.
#[cfg(feature = "onnx-tensorrt")]
pub fn tensorrt_providers(
    model_dir: Option<&Path>,
    model: &TensorRtModel,
) -> Vec<ExecutionProviderDispatch> {
    let mut tensorrt = TensorRTExecutionProvider::default().with_fp16(model.fp16);
    if let Some(dir) = model_dir.and_then(tensorrt::cache_dir) {
        let dir = dir.to_string_lossy().into_owned();
        tensorrt = tensorrt
            .with_engine_cache(true)
            .with_engine_cache_path(&dir)
            .with_timing_cache(true)
            .with_timing_cache_path(&dir);
        if let Some(prefix) = &model.cache_prefix {
            tensorrt = tensorrt.with_engine_cache_prefix(prefix);
        }
    }
    if let Some(profile) = &model.profile {
        let [min, opt, max] = profile.min_opt_max();
        tensorrt = tensorrt
            .with_profile_min_shapes(min)
            .with_profile_opt_shapes(opt)
            .with_profile_max_shapes(max);
    }
    vec![
        tensorrt.build().error_on_failure(),
        CUDAExecutionProvider::default()
            .with_tf32(true)
            .build()
            .error_on_failure(),
    ]
}

/// Whether `backend` runs models on TensorRT in this build.
pub fn selects_tensorrt(backend: ExecutionBackend) -> bool {
    default_accelerator_provider(backend) == Some("tensorrt")
}

fn default_accelerator_provider(backend: ExecutionBackend) -> Option<&'static str> {
    match backend {
        ExecutionBackend::Cpu => Some("cpu"),
        ExecutionBackend::Auto
            if cfg!(target_os = "windows") && cfg!(feature = "onnx-directml") =>
        {
            Some("directml")
        }
        ExecutionBackend::Auto if cfg!(feature = "onnx-cuda") => Some("cuda"),
        ExecutionBackend::Auto => Some("cpu"),
        ExecutionBackend::Gpu if cfg!(target_os = "windows") && cfg!(feature = "onnx-directml") => {
            Some("directml")
        }
        ExecutionBackend::Gpu if cfg!(target_vendor = "apple") => None,
        ExecutionBackend::Gpu if cfg!(feature = "onnx-cuda") => Some("cuda"),
        ExecutionBackend::Gpu => None,
        ExecutionBackend::CoreMl if cfg!(feature = "onnx-coreml") => Some("coreml"),
        ExecutionBackend::CoreMl => None,
        ExecutionBackend::Cuda if cfg!(feature = "onnx-cuda") => Some("cuda"),
        ExecutionBackend::Cuda => None,
        ExecutionBackend::DirectMl if cfg!(feature = "onnx-directml") => Some("directml"),
        ExecutionBackend::DirectMl => None,
        ExecutionBackend::TensorRt if cfg!(feature = "onnx-tensorrt") => Some("tensorrt"),
        ExecutionBackend::TensorRt => None,
    }
}

#[cfg(feature = "onnx-coreml")]
fn coreml_provider(model_dir: Option<&Path>) -> Option<ExecutionProviderDispatch> {
    let mut provider = CoreMLExecutionProvider::default()
        .with_arbitrary_config("MLComputeUnits", "CPUAndGPU")
        .with_low_precision_accumulation_on_gpu(true);
    if let Some(model_dir) = model_dir {
        let cache_dir = model_dir.join(".coreml-cache");
        let tmp_dir = model_dir.join(".coreml-tmp");
        let _ = std::fs::create_dir_all(&cache_dir);
        let _ = std::fs::create_dir_all(&tmp_dir);
        std::env::set_var("TMPDIR", &tmp_dir);
        provider = provider.with_model_cache_dir(cache_dir.to_string_lossy());
    }
    Some(provider.build())
}

#[cfg(not(feature = "onnx-coreml"))]
fn coreml_provider(_model_dir: Option<&Path>) -> Option<ExecutionProviderDispatch> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model the rewrite cannot read is loaded as is, with a warning, instead of failing.
    #[test]
    fn a_failed_u8u8_rewrite_leaves_the_model_as_is() {
        assert!(rewritten_model(Path::new("broken.onnx"), &[0x3a, 0x05, 0x01]).is_none());
    }

    /// Regression: the L3 session builder turned ONNX Runtime's CPU memory arena off, which made
    /// Wolf alone on the CPU about 67 % slower on long texts. It keeps the arena on.
    #[test]
    fn l3_sessions_run_with_the_cpu_memory_arena() {
        assert!(format!("{:?}", cpu_provider()).contains("use_arena: true"));
        configured_session_builder(
            ExecutionBackend::Cpu,
            None,
            OnnxRuntimeOptions::default(),
            None,
        )
        .unwrap();
    }

    /// A float model has nothing to rewrite, so it loads from its file.
    /// Regression: the Patronus Runtime Engine freed its working memory after every run, so the
    /// four segments of a layered-exit model took up to 19 % longer than the whole model on it.
    /// Ark lets it keep the memory unless the variable is set; another provider is left alone.
    #[test]
    fn the_engine_keeps_its_working_memory_unless_told_otherwise() {
        let engine = PluginEp::from_values(Some("/opt/libpatronus_ep.so".into()), None).unwrap();
        assert_eq!(engine_keep_mb(&engine, false), Some(ENGINE_KEEP_MB));
        assert_eq!(engine_keep_mb(&engine, true), None);
        let other =
            PluginEp::from_values(Some("/opt/libep.so".into()), Some("Other".into())).unwrap();
        assert_eq!(engine_keep_mb(&other, false), None);
    }

    #[test]
    fn a_load_error_names_glibc_when_the_loader_does() {
        let glibc = "cannot load libpatronus_ep_impl.so: /lib/x86_64-linux-gnu/libc.so.6: \
                     version `GLIBC_2.38' not found";
        assert!(load_hint(glibc).contains("glibc"));
        assert!(load_hint("the API version 24 is not supported").contains("1.31"));
    }

    #[test]
    fn a_configured_plugin_settles_once_and_the_environment_wins() {
        let plugin = |library: &str| PluginEp::from_values(Some(library.into()), None).unwrap();
        let slot = OnceLock::new();
        settle_plugin(&slot, None, plugin("/a.so")).unwrap();
        assert_eq!(slot.get().unwrap().as_ref(), Some(&plugin("/a.so")));
        settle_plugin(&slot, None, plugin("/a.so")).unwrap();
        let error = settle_plugin(&slot, None, plugin("/b.so")).unwrap_err();
        assert!(error.contains("already runs /a.so"), "{error}");

        let from_env = OnceLock::new();
        settle_plugin(&from_env, Some(plugin("/env.so")), plugin("/a.so")).unwrap();
        assert_eq!(from_env.get().unwrap().as_ref(), Some(&plugin("/env.so")));

        let without = OnceLock::new();
        without.set(None).unwrap();
        let error = settle_plugin(&without, None, plugin("/a.so")).unwrap_err();
        assert!(error.contains("already runs without one"), "{error}");
    }

    #[test]
    fn a_plugin_needs_a_library_and_names_the_engine_by_default() {
        assert_eq!(PluginEp::from_values(None, Some("X".into())), None);
        assert_eq!(PluginEp::from_values(Some("".into()), None), None);
        let plugin = PluginEp::from_values(Some("/opt/libep.so".into()), None).unwrap();
        assert_eq!(plugin.library, Path::new("/opt/libep.so"));
        assert_eq!(plugin.name, DEFAULT_EP_NAME);
        let named = PluginEp::from_values(Some("/opt/libep.so".into()), Some("Mine".into()));
        assert_eq!(named.unwrap().name, "Mine");
        let empty = PluginEp::from_values(Some("/opt/libep.so".into()), Some(String::new()));
        assert_eq!(empty.unwrap().name, DEFAULT_EP_NAME);
    }

    /// A configured library that does not exist is an error naming it, not a silent CPU run.
    #[cfg(not(ort_rc_10))]
    #[test]
    fn a_missing_plugin_library_is_an_error() {
        let plugin = PluginEp {
            library: "/nonexistent/libep.so".into(),
            name: "Missing".into(),
        };
        let error = attach_plugin_ep(session_builder(Default::default()).unwrap(), &plugin)
            .err()
            .unwrap();
        assert!(
            error.contains("/nonexistent/libep.so is not a file"),
            "{error}"
        );
    }

    /// Wolf's own config, in the new rope layout (`rope_parameters`), gives the engine's keys.
    #[test]
    fn the_engine_metadata_follows_the_models_attention_layout() {
        let config = serde_json::json!({
            "model_type": "modernbert", "num_attention_heads": 6, "local_attention": 128,
            "global_attn_every_n_layers": 3,
            "rope_parameters": {
                "full_attention": {"rope_theta": 160000},
                "sliding_attention": {"rope_theta": 10000},
            },
        });
        let metadata: Vec<_> = engine_metadata(&config).unwrap();
        assert_eq!(
            metadata,
            [
                ("patronus.arch", "modernbert".to_string()),
                ("patronus.num_heads", "6".to_string()),
                ("patronus.half_window", "64".to_string()),
                ("patronus.global_every", "3".to_string()),
                ("patronus.rope_theta_global", "160000".to_string()),
                ("patronus.rope_theta_local", "10000".to_string()),
            ]
        );
        assert!(engine_metadata(&serde_json::json!({"model_type": "bert"})).is_none());
        assert!(engine_metadata(&serde_json::json!({"model_type": "modernbert"})).is_none());
    }

    /// The metadata goes into the model header once; a model without a ModernBERT config next to
    /// it, or with the metadata already, stays as it is.
    #[test]
    fn a_model_gains_the_engine_metadata_once() {
        let dir = std::env::temp_dir().join(format!("ark-engine-metadata-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("onnx")).unwrap();
        let path = dir.join("onnx").join("model.onnx");
        let model = testing::model_with_weights();
        assert_eq!(with_engine_metadata(model.clone(), &path).unwrap(), model);
        std::fs::write(
            dir.join("config.json"),
            r#"{"model_type": "modernbert", "num_attention_heads": 6}"#,
        )
        .unwrap();
        let with = with_engine_metadata(model.clone(), &path).unwrap();
        let keys: Vec<_> = proto::fields(&with)
            .unwrap()
            .into_iter()
            .filter(|field| field.number == proto::MODEL_METADATA_PROPS)
            .map(|field| {
                let entry = proto::fields(field.payload).unwrap();
                String::from_utf8(entry[0].payload.to_vec()).unwrap()
            })
            .collect();
        assert_eq!(keys.len(), 6);
        assert_eq!(keys[0], "patronus.arch");
        assert_eq!(with_engine_metadata(with.clone(), &path).unwrap(), with);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_model_without_u8s8_weights_is_not_rewritten() {
        let model = testing::model_with_weights();
        assert!(rewritten_model(Path::new("float.onnx"), &model).is_none());
    }
}
