// SPDX-License-Identifier: AGPL-3.0-only
use crate::{EvaluationResult, ExecutionBackend, OnnxRuntimeOptions};
pub(crate) use patronus_ark_core::onnx::{
    commit_session, configured_session_builder, new_session_builder, warmup_runtime,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::tokenizer::MODEL_TOKENS;
pub(crate) use patronus_ark_core::ml::text_classifier::OnnxTextClassifier;
pub(crate) use patronus_ark_core::ml::text_classifier::RawClassifierOutput;

const DEFAULT_MAX_LEN: usize = MODEL_TOKENS;
const DEFAULT_L3_TTL_SECS: u64 = 300;
#[derive(Clone, Default)]
pub(crate) struct TokenTextChunk {
    pub(crate) start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) text: String,
    pub(crate) token_ids: Vec<u32>,
    pub(crate) tokenizer_family: String,
}

pub struct LazyOnnxTextClassifier {
    dir: PathBuf,
    class_names: Vec<String>,
    model_name: String,
    model_sha: Option<String>,
    onnx_candidates: Vec<String>,
    tokenizer_path: String,
    max_len: usize,
    ttl: Duration,
    loaded: Option<OnnxTextClassifier>,
    /// Shared, so a job scans with it without holding the slot ([`Self::loaded_wolf_runner`]).
    wolf_runner: Option<std::sync::Arc<patronus_ark_core::wolf::WolfRunner>>,
    /// The Wolf model and export this slot loads (`model`, `precision`).
    wolf: patronus_ark_core::wolf::WolfConfig,
    /// A layered-exit NTDB package whose L3 runs on this slot's Wolf (its L2, exit 0, runs on
    /// the queue thread: [`Self::layered_exit_0`]).
    #[cfg(feature = "l3-early-exit")]
    layered: Option<LayeredSlot>,
    loaded_backend: Option<ExecutionBackend>,
    loaded_options: Option<OnnxRuntimeOptions>,
    last_used: Option<Instant>,
}

/// A layered-exit package and its engine, loaded with the slot's Wolf runner: in process the
/// runner runs on the engine's encoder, so Wolf is in memory once; with Triton both run there.
#[cfg(feature = "l3-early-exit")]
struct LayeredSlot {
    package: PathBuf,
    /// The token embeddings of Ark's L2 on this package ([`LazyOnnxTextClassifier::layered_exit_0`]),
    /// the first segment of the engine's encoder on the host.
    embeddings: Option<crate::ml::layered::encoder::TokenEmbeddings>,
    engine: Option<crate::ml::layered::engine::LayeredExitEngine>,
    /// The runner of the layered path, at the package's windows.
    runner: Option<patronus_ark_core::wolf::WolfRunner>,
}

/// Wolf's runner and the engine of the layered-exit package in `package`. With a Triton server
/// (`wolf.triton`) both run there, on the runner's client: Wolf's model and the
/// engine graph of the package on the export the runner runs. Else the runner runs on the
/// engine's encoder, cut from the runner's model file on the runner's device (its first segment
/// `embeddings` on the host). The package must be made for that Wolf model.
#[cfg(feature = "l3-early-exit")]
fn layered_runner(
    package: &Path,
    config: &patronus_ark_core::wolf::WolfConfig,
    backend: ExecutionBackend,
    options: OnnxRuntimeOptions,
    embeddings: Option<&crate::ml::layered::encoder::TokenEmbeddings>,
) -> Result<
    (
        patronus_ark_core::wolf::WolfRunner,
        crate::ml::layered::engine::LayeredExitEngine,
    ),
    Box<dyn std::error::Error>,
> {
    let mut engine = None;
    let runner =
        patronus_ark_core::wolf::WolfRunner::with_encoder(config, backend, options, |target| {
            let loaded = crate::ml::layered::engine::LayeredExitEngine::load(
                package,
                target.model,
                options,
                crate::ml::layered::encoder::SegmentDevice::for_provider(
                    target.provider,
                    target.window_tokens,
                ),
                embeddings,
            )
            .map_err(|error| error.to_string())?;
            let encoder = loaded.encoder().ok_or("a local engine has an encoder")?;
            engine = Some(loaded);
            Ok(encoder)
        })?;
    let engine = match (engine, runner.triton_client()) {
        (Some(engine), _) => engine,
        (None, Some(client)) => {
            let wolf = patronus_ark_core::wolf::WolfConfig {
                precision: patronus_ark_core::wolf::WolfPrecision::parse(runner.precision())
                    .ok_or("unknown Wolf precision")?,
                ..config.clone()
            };
            crate::ml::layered::engine::LayeredExitEngine::on_triton(
                package,
                &wolf,
                client.clone(),
                embeddings,
            )
            .map_err(|error| error as Box<dyn std::error::Error>)?
        }
        (None, None) => return Err("the layered-exit engine did not load".into()),
    };
    Ok((runner, engine))
}

/// Wolf's runner for `config`: on `encoder` (a local layered-exit engine's, so Wolf is in memory
/// once) when given, else on its own backend (a session, or Triton).
fn wolf_runner(
    config: &patronus_ark_core::wolf::WolfConfig,
    backend: ExecutionBackend,
    options: OnnxRuntimeOptions,
    encoder: Option<patronus_ark_core::wolf::SharedWolfEncoder>,
) -> Result<patronus_ark_core::wolf::WolfRunner, patronus_ark_core::ScanError> {
    match encoder {
        Some(encoder) => {
            patronus_ark_core::wolf::WolfRunner::with_encoder(config, backend, options, |_| {
                Ok(encoder)
            })
        }
        None => patronus_ark_core::wolf::WolfRunner::new(config, backend, options),
    }
}

impl LazyOnnxTextClassifier {
    pub fn from_dir<P: AsRef<Path>>(
        dir: P,
        class_names: Vec<String>,
        model_name: impl Into<String>,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        Self::from_dir_with_paths(
            dir,
            class_names,
            model_name,
            &["onnx/model_fp16.onnx", "onnx/model.onnx"],
            "tokenizer.json",
            DEFAULT_MAX_LEN,
        )
    }

    pub fn from_dir_with_paths<P: AsRef<Path>>(
        dir: P,
        class_names: Vec<String>,
        model_name: impl Into<String>,
        onnx_candidates: &[&str],
        tokenizer_path: &str,
        max_len: usize,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        Self::from_dir_with_paths_and_sha(
            dir,
            class_names,
            model_name,
            onnx_candidates,
            tokenizer_path,
            max_len,
            None,
            Default::default(),
            l3_ttl()?,
        )
    }

    /// [`Self::from_dir_with_paths`] at the model's pinned `model_sha`, with sessions evicted
    /// after `ttl` idle (a gateway's resolved `l3_ttl_secs`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_dir_with_paths_at_sha<P: AsRef<Path>>(
        dir: P,
        class_names: Vec<String>,
        model_name: impl Into<String>,
        onnx_candidates: &[&str],
        tokenizer_path: &str,
        max_len: usize,
        model_sha: &str,
        ttl: Duration,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        Self::from_dir_with_paths_and_sha(
            dir,
            class_names,
            model_name,
            onnx_candidates,
            tokenizer_path,
            max_len,
            Some(model_sha.to_string()),
            Default::default(),
            ttl,
        )
    }

    /// Wolf's slot of `wolf` in `dir` on its export's `graphs`, at the model's pinned
    /// revision. Without a local graph it registers only when `wolf.triton` (else
    /// `PATRONUS_WOLF_TRITON_URL`) names a Triton server. Sessions are evicted after `ttl` idle.
    pub(crate) fn wolf(
        dir: impl AsRef<Path>,
        wolf: &patronus_ark_core::wolf::WolfConfig,
        graphs: &[&str],
        ttl: Duration,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        Self::from_dir_with_paths_and_sha(
            dir,
            vec!["benign".to_string(), "attack".to_string()],
            crate::assets::WOLF_PIPELINE_MODEL,
            graphs,
            "tokenizer.json",
            256,
            Some(wolf.model.spec().revision.to_string()),
            wolf.clone(),
            ttl,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_dir_with_paths_and_sha<P: AsRef<Path>>(
        dir: P,
        class_names: Vec<String>,
        model_name: impl Into<String>,
        onnx_candidates: &[&str],
        tokenizer_path: &str,
        max_len: usize,
        model_sha: Option<String>,
        wolf: patronus_ark_core::wolf::WolfConfig,
        ttl: Duration,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        let model_name = model_name.into();
        let dir = dir.as_ref();
        let tokenizer_file = dir.join(tokenizer_path);
        let compact_tokenizer_file = tokenizer_file.with_extension("mmbpe");
        if !tokenizer_file.exists() && !compact_tokenizer_file.exists() {
            return Ok(None);
        }

        let has_model = onnx_candidates
            .iter()
            .map(|candidate| dir.join(candidate))
            .any(|candidate| candidate.exists());
        let remote_wolf = model_name == crate::assets::WOLF_PIPELINE_MODEL
            && wolf.triton.enabled(&patronus_ark_core::wolf::WOLF_TRITON);
        if !has_model && !remote_wolf {
            return Ok(None);
        }

        Ok(Some(LazyOnnxTextClassifier {
            dir: dir.to_path_buf(),
            class_names,
            model_name,
            model_sha,
            onnx_candidates: onnx_candidates
                .iter()
                .map(|candidate| candidate.to_string())
                .collect(),
            tokenizer_path: tokenizer_path.to_string(),
            max_len,
            ttl,
            loaded: None,
            wolf_runner: None,
            wolf,
            #[cfg(feature = "l3-early-exit")]
            layered: None,
            loaded_backend: None,
            loaded_options: None,
            last_used: None,
        }))
    }

    pub fn infer(
        &mut self,
        text: &str,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Result<EvaluationResult, Box<dyn std::error::Error>> {
        self.evict_expired();
        self.ensure_loaded(backend, options)?;
        let model = self.loaded.as_mut().ok_or("L3 ONNX model is not loaded")?;
        let result = model.infer(text)?;
        self.last_used = Some(Instant::now());
        Ok(result)
    }

    pub fn infer_batch(
        &mut self,
        texts: &[String],
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Result<Vec<EvaluationResult>, Box<dyn std::error::Error>> {
        self.evict_expired();
        self.ensure_loaded(backend, options)?;
        let model = self.loaded.as_mut().ok_or("L3 ONNX model is not loaded")?;
        let results = model.infer_batch(texts)?;
        self.last_used = Some(Instant::now());
        Ok(results)
    }

    pub(crate) fn infer_token_ids_raw(
        &mut self,
        token_ids: &[u32],
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Result<RawClassifierOutput, Box<dyn std::error::Error>> {
        self.evict_expired();
        self.ensure_loaded(backend, options)?;
        let model = self.loaded.as_mut().ok_or("L3 ONNX model is not loaded")?;
        let result = model.infer_token_ids_raw(token_ids)?;
        self.last_used = Some(Instant::now());
        Ok(result)
    }

    /// Dedicated Wolf reuses existing FP16 assets through the synchronous Core runner.
    #[cfg(test)]
    pub(crate) fn infer_wolf_document(
        &mut self,
        text: &str,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Result<patronus_ark_core::wolf::WolfResult, Box<dyn std::error::Error>> {
        self.infer_wolf_document_with_progress(text, backend, options, Default::default(), None)
    }

    pub(crate) fn infer_wolf_document_with_progress(
        &mut self,
        text: &str,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
        execution: crate::WolfExecutionOptions,
        progress: Option<&mut dyn FnMut(patronus_ark_core::wolf::WolfProgress)>,
    ) -> Result<patronus_ark_core::wolf::WolfResult, Box<dyn std::error::Error>> {
        self.infer_wolf_document_with_progress_and_control(
            text,
            backend,
            options,
            execution,
            &patronus_ark_core::ScanControl::default(),
            progress,
        )
    }

    /// Wolf's result for `text` as Core's runner gives it: the slot's Wolf
    /// threshold (`wolf.threshold`, unset: the model card's) and its rule.
    pub(crate) fn infer_wolf_document_with_progress_and_control(
        &mut self,
        text: &str,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
        execution: crate::WolfExecutionOptions,
        control: &patronus_ark_core::ScanControl,
        progress: Option<&mut dyn FnMut(patronus_ark_core::wolf::WolfProgress)>,
    ) -> Result<patronus_ark_core::wolf::WolfResult, Box<dyn std::error::Error>> {
        control.check()?;
        self.ensure_wolf_loaded(backend, options, execution)?;
        control.check()?;
        let runner = self
            .wolf_runner
            .as_deref()
            .ok_or("Wolf runner not loaded")?;
        Ok(match progress {
            Some(callback) => runner.scan_with_progress_and_control(text, control, callback)?,
            None => runner.scan_with_control(text, control)?,
        })
    }

    /// Load the slot's Wolf (its model, export and threshold) with the
    /// windows of `execution`: unset sizes follow the model card. On a slot
    /// with a layered-exit package this runner shares the package's encoder:
    /// switching between Wolf alone and the layered path loads no session.
    pub(crate) fn ensure_wolf_loaded(
        &mut self,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
        execution: crate::WolfExecutionOptions,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let options = options.normalized();
        self.ensure_wolf_session(backend, options, execution)?;
        if self
            .wolf_runner
            .as_ref()
            .is_none_or(|runner| runner.execution_options() != execution)
        {
            self.wolf_runner = None;
            let config = self.wolf_config(execution)?;
            #[cfg(feature = "l3-early-exit")]
            let encoder = self.layered_encoder();
            #[cfg(not(feature = "l3-early-exit"))]
            let encoder = None;
            self.wolf_runner = Some(std::sync::Arc::new(wolf_runner(
                &config, backend, options, encoder,
            )?));
        }
        self.last_used = Some(Instant::now());
        Ok(())
    }

    /// Release every session when `backend` or `options` (normalized)
    /// changed, as the lazy loader always did before allocating a new one;
    /// load the slot's layered-exit engine, with its runner at the windows of
    /// `execution` (`wolf.execution`), when it has a package.
    fn ensure_wolf_session(
        &mut self,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
        execution: crate::WolfExecutionOptions,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if self.loaded_backend != Some(backend) || self.loaded_options != Some(options) {
            self.force_unload();
        }
        #[cfg(feature = "l3-early-exit")]
        if self
            .layered
            .as_ref()
            .is_some_and(|slot| slot.engine.is_none())
        {
            let config = self.wolf_config(execution)?;
            let slot = self.layered.as_mut().expect("checked above");
            let (runner, engine) = layered_runner(
                &slot.package,
                &config,
                backend,
                options,
                slot.embeddings.as_ref(),
            )?;
            slot.engine = Some(engine);
            slot.runner = Some(runner);
        }
        #[cfg(not(feature = "l3-early-exit"))]
        let _ = execution;
        self.loaded_backend = Some(backend);
        self.loaded_options = Some(options);
        Ok(())
    }

    /// The Core config of the slot's Wolf with the windows of `execution`.
    fn wolf_config(
        &self,
        execution: crate::WolfExecutionOptions,
    ) -> Result<patronus_ark_core::wolf::WolfConfig, Box<dyn std::error::Error>> {
        Ok(patronus_ark_core::wolf::WolfConfig {
            bundle_dir: Some(
                self.dir
                    .join(&self.tokenizer_path)
                    .parent()
                    .ok_or("invalid Wolf tokenizer path")?
                    .to_path_buf(),
            ),
            execution,
            ..self.wolf.clone()
        })
    }

    /// The encoder of the slot's loaded layered-exit engine, Wolf's session; `None` without a
    /// loaded engine or when the engine runs on Triton.
    #[cfg(feature = "l3-early-exit")]
    pub(crate) fn layered_encoder(&self) -> Option<patronus_ark_core::wolf::SharedWolfEncoder> {
        self.layered
            .as_ref()
            .and_then(|slot| slot.engine.as_ref())
            .and_then(|engine| engine.encoder())
    }

    /// A loaded Wolf runner of the slot: Wolf alone's, else the layered
    /// path's.
    fn any_wolf_runner(&self) -> Option<&patronus_ark_core::wolf::WolfRunner> {
        #[cfg(feature = "l3-early-exit")]
        let layered = self.layered.as_ref().and_then(|slot| slot.runner.as_ref());
        #[cfg(not(feature = "l3-early-exit"))]
        let layered = None;
        self.wolf_runner.as_deref().or(layered)
    }

    pub(crate) fn warmup_session(
        &mut self,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
        execution: crate::WolfExecutionOptions,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if self.model_name == crate::assets::WOLF_PIPELINE_MODEL {
            self.infer_wolf_document_with_progress("", backend, options, execution, None)?;
        } else {
            self.ensure_loaded(backend, options)?;
        }
        self.last_used = Some(Instant::now());
        Ok(())
    }

    pub(crate) fn decode_raw(&self, output: &RawClassifierOutput) -> EvaluationResult {
        output.decode(&self.class_names)
    }

    pub(crate) fn decode_probabilities(&self, output: &RawClassifierOutput) -> Vec<f32> {
        output.probabilities()
    }

    pub fn metadata_clone(&self) -> Self {
        Self {
            dir: self.dir.clone(),
            class_names: self.class_names.clone(),
            model_name: self.model_name.clone(),
            model_sha: self.model_sha.clone(),
            onnx_candidates: self.onnx_candidates.clone(),
            tokenizer_path: self.tokenizer_path.clone(),
            max_len: self.max_len,
            ttl: self.ttl,
            loaded: None,
            wolf_runner: None,
            wolf: self.wolf.clone(),
            #[cfg(feature = "l3-early-exit")]
            layered: self.layered.as_ref().map(|slot| LayeredSlot {
                package: slot.package.clone(),
                embeddings: slot.embeddings.clone(),
                engine: None,
                runner: None,
            }),
            loaded_backend: None,
            loaded_options: None,
            last_used: None,
        }
    }

    /// Load this slot's Wolf session with the model and export of `wolf`
    /// instead of the default ones (gateways build Wolf's slot with [`Self::wolf`]).
    #[cfg(test)]
    pub(crate) fn with_wolf(mut self, wolf: patronus_ark_core::wolf::WolfConfig) -> Self {
        self.wolf = wolf;
        self
    }

    /// Run the layered-exit package in `package` on this slot's Wolf.
    #[cfg(feature = "l3-early-exit")]
    pub(crate) fn with_layered_package(mut self, package: PathBuf) -> Self {
        self.layered = Some(LayeredSlot {
            package,
            embeddings: None,
            engine: None,
            runner: None,
        });
        self
    }

    /// The slot's Wolf runner once [`Self::ensure_wolf_loaded`] loaded it: a job scans with it
    /// after it let go of the slot, so jobs on other threads scan at the same time.
    pub(crate) fn loaded_wolf_runner(
        &self,
    ) -> Option<std::sync::Arc<patronus_ark_core::wolf::WolfRunner>> {
        self.wolf_runner.clone()
    }

    /// Load Wolf with the layered-exit engine at the windows and batch size of `execution`
    /// (`wolf.execution`; unset sizes are the model card's 2048 tokens, overlap 64, which the
    /// package was measured on); returns the package's document threshold at
    /// `decision_point`.
    #[cfg(feature = "l3-early-exit")]
    pub(crate) fn ensure_layered_loaded(
        &mut self,
        decision_point: &str,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
        execution: crate::WolfExecutionOptions,
    ) -> Result<f64, Box<dyn std::error::Error>> {
        let options = options.normalized();
        self.ensure_wolf_session(backend, options, execution)?;
        let config = self.wolf_config(execution)?;
        let slot = self
            .layered
            .as_mut()
            .ok_or("no layered-exit package on this Wolf slot")?;
        let engine = slot
            .engine
            .as_ref()
            .ok_or("layered-exit engine not loaded")?;
        // Another batch size: a runner on the same encoder.
        if slot
            .runner
            .as_ref()
            .is_none_or(|runner| runner.execution_options() != execution)
        {
            slot.runner = Some(wolf_runner(&config, backend, options, engine.encoder())?);
        }
        self.last_used = Some(Instant::now());
        engine
            .document_threshold(decision_point)
            .map_err(|error| error as Box<dyn std::error::Error>)
    }

    /// L3 of the layered-exit engine after L2 (exit 0) escalated a text with `signal`, on the
    /// windows and ids it carries (after [`Self::ensure_layered_loaded`]).
    #[cfg(feature = "l3-early-exit")]
    pub(crate) fn infer_layered_l3(
        &mut self,
        signal: &patronus_ark_core::cascade::EscalationSignal,
        operating_point: &str,
        control: &patronus_ark_core::ScanControl,
        progress: Option<&mut dyn FnMut(patronus_ark_core::wolf::WolfProgress)>,
    ) -> Result<crate::ml::layered::engine::LayeredDocumentRun, Box<dyn std::error::Error>> {
        let slot = self
            .layered
            .as_mut()
            .ok_or("no layered-exit package on this Wolf slot")?;
        let runner = slot.runner.as_ref().ok_or("Wolf runner not loaded")?;
        let engine = slot
            .engine
            .as_mut()
            .ok_or("layered-exit engine not loaded")?;
        let run = engine
            .run_l3(
                runner.windowing(),
                signal,
                operating_point,
                control,
                progress,
            )
            .map_err(|error| error as Box<dyn std::error::Error>)?;
        self.last_used = Some(Instant::now());
        Ok(run)
    }

    /// Exit 0 of the slot's layered-exit package, Ark's L2, on the model file of the slot's
    /// Wolf at the windows of `execution` (`wolf.execution`, as L3 reads them), with its own
    /// sessions, without loading Wolf. On the host, the L3 encoder the slot loads later shares
    /// its token embeddings.
    #[cfg(feature = "l3-early-exit")]
    pub(crate) fn layered_exit_0(
        &mut self,
        options: OnnxRuntimeOptions,
        execution: crate::WolfExecutionOptions,
    ) -> Result<crate::ml::layered::engine::LayeredExit0, Box<dyn std::error::Error>> {
        let config = self.wolf_config(execution)?;
        let slot = self
            .layered
            .as_mut()
            .ok_or("no layered-exit package on this Wolf slot")?;
        let exit_0 = crate::ml::layered::engine::LayeredExit0::load(
            &slot.package,
            &config,
            options.normalized(),
        )
        .map_err(|error| error as Box<dyn std::error::Error>)?;
        slot.embeddings = Some(exit_0.embeddings());
        Ok(exit_0)
    }

    /// The Wolf Defender model the loaded session runs, e.g. `wolf-defender-base`.
    pub fn wolf_model_id(&self) -> Option<&str> {
        self.any_wolf_runner().map(|runner| runner.model_id())
    }

    pub(crate) fn model_sha(&self) -> Option<&str> {
        self.model_sha.as_deref()
    }

    pub fn model_name(&self) -> &str {
        self.loaded
            .as_ref()
            .map(|model| model.model_name())
            .unwrap_or(&self.model_name)
    }

    pub fn model_path(&self) -> Option<&Path> {
        self.any_wolf_runner()
            .map(|model| model.model_path())
            .or_else(|| self.loaded.as_ref().map(|model| model.model_path()))
    }

    pub fn precision(&self) -> Option<&str> {
        self.any_wolf_runner()
            .map(|runner| runner.precision())
            .or_else(|| self.loaded.as_ref().map(|model| model.precision()))
    }

    pub fn execution_provider(&self) -> Option<&str> {
        self.any_wolf_runner()
            .map(|runner| runner.execution_provider())
            .or_else(|| self.loaded.as_ref().map(|model| model.execution_provider()))
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded.is_some() || self.any_wolf_runner().is_some()
    }

    pub fn evict_expired(&mut self) {
        if self
            .last_used
            .is_some_and(|last_used| last_used.elapsed() > self.ttl)
        {
            self.force_unload();
        }
    }

    pub(crate) fn force_unload(&mut self) {
        #[cfg(feature = "l3-early-exit")]
        if let Some(slot) = &mut self.layered {
            slot.runner = None;
            slot.engine = None;
        }
        self.wolf_runner = None;
        self.loaded = None;
        self.loaded_backend = None;
        self.loaded_options = None;
        self.last_used = None;
    }

    fn ensure_loaded(
        &mut self,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let options = options.normalized();
        if self.loaded.is_some()
            && self.loaded_backend == Some(backend)
            && self.loaded_options == Some(options)
        {
            return Ok(());
        }
        self.loaded = None;
        self.wolf_runner = None;
        self.loaded_backend = None;
        self.loaded_options = None;

        let candidates: Vec<&str> = self
            .onnx_candidates
            .iter()
            .map(|candidate| candidate.as_str())
            .collect();
        let Some(model) = OnnxTextClassifier::from_dir_with_paths(
            &self.dir,
            self.class_names.clone(),
            self.model_name.clone(),
            &candidates,
            &self.tokenizer_path,
            self.max_len,
            backend,
            options,
        )?
        else {
            return Err("L3 ONNX assets are no longer available".into());
        };
        self.loaded = Some(model);
        self.loaded_backend = Some(backend);
        self.loaded_options = Some(options);
        Ok(())
    }
}

/// The idle TTL of L3 sessions from `PATRONUS_L3_TTL_SECS`; a value that is
/// neither `-1` nor whole seconds is a config error.
pub(crate) fn l3_ttl() -> Result<Duration, String> {
    l3_ttl_from_value(
        std::env::var("PATRONUS_L3_TTL_SECS").ok().as_deref(),
        "PATRONUS_L3_TTL_SECS",
    )
}

/// The idle TTL of L3 sessions of the config key `l3_ttl_secs`, by the
/// variable's rule.
pub(crate) fn l3_ttl_from_key(secs: i64) -> Result<Duration, String> {
    l3_ttl_from_value(Some(&secs.to_string()), "l3_ttl_secs")
}

fn l3_ttl_from_value(value: Option<&str>, source: &str) -> Result<Duration, String> {
    match value {
        // API deployments with sufficient RAM keep sessions resident.  A
        // Duration::MAX TTL is preferable to a magic large finite value: the
        // eviction comparison can never become true during process lifetime.
        Some("-1") => Ok(Duration::MAX),
        Some(value) => value
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|_| format!("{source}: expected whole seconds or -1, got {value:?}")),
        None => Ok(Duration::from_secs(DEFAULT_L3_TTL_SECS)),
    }
}

#[cfg(test)]
mod tests {
    use super::{l3_ttl_from_key, l3_ttl_from_value, LazyOnnxTextClassifier};
    use crate::{ExecutionBackend, OnnxRuntimeOptions};
    use std::time::Duration;

    #[test]
    fn remote_wolf_registration_accepts_metadata_without_a_local_graph() {
        let dir = fake_lazy_onnx_dir("remote-wolf-registration");
        std::fs::remove_file(dir.join("onnx/model.onnx")).unwrap();

        if std::env::var_os("PATRONUS_TEST_REMOTE_WOLF_REGISTRATION").is_some() {
            assert!(LazyOnnxTextClassifier::from_dir_with_paths(
                &dir,
                vec!["benign".into(), "attack".into()],
                crate::assets::WOLF_PIPELINE_MODEL,
                &["onnx/model.onnx"],
                "tokenizer.json",
                256,
            )
            .unwrap()
            .is_some());
            assert!(LazyOnnxTextClassifier::from_dir_with_paths(
                &dir,
                vec!["benign".into(), "attack".into()],
                "another-l3-model",
                &["onnx/model.onnx"],
                "tokenizer.json",
                256,
            )
            .unwrap()
            .is_none());
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }

        assert!(LazyOnnxTextClassifier::from_dir_with_paths(
            &dir,
            vec!["benign".into(), "attack".into()],
            crate::assets::WOLF_PIPELINE_MODEL,
            &["onnx/model.onnx"],
            "tokenizer.json",
            256,
        )
        .unwrap()
        .is_none());
        std::fs::remove_dir_all(dir).unwrap();

        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env("PATRONUS_WOLF_TRITON_URL", "http://wolf-worker.test")
            .env("PATRONUS_TEST_REMOTE_WOLF_REGISTRATION", "1")
            .args([
                "--exact",
                "ml::onnx::tests::remote_wolf_registration_accepts_metadata_without_a_local_graph",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// A TTL passed in (a gateway's `l3_ttl_secs`) wins without parsing an invalid
    /// `PATRONUS_L3_TTL_SECS`; only the env-reading constructor rejects it. In a child process,
    /// as the test sets the environment.
    #[test]
    fn a_passed_ttl_does_not_read_an_invalid_ttl_variable() {
        if std::env::var_os("PATRONUS_TEST_PASSED_L3_TTL").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ml::onnx::tests::a_passed_ttl_does_not_read_an_invalid_ttl_variable",
                ])
                .env("PATRONUS_TEST_PASSED_L3_TTL", "1")
                .env("PATRONUS_L3_TTL_SECS", "invalid")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let dir = fake_lazy_onnx_dir("passed-l3-ttl");
        let ttl = Duration::from_secs(30);
        let model = LazyOnnxTextClassifier::from_dir_with_paths_at_sha(
            &dir,
            vec!["benign".into(), "attack".into()],
            "dedicated-l3",
            &["onnx/model.onnx"],
            "tokenizer.json",
            256,
            "pinned",
            ttl,
        )
        .unwrap()
        .unwrap();
        assert_eq!(model.ttl, ttl);
        let wolf = patronus_ark_core::wolf::WolfConfig::default();
        let model = LazyOnnxTextClassifier::wolf(&dir, &wolf, &["onnx/model.onnx"], ttl)
            .unwrap()
            .unwrap();
        assert_eq!(model.ttl, ttl);
        let error = LazyOnnxTextClassifier::from_dir_with_paths(
            &dir,
            vec!["benign".into(), "attack".into()],
            "dedicated-l3",
            &["onnx/model.onnx"],
            "tokenizer.json",
            256,
        )
        .err()
        .unwrap();
        assert!(
            error.to_string().contains("PATRONUS_L3_TTL_SECS"),
            "{error}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn l3_ttl_supports_resident_sessions_and_the_default() {
        let ttl = |value| l3_ttl_from_value(value, "PATRONUS_L3_TTL_SECS");
        assert_eq!(ttl(Some("-1")), Ok(Duration::MAX));
        assert_eq!(ttl(Some("900")), Ok(Duration::from_secs(900)));
        assert_eq!(ttl(Some("0")), Ok(Duration::ZERO));
        assert_eq!(ttl(None), Ok(Duration::from_secs(300)));
    }

    #[test]
    fn invalid_l3_ttl_is_a_config_error_not_the_default() {
        for value in ["invalid", "", "-2", "1.5", "300s"] {
            let error = l3_ttl_from_value(Some(value), "PATRONUS_L3_TTL_SECS").unwrap_err();
            assert!(error.contains("PATRONUS_L3_TTL_SECS"), "{value}: {error}");
        }
    }

    #[test]
    fn the_l3_ttl_key_reads_like_the_variable_and_names_itself() {
        assert_eq!(l3_ttl_from_key(-1), Ok(Duration::MAX));
        assert_eq!(l3_ttl_from_key(60), Ok(Duration::from_secs(60)));
        for secs in [-2, i64::MIN] {
            let error = l3_ttl_from_key(secs).unwrap_err();
            assert!(error.starts_with("l3_ttl_secs:"), "{secs}: {error}");
        }
    }

    #[test]
    fn eager_classifier_reexport_preserves_raw_logits_and_decisions() {
        let dir = fake_lazy_onnx_dir("core-eager-classifier");
        std::fs::write(
            dir.join("onnx/model.onnx"),
            patronus_ark_core::test_fixtures::WOLF_BATCH_BINARY_ONNX,
        )
        .unwrap();
        std::fs::write(
            dir.join("tokenizer.mmbpe"),
            patronus_ark_core::test_fixtures::TOKENIZER_MMBPE,
        )
        .unwrap();
        // Existing Ark users receive the Core type through the same public path.
        let mut classifier: patronus_ark_core::ml::text_classifier::OnnxTextClassifier =
            super::OnnxTextClassifier::from_dir_with_paths(
                &dir,
                vec!["benign".into(), "attack".into()],
                "fixture",
                &["onnx/model.onnx"],
                "tokenizer.json",
                256,
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
            )
            .unwrap()
            .unwrap();
        let outputs = classifier
            .infer_token_ids_batch_raw(&[&[400], &[900, 400]])
            .unwrap();
        for (output, expected) in outputs.iter().zip([0.0433_f32, 0.1343]) {
            assert_eq!(output.logits[0], 0.0);
            assert!((output.logits[1] - expected).abs() < 1e-6);
            let result = output.decode(&["benign".into(), "attack".into()]);
            assert_eq!(result.class_name, "attack");
            assert_eq!(result.level, "L3");
            assert!((result.confidence - 1.0 / (1.0 + (-f64::from(expected)).exp())).abs() < 1e-6);
        }
        drop(classifier);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn warmup_session_loads_registered_lazy_assets() {
        let dir = fake_lazy_onnx_dir("warmup-session-loads-registered-lazy-assets");
        let mut classifier = LazyOnnxTextClassifier::from_dir_with_paths(
            &dir,
            vec!["benign".to_string(), "attack".to_string()],
            "fake-l3",
            &["onnx/model.onnx"],
            "tokenizer.json",
            16,
        )
        .unwrap()
        .expect("fake lazy metadata should be accepted");

        assert!(classifier
            .warmup_session(
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
                crate::WolfExecutionOptions::default(),
            )
            .is_err());
        assert!(!classifier.is_loaded());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wolf_warmup_validates_profile_and_first_scan_reuses_warmed_session() {
        let dir = fake_lazy_onnx_dir("wolf-warmup-profile");
        let model = dir.join("model_fp16.onnx");
        std::fs::write(
            &model,
            patronus_ark_core::test_fixtures::WOLF_SYNTHETIC_FP16_ONNX,
        )
        .unwrap();
        std::fs::write(
            dir.join("tokenizer.mmbpe"),
            patronus_ark_core::test_fixtures::TOKENIZER_MMBPE,
        )
        .unwrap();
        std::fs::write(dir.join("config.json"), r#"{"num_labels":1}"#).unwrap();
        let mut classifier = LazyOnnxTextClassifier::from_dir_with_paths(
            &dir,
            vec!["benign".into(), "attack".into()],
            crate::assets::WOLF_PIPELINE_MODEL,
            &["model_fp16.onnx"],
            "tokenizer.json",
            256,
        )
        .unwrap()
        .unwrap();
        let execution = crate::WolfExecutionOptions {
            window_tokens: Some(32),
            overlap_tokens: Some(10),
            batch_size: 4,
            ..Default::default()
        };
        // This export has a static batch-one dimension. Reject the requested
        // profile during warmup rather than loading a different default profile.
        assert!(classifier
            .warmup_session(
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
                execution
            )
            .is_err());
        assert!(!classifier.is_loaded());
        std::fs::write(
            &model,
            patronus_ark_core::test_fixtures::WOLF_BATCH_SCALAR_ONNX,
        )
        .unwrap();
        classifier
            .warmup_session(
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
                execution,
            )
            .unwrap();
        std::fs::remove_file(&model).unwrap();
        let output = classifier
            .infer_wolf_document_with_progress(
                &" a".repeat(100),
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
                execution,
                None,
            )
            .unwrap();
        assert_eq!(output.windows, 5);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wolf_lazy_runner_resolves_nested_legacy_bundle_and_reuses_its_session() {
        let dir = std::env::temp_dir().join(format!("ark-nested-wolf-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("l3/onnx/onnx_fp16")).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        std::fs::write(
            dir.join("l3/onnx/onnx_fp16/model_fp16.onnx"),
            patronus_ark_core::test_fixtures::WOLF_SYNTHETIC_FP16_ONNX,
        )
        .unwrap();
        std::fs::write(
            dir.join("l3/tokenizer.mmbpe"),
            patronus_ark_core::test_fixtures::TOKENIZER_MMBPE,
        )
        .unwrap();
        std::fs::write(dir.join("l3/config.json"), r#"{"num_labels":1}"#).unwrap();
        // The slot's Wolf threshold is `wolf.threshold`.
        let mut classifier = LazyOnnxTextClassifier::from_dir_with_paths(
            &dir,
            vec!["benign".into(), "attack".into()],
            crate::assets::WOLF_PIPELINE_MODEL,
            &["l3/onnx/onnx_fp16/model_fp16.onnx"],
            "l3/tokenizer.json",
            256,
        )
        .unwrap()
        .unwrap()
        .with_wolf(patronus_ark_core::wolf::WolfConfig {
            threshold: Some(0.3),
            ..Default::default()
        });
        // Unset window sizes follow the model card: 2048-token windows.
        let output = classifier
            .infer_wolf_document(
                &" a".repeat(300),
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
            )
            .unwrap();
        assert_eq!(output.windows, 1);
        assert_eq!(classifier.precision(), Some("fp16"));
        assert!(classifier.loaded.is_none());
        std::fs::remove_file(dir.join("l3/onnx/onnx_fp16/model_fp16.onnx")).unwrap();
        let output = classifier
            .infer_wolf_document(" a", ExecutionBackend::Cpu, OnnxRuntimeOptions::default())
            .unwrap();
        assert_eq!(output.threshold, 0.3);
        assert!(output.matched);
        assert!(classifier.is_loaded());
        classifier.force_unload();
        assert!(!classifier.is_loaded());

        // Non-default document execution is delegated to Core and shares a
        // session only while its execution profile remains the same.
        let model = dir.join("l3/onnx/onnx_fp16/model_fp16.onnx");
        std::fs::write(
            &model,
            patronus_ark_core::test_fixtures::WOLF_BATCH_SCALAR_ONNX,
        )
        .unwrap();
        let options = crate::WolfExecutionOptions {
            window_tokens: Some(32),
            overlap_tokens: Some(10),
            batch_size: 4,
            ..Default::default()
        };
        let output = classifier
            .infer_wolf_document_with_progress(
                &" a".repeat(100),
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
                options,
                None,
            )
            .unwrap();
        assert_eq!(output.windows, 5);
        std::fs::remove_file(&model).unwrap();
        assert!(classifier
            .infer_wolf_document_with_progress(
                " a",
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
                options,
                None
            )
            .is_ok());
        assert!(classifier
            .infer_wolf_document_with_progress(
                " a",
                ExecutionBackend::Cpu,
                OnnxRuntimeOptions::default(),
                crate::WolfExecutionOptions {
                    batch_size: 2,
                    ..options
                },
                None
            )
            .is_err());
    }

    fn fake_lazy_onnx_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("patronus-ark-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("onnx")).unwrap();
        std::fs::write(dir.join("tokenizer.json"), "{}").unwrap();
        std::fs::write(dir.join("onnx/model.onnx"), []).unwrap();
        dir
    }
}
