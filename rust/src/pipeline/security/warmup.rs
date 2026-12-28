// SPDX-License-Identifier: AGPL-3.0-only
//! Asset synchronization and model-runtime initialization.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use crate::{
    assets,
    ml::{
        dynamic_pii,
        l3_settings::L3ModelSettings,
        ntdb_executor::{manifest::PackageManifest, NtdbExecutor, NtdbPackageSpec},
        onnx::LazyOnnxTextClassifier,
        unified_onnx::LazyUnifiedOnnxClassifier,
    },
    L3Strategy, SecurityAssetProgressCallback, SecurityAssetReadiness, SecurityCategory,
    SecurityFailure, SecurityFailureKind, SecurityFailureStage, SecurityLevel,
    SecurityLevelReadiness,
};

use super::ntdb_l2::{
    ntdb_l2_model_configs_for_category, validate_ntdb_l2_package, NtdbL2ModelConfig,
};
use super::SecurityGateway;
use crate::detectors::shell::shell_risk::ShellRiskPipeline;
use crate::detectors::tool::ToolAssessor;
use patronus_ark_core::warmup::{DownloadPolicy, WarmupOptions};

struct PreparedNtdbAssets {
    config: NtdbL2ModelConfig,
    category_dir: PathBuf,
    manifest: PackageManifest,
    spec: NtdbPackageSpec,
}

/// A layered-exit NTDB package (`layered_exit_v2`): it runs on the Wolf slot of the L3 worker.
#[cfg(feature = "l3-early-exit")]
struct PreparedLayeredPackage {
    config: NtdbL2ModelConfig,
    package_dir: PathBuf,
}

#[derive(Default)]
struct PreparedAssets {
    ntdb: Vec<PreparedNtdbAssets>,
    /// The verified licence and packages of the configured extensions.
    extensions: crate::extensions::Prepared,
    #[cfg(feature = "l3-early-exit")]
    layered: Vec<PreparedLayeredPackage>,
}

impl SecurityGateway {
    /// Backwards-compatible combined lifecycle. New integrations should call
    /// `prepare_assets` in their delivery window and
    /// `warmup_from_local_assets` when starting their runtime.
    pub fn warmup(&mut self) -> Result<(), SecurityFailure> {
        // Before any download: a backend that cannot run fails at once.
        self.check_execution_backend()?;
        self.prepare_assets()?;
        self.warmup_from_local_assets()
    }

    /// Download and verify configured model assets without initializing ONNX,
    /// tokenizers, executors, workers, or model sessions.
    pub fn prepare_assets(&self) -> Result<SecurityAssetReadiness, SecurityFailure> {
        self.prepare_assets_inner(true, None)
            .map_err(|error| asset_failure(error.to_string()))?;
        Ok(self.configured_asset_readiness())
    }

    /// Download and verify configured model assets while reporting per-model
    /// file progress. Callbacks may run concurrently on asset download threads.
    pub fn prepare_assets_with_progress(
        &self,
        progress: SecurityAssetProgressCallback,
    ) -> Result<SecurityAssetReadiness, SecurityFailure> {
        self.prepare_assets_inner(true, Some(&progress))
            .map_err(|error| asset_failure(error.to_string()))?;
        Ok(self.configured_asset_readiness())
    }

    /// Inspect configured model assets without downloading or warming them.
    pub fn asset_readiness(&self) -> SecurityAssetReadiness {
        match self.prepare_assets_inner(false, None) {
            Ok(_) => self.configured_asset_readiness(),
            Err(error) => self.failed_asset_readiness(asset_failure(error.to_string())),
        }
    }

    /// Initialize all configured model runtimes strictly from local assets.
    /// This method has no download path regardless of the gateway's download
    /// policy.
    pub fn warmup_from_local_assets(&mut self) -> Result<(), SecurityFailure> {
        self.check_execution_backend()?;
        self.warmup_from_local_assets_inner()
            .map_err(|error| warmup_failure(error.to_string()))
    }

    /// Fail when Core's `execution_backend` names an accelerator whose ONNX Runtime execution
    /// provider this build or host cannot register: one not compiled in (CUDA without the
    /// `onnx-cuda` feature) or one whose provider libraries do not load (CUDA without
    /// `libonnxruntime_providers_shared.so` and `libonnxruntime_providers_cuda.so`). Wolf and
    /// the other L3 models load on their first job, so without this check every L3 job would
    /// fail there and each result would fall back to its L2 answer. `auto` falls back to the
    /// CPU on its own and `cpu` needs no provider: both pass unchecked.
    fn check_execution_backend(&self) -> Result<(), SecurityFailure> {
        let execution = self.scan_execution();
        let backend = execution.backend();
        if matches!(
            backend,
            crate::ExecutionBackend::Auto | crate::ExecutionBackend::Cpu
        ) {
            return Ok(());
        }
        // The runtime starts with Ark's threading before the first session builder.
        crate::ml::onnx::warmup_runtime();
        crate::ml::onnx::configured_session_builder(
            backend,
            None,
            execution.onnx_runtime_options(),
            None,
        )
        .map(|_| ())
        .map_err(|error| SecurityFailure {
            stage: SecurityFailureStage::Warmup,
            level: None,
            detector_id: None,
            kind: SecurityFailureKind::InitializationFailure,
            retryable: false,
            message: format!("execution_backend {} cannot run: {error}", backend.as_str()),
        })
    }

    fn warmup_from_local_assets_inner(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut metrics = crate::diagnostics::PhaseMetricScope::new(
            "security_local_startup",
            format!("max_level={}", self.max_level.as_str()),
        );
        let base_dir = self.model_base_dir()?;
        let prepared = self.prepare_assets_inner(false, None)?;
        metrics.checkpoint("asset_validation", "downloads=false");
        // Extensions load before any model session: a hook may change how sessions run.
        self.extensions = crate::extensions::Extensions::load_prepared(
            &self.extension_configs,
            prepared.extensions,
        )?;
        if let Some(licence) = self.extensions.licence() {
            log::info!("licensed to {}", licence.customer);
        }
        for description in self.extensions.descriptions() {
            log::info!(
                "extension {} {} loaded",
                description.name,
                description.version
            );
        }
        self.extensions.configure_session_execution()?;
        self.l3_worker
            .configure_strategy(self.scan_execution().l3_strategy());

        log::info!(
            "model_dir={}; max_level={}; downloads=false",
            base_dir.display(),
            self.max_level.as_str()
        );
        let onnx_started = Instant::now();
        let configured_onnx_runtime = crate::ml::onnx::warmup_runtime();
        log::info!(
            "onnx runtime initialized in {:.2} ms; configured_now={}; model_sessions_loaded=true",
            onnx_started.elapsed().as_secs_f64() * 1000.0,
            configured_onnx_runtime
        );

        metrics.checkpoint("onnx_runtime", "");
        #[cfg(feature = "l3-early-exit")]
        {
            self.layered_l2.clear();
            for package in prepared.layered {
                let exit_0 = self.register_layered_package(package.config, package.package_dir)?;
                self.layered_l2.insert(package.config.model_id, exit_0);
            }
        }
        // The L3 sessions build at once, one thread each; they register, and a failure is
        // reported, in the order they were built one after another before.
        let execution = self.scan_execution();
        let max_level = self.max_level;
        let unified_dir = (execution.l3_strategy() == L3Strategy::Multi
            && execution.allows_level(SecurityLevel::L3)
            && execution
                .gates()
                .allows_model(crate::ml::unified_onnx::UNIFIED_MODEL)
            && self.categories.iter().copied().any(|category| {
                execution.allows_l3_category(category)
                    && super::ntdb_l2::classifier_model_configs_for_category(&execution, category)
                        .iter()
                        .any(|config| config.has_l3)
            }))
        .then(|| assets::UNIFIED_L3_ASSET.spec.cache_dir(&base_dir));
        let dynamic_pii = (self.categories.contains(&SecurityCategory::DynamicPii)
            && super::request_queue::dynamic_pii_runs(&execution))
        .then(|| {
            (
                assets::DYNAMIC_PII_ASSET.spec.cache_dir(&base_dir),
                self.loaded_dynamic_pii(&execution),
            )
        });
        let tiger = self.tiger_guard_config(&execution, &base_dir)?;
        let l3_models = self.l3_models.clone();
        let l3_models = &l3_models;

        let mut ntdb_specs = Vec::with_capacity(prepared.ntdb.len());
        let mut builds: Vec<L3Build<'_>> = Vec::new();
        for assets in prepared.ntdb {
            ntdb_specs.push(assets.spec);
            let (execution, base_dir) = (&execution, &base_dir);
            builds.push(Box::new(move || {
                ntdb_l3_worker_model(
                    execution,
                    l3_models,
                    max_level,
                    base_dir,
                    assets.config,
                    &assets.category_dir,
                    &assets.manifest,
                )
                .map(|model| L3Session::Model(assets.config, model.map(Box::new)))
                .map_err(|error| error.to_string())
            }));
        }
        let ntdb_models = builds.len();
        if let Some(bundle_dir) = unified_dir {
            let execution = &execution;
            builds.push(Box::new(move || {
                LazyUnifiedOnnxClassifier::with_settings(&bundle_dir, l3_models)
                    .and_then(|mut classifier| {
                        classifier.warmup_session(
                            execution.backend(),
                            execution.onnx_runtime_options(),
                        )?;
                        Ok(L3Session::Unified(Box::new(classifier), bundle_dir))
                    })
                    .map_err(|error| error.to_string())
            }));
        }
        if let Some((bundle_dir, config)) = dynamic_pii {
            let (backend, options) = (execution.backend(), execution.onnx_runtime_options());
            builds.push(Box::new(move || {
                dynamic_pii::runtime(
                    &bundle_dir,
                    &config.loaded_experts(),
                    l3_models,
                    backend,
                    options,
                )
                .and_then(|mut runtime| {
                    runtime.warmup(&config)?;
                    Ok(L3Session::DynamicPii(Box::new(runtime), bundle_dir))
                })
                .map_err(|error| error.to_string())
            }));
        }
        if let Some(tiger) = tiger {
            let execution = &execution;
            builds.push(Box::new(move || {
                tiger
                    .runner(execution.backend(), execution.onnx_runtime_options())
                    .and_then(|runner| {
                        Ok(L3Session::TigerGuard(Box::new(runner), tiger.dir(None)?))
                    })
                    .map_err(|error| error.to_string())
            }));
        }
        let mut sessions = build_in_parallel(builds).into_iter();

        for session in sessions.by_ref().take(ntdb_models) {
            if let L3Session::Model(config, Some(model)) = session? {
                if config.category == SecurityCategory::Injection {
                    self.wolf_behind_l1(execution.wolf())?;
                }
                self.l3_worker.register_model(config.public_model, *model);
            }
        }

        metrics.checkpoint("worker_registration", "");
        self.shell_command_pipeline = if self.shell_command_configured(&execution) {
            let shell = self.shell_command_config(&base_dir)?;
            let pipeline = ShellRiskPipeline::from_config(&shell).map_err(std::io::Error::other)?;
            let (ask, block) = pipeline.model().cuts();
            log::info!(
                "shell_command model {} loaded from {}; cuts ask={ask} block={block}",
                patronus_ark_core::warmup::SHELL_MODEL,
                shell.path(None).map_err(std::io::Error::other)?.display(),
            );
            metrics.checkpoint("shell_command_l1", "");
            Some(pipeline)
        } else {
            None
        };
        self.tool_call_assessor = if self.tool_call_configured(&execution) {
            let tool = self.tool_call_config(&base_dir)?;
            let assessor = ToolAssessor::from_config(&tool).map_err(std::io::Error::other)?;
            log::info!(
                "tool_call model {} loaded from {}; {} policies",
                patronus_ark_core::warmup::TOOL_MODEL,
                tool.path(None).map_err(std::io::Error::other)?.display(),
                assessor.policies().len(),
            );
            metrics.checkpoint("tool_call_l1", "");
            Some(assessor)
        } else {
            None
        };

        self.orca = if self.routing_configured(&execution) {
            let routing = self.routing_config(&execution, &base_dir)?;
            let orca = routing.load().map_err(std::io::Error::other)?;
            log::info!(
                "routing model {} loaded from {}",
                patronus_ark_core::warmup::ORCA_MODEL,
                routing.path(None).map_err(std::io::Error::other)?.display(),
            );
            metrics.checkpoint("routing_l1", "");
            Some(orca)
        } else {
            None
        };

        for session in sessions {
            match session? {
                L3Session::Model(..) => unreachable!("dedicated models register above"),
                L3Session::Unified(classifier, bundle_dir) => {
                    self.l3_worker.register_unified(*classifier);
                    metrics.checkpoint("unified_l3", "");
                    log::info!(
                        "unified multi-head L3 worker model warmed and registered from {}",
                        bundle_dir.display()
                    );
                }
                L3Session::DynamicPii(runtime, bundle_dir) => {
                    self.l3_worker
                        .register_dynamic_pii(assets::DYNAMIC_PII_ASSET.spec.id, *runtime);
                    metrics.checkpoint("dynamic_pii_l3", "");
                    log::info!(
                        "dynamic-pii L3 worker model registered from {}",
                        bundle_dir.display()
                    );
                }
                L3Session::TigerGuard(runner, dir) => {
                    self.l3_worker.register_tiger_guard(*runner);
                    metrics.checkpoint("tiger_guard_l3", "");
                    log::info!(
                        "tiger_guard L3 worker model registered from {}",
                        dir.display()
                    );
                }
            }
        }

        if ntdb_specs.is_empty() {
            self.ntdb_executor = None;
        } else {
            let started = Instant::now();
            let executor = NtdbExecutor::load_specs(ntdb_specs)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            log::info!(
                "ntdb_executor initialized with {} packages in {:.2} ms",
                executor.len(),
                started.elapsed().as_secs_f64() * 1000.0
            );
            self.ntdb_executor = Some(Mutex::new(executor));
            metrics.checkpoint("l2_executor", "");
        }

        metrics.checkpoint("ready", "");
        Ok(())
    }

    fn prepare_assets_inner(
        &self,
        allow_download: bool,
        progress: Option<&SecurityAssetProgressCallback>,
    ) -> Result<PreparedAssets, Box<dyn std::error::Error>> {
        let base_dir = self.model_base_dir()?;
        let execution = self.scan_execution();
        let mut prepared = PreparedAssets {
            extensions: crate::extensions::prepare(
                &self.extension_configs,
                self.licence_file.as_deref(),
                &base_dir,
                &WarmupOptions {
                    download: if allow_download {
                        self.warmup.download
                    } else {
                        DownloadPolicy::Never
                    },
                    ..self.warmup.clone()
                },
            )?,
            ..PreparedAssets::default()
        };
        let mut prepared_compact_tokenizers = HashSet::new();

        let unified_strategy_multi = execution.l3_strategy() == L3Strategy::Multi;
        let unified_l3_allowed = execution.allows_level(SecurityLevel::L3);
        let unified_model_allowed = execution
            .gates()
            .allows_model(crate::ml::unified_onnx::UNIFIED_MODEL);
        let unified_category_has_l3 = self.categories.iter().copied().any(|category| {
            execution.allows_l3_category(category)
                && super::ntdb_l2::classifier_model_configs_for_category(&execution, category)
                    .iter()
                    .any(|config| config.has_l3)
        });
        log::debug!(
            "checked unified L3 asset preparation state; base_dir={}; allow_download={}; strategy_multi={}; l3_allowed={}; unified_model_allowed={}; category_has_l3={}",
            base_dir.display(),
            allow_download,
            unified_strategy_multi,
            unified_l3_allowed,
            unified_model_allowed,
            unified_category_has_l3
        );

        if unified_strategy_multi
            && unified_l3_allowed
            && unified_model_allowed
            && unified_category_has_l3
        {
            let may_download = allow_download
                && self
                    .categories
                    .iter()
                    .copied()
                    .filter(|category| category.is_unified_classifier())
                    .filter(|category| execution.allows_l3_category(*category))
                    .any(|category| self.should_download_assets_for(category));
            // Runtime startup and readiness checks only consume prepared files.
            // Converting the source tokenizer and weights belongs to delivery.
            assets::UNIFIED_L3_ASSET.prepare_at(
                &base_dir,
                download_policy(may_download),
                allow_download,
                progress,
                self.l3_models.fp16(),
            )?;
        }

        if let Some(tiger) = self.tiger_guard_config(&execution, &base_dir)? {
            let download = allow_download
                && patronus_ark_core::tiger_guard::CATEGORIES
                    .into_iter()
                    .any(|category| self.should_download_assets_for(category));
            patronus_ark_core::warmup::prepare_tiger_guard_assets(
                &tiger,
                &self.core_warmup_options(download),
            )?;
        }

        // Orca belongs to no category: `download` alone decides, as in Core.
        if self.routing_configured(&execution) {
            let routing = self.routing_config(&execution, &base_dir)?;
            let download = allow_download && self.warmup.download == DownloadPolicy::Missing;
            patronus_ark_core::warmup::prepare_orca_assets(
                &routing,
                &self.core_warmup_options(download),
            )
            .map_err(|error| {
                if download {
                    error.to_string()
                } else {
                    format!(
                        "missing routing assets at {}; downloads disabled: {error}",
                        routing.path(None).unwrap_or_default().display()
                    )
                }
            })?;
        }

        for category in &self.categories {
            if *category == SecurityCategory::ShellCommand {
                if !self.shell_command_configured(&execution) {
                    continue;
                }
                let shell = self.shell_command_config(&base_dir)?;
                let download = allow_download && self.should_download_assets_for(*category);
                let report = assets::progress_reporter(
                    progress,
                    SecurityCategory::ShellCommand,
                    patronus_ark_core::warmup::SHELL_MODEL,
                );
                patronus_ark_core::warmup::prepare_shell_assets_with_progress(
                    &shell,
                    &self.core_warmup_options(download),
                    report
                        .as_ref()
                        .map(|report| report as &(dyn Fn(usize, usize) + Send + Sync)),
                )
                .map_err(|error| {
                    if download {
                        error.to_string()
                    } else {
                        format!(
                            "missing shell_command assets at {}; downloads disabled: {error}",
                            shell.path(None).unwrap_or_default().display()
                        )
                    }
                })?;
                continue;
            }
            if *category == SecurityCategory::ToolCall {
                if !self.tool_call_configured(&execution) {
                    continue;
                }
                let tool = self.tool_call_config(&base_dir)?;
                let download = allow_download && self.should_download_assets_for(*category);
                let report = assets::progress_reporter(
                    progress,
                    SecurityCategory::ToolCall,
                    patronus_ark_core::warmup::TOOL_MODEL,
                );
                patronus_ark_core::warmup::prepare_tool_assets_with_progress(
                    &tool,
                    &self.core_warmup_options(download),
                    report
                        .as_ref()
                        .map(|report| report as &(dyn Fn(usize, usize) + Send + Sync)),
                )
                .map_err(|error| {
                    if download {
                        error.to_string()
                    } else {
                        format!(
                            "missing tool_call assets at {}; downloads disabled: {error}",
                            tool.path(None).unwrap_or_default().display()
                        )
                    }
                })?;
                continue;
            }
            if *category == SecurityCategory::DynamicPii {
                if !super::request_queue::dynamic_pii_runs(&execution) {
                    continue;
                }
                // Only the files of the experts the gateway loads.
                let experts = self.loaded_dynamic_pii(&execution).loaded_experts();
                assets::DYNAMIC_PII_ASSET.prepare_files(
                    &base_dir,
                    &patronus_ark_core::mglinerx::files_for(&experts),
                    download_policy(allow_download && self.should_download_assets_for(*category)),
                    allow_download,
                    progress,
                )?;
                continue;
            }

            let category_dir = match category {
                SecurityCategory::Injection => base_dir.join("injection"),
                SecurityCategory::SensitiveDocument => base_dir.join("sensitive_document"),
                SecurityCategory::Routing => base_dir.join("routing"),
                SecurityCategory::UnsafeAction => base_dir.join("threat"),
                SecurityCategory::Dlp
                | SecurityCategory::Pii
                | SecurityCategory::Jailbreak
                | SecurityCategory::PromptExtraction
                | SecurityCategory::ToolPoisoning
                | SecurityCategory::AgentConfigTampering
                | SecurityCategory::MemoryPoisoning
                | SecurityCategory::Exfiltration
                | SecurityCategory::ResourceExhaustion
                | SecurityCategory::HarmfulContent
                | SecurityCategory::ToxicLanguage => continue,
                SecurityCategory::DynamicPii
                | SecurityCategory::ShellCommand
                | SecurityCategory::ToolCall => {
                    unreachable!("handled above")
                }
            };
            let configs = if execution.l3_strategy() == L3Strategy::Dedicated
                && execution.allows_level(SecurityLevel::L3)
                && execution.allows_l3_category(*category)
            {
                super::ntdb_l2::classifier_model_configs_for_category(&execution, *category)
            } else {
                ntdb_l2_model_configs_for_category(&execution, *category)
            };
            if configs.is_empty() {
                continue;
            }
            if *category == SecurityCategory::SensitiveDocument {
                patronus_ark_core::deprecation::warn_deprecated(
                    super::ntdb_l2::OLD_SENSITIVE_DOCUMENT,
                    super::ntdb_l2::SENSITIVE_DOCUMENT_REPLACEMENT,
                );
            }

            // A configured extension package may provide the category's L2 package; Lion's
            // (`multi`) keeps the package its promotion was tuned on.
            let provided = (execution.l3_strategy() != L3Strategy::Multi)
                .then(|| prepared.extensions.l2_package(category.as_str()))
                .flatten();
            for config in configs {
                let (package_dir, official_package_current) =
                    l2_package_dir(&config.package, provided.clone(), &base_dir);
                if !official_package_current {
                    if allow_download && self.should_download_assets_for(*category) {
                        log::info!(
                            "{}/{} NTDB L2 package missing; downloading package",
                            category.as_str(),
                            config.public_model
                        );
                        assets::prepare_ntdb_l2_package(
                            &config.package,
                            *category,
                            &base_dir,
                            DownloadPolicy::Missing,
                            progress,
                        )?;
                    } else {
                        return Err(format!(
                            "missing {} L2 package at {}, or cached revision is outdated; downloads disabled",
                            config.public_model,
                            package_dir.display()
                        )
                        .into());
                    }
                }

                #[cfg(feature = "l3-early-exit")]
                if super::ntdb_l2::layered_package(&package_dir)? {
                    prepared.layered.push(PreparedLayeredPackage {
                        config,
                        package_dir,
                    });
                    continue;
                }
                let (spec, manifest) = validate_ntdb_l2_package(config, package_dir.clone())?;
                if let Some(notice) = crate::ml::ntdb_executor::manifest::deprecated_contract_notice(
                    category.as_str(),
                    &manifest.runtime_contract,
                ) {
                    log::warn!("{notice}");
                }
                // A package already at its pin got its compact tokenizer when it was
                // downloaded; only a package fetched just now reads its tokenizer.json.
                if allow_download && !official_package_current {
                    if let Err(error) = assets::prepare_ntdb_l2_compact_tokenizer(
                        &manifest,
                        &package_dir,
                        &base_dir,
                        &mut prepared_compact_tokenizers,
                    ) {
                        log::warn!(
                            "failed to prepare compact tokenizer for downloaded {}/{} package: {error}; tokenizer.json remains available",
                            category.as_str(),
                            config.public_model
                        );
                    }
                }
                prepared.ntdb.push(PreparedNtdbAssets {
                    config,
                    category_dir: category_dir.clone(),
                    manifest,
                    spec,
                });
            }

            if execution.l3_strategy() == L3Strategy::Dedicated
                && execution.allows_level(SecurityLevel::L3)
                && execution.allows_l3_category(*category)
            {
                let download = allow_download && self.should_download_assets_for(*category);
                if *category == SecurityCategory::Injection {
                    // Core pins, prepares and caches Wolf; ARK only picks the model.
                    let wolf = execution.wolf().resolved(Some(&base_dir))?;
                    let report = assets::progress_reporter(
                        progress,
                        SecurityCategory::Injection,
                        wolf.model.spec().id,
                    );
                    if wolf.triton.enabled(&patronus_ark_core::wolf::WOLF_TRITON) {
                        // A remote Worker has only tokenizer metadata, not ONNX weights.
                        // Validate the pinned Triton model with a real inference now.
                        patronus_ark_core::wolf::WolfRunner::new(
                            &wolf,
                            execution.backend(),
                            execution.onnx_runtime_options(),
                        )?;
                    } else {
                        patronus_ark_core::warmup::prepare_wolf_assets_with_progress(
                            &wolf,
                            &self.core_warmup_options(download),
                            report
                                .as_ref()
                                .map(|report| report as &(dyn Fn(usize, usize) + Send + Sync)),
                        )
                        .map_err(|error| {
                            if download {
                                error.to_string()
                            } else {
                                format!("missing injection dedicated L3 assets; downloads disabled: {error}")
                            }
                        })?;
                    }
                } else if let Some(asset) = assets::dedicated_l3_asset(*category) {
                    asset.prepare_at(
                        &base_dir,
                        download_policy(download),
                        allow_download,
                        None,
                        self.l3_models.fp16(),
                    )?;
                }
            }
        }

        Ok(prepared)
    }

    fn configured_asset_readiness(&self) -> SecurityAssetReadiness {
        let execution = self.scan_execution();
        let l2_configured =
            self.categories.iter().copied().any(|category| {
                !ntdb_l2_model_configs_for_category(&execution, category).is_empty()
            });
        let classifier_l3 = if execution.l3_strategy() == L3Strategy::Multi {
            execution
                .gates()
                .allows_model(crate::ml::unified_onnx::UNIFIED_MODEL)
                && self.categories.iter().copied().any(|category| {
                    execution.allows_l3_category(category)
                        && super::ntdb_l2::classifier_model_configs_for_category(
                            &execution, category,
                        )
                        .iter()
                        .any(|config| config.has_l3)
                })
        } else {
            self.categories.iter().copied().any(|category| {
                execution.allows_l3_category(category)
                    && super::ntdb_l2::classifier_model_configs_for_category(&execution, category)
                        .iter()
                        .any(|config| config.has_l3)
            })
        };
        let l3_configured = execution.allows_level(SecurityLevel::L3)
            && (classifier_l3
                || (self.categories.contains(&SecurityCategory::DynamicPii)
                    && super::request_queue::dynamic_pii_runs(&execution)));
        SecurityAssetReadiness {
            l1: configured_level_readiness(
                self.shell_command_configured(&execution) || self.tool_call_configured(&execution),
            ),
            l2: configured_level_readiness(l2_configured),
            l3: configured_level_readiness(l3_configured),
        }
    }

    fn failed_asset_readiness(&self, failure: SecurityFailure) -> SecurityAssetReadiness {
        let configured = self.configured_asset_readiness();
        SecurityAssetReadiness {
            l1: failed_configured_level(configured.l1, failure.clone()),
            l2: failed_configured_level(configured.l2, failure.clone()),
            l3: failed_configured_level(configured.l3, failure),
        }
    }

    /// Core's warmup options (the config's download keys) for one
    /// preparation step that may download when `download`.
    fn core_warmup_options(&self, download: bool) -> patronus_ark_core::warmup::WarmupOptions {
        patronus_ark_core::warmup::WarmupOptions {
            download: download_policy(download),
            ..self.warmup.clone()
        }
    }

    pub(super) fn model_base_dir(&self) -> Result<PathBuf, Box<dyn std::error::Error>> {
        Ok(patronus_ark_core::warmup::model_cache_root(
            self.cache_root.as_deref(),
        )?)
    }

    /// Load the layered-exit package in `package_dir` on Wolf: exit 0 is Ark's L2 (returned,
    /// on Wolf's model file and windows, without Wolf), the rest L3 on Wolf's L3 worker slot,
    /// registered when L3 can run for the package's category, under either L3 strategy; the
    /// slot loads Wolf with the package's engine when its first L3 job runs. Without L3,
    /// exit 0 answers alone.
    #[cfg(feature = "l3-early-exit")]
    fn register_layered_package(
        &self,
        config: NtdbL2ModelConfig,
        package_dir: PathBuf,
    ) -> Result<crate::ml::layered::engine::LayeredExit0, Box<dyn std::error::Error>> {
        if config.category != SecurityCategory::Injection {
            return Err(format!(
                "a layered-exit NTDB package runs on Wolf (injection), not on {}",
                config.category.as_str()
            )
            .into());
        }
        let execution = self.scan_execution();
        let Some(model) = ntdb_injection_l3_worker_model(
            &self.model_base_dir()?,
            execution.wolf(),
            self.l3_models.ttl()?,
        )?
        else {
            return Err("the layered-exit NTDB package needs the Wolf bundle".into());
        };
        self.register_layered_wolf(config, model, package_dir)
    }

    /// [`Self::register_layered_package`] on the Wolf classifier `wolf`.
    #[cfg(feature = "l3-early-exit")]
    pub(super) fn register_layered_wolf(
        &self,
        config: NtdbL2ModelConfig,
        wolf: crate::ml::onnx::LazyOnnxTextClassifier,
        package_dir: PathBuf,
    ) -> Result<crate::ml::layered::engine::LayeredExit0, Box<dyn std::error::Error>> {
        let execution = self.scan_execution();
        let mut model = wolf.with_layered_package(package_dir);
        // A package without every operating point a request can name fails here.
        let exit_0 =
            model.layered_exit_0(execution.onnx_runtime_options(), execution.wolf().execution)?;
        if config.has_l3
            && self.max_level >= SecurityLevel::L3
            && execution.allows_l3_category(config.category)
        {
            self.wolf_behind_l1(execution.wolf())?;
            self.l3_worker.register_model(config.public_model, model);
        }
        Ok(exit_0)
    }

    /// Core's Tiger Guard config with its bundle below the model cache root
    /// `base_dir`, when Tiger Guard runs: configured, L3 on and one of its
    /// categories configured with L3.
    fn tiger_guard_config(
        &self,
        execution: &crate::ScanExecution,
        base_dir: &Path,
    ) -> Result<Option<patronus_ark_core::tiger_guard::TigerGuardConfig>, Box<dyn std::error::Error>>
    {
        let Some(tiger) = execution.tiger_guard() else {
            return Ok(None);
        };
        let runs = self.max_level >= SecurityLevel::L3
            && execution.allows_level(SecurityLevel::L3)
            && patronus_ark_core::tiger_guard::CATEGORIES
                .into_iter()
                .any(|category| {
                    self.categories.contains(&category) && execution.allows_l3_category(category)
                });
        if !runs {
            return Ok(None);
        }
        Ok(Some(tiger.resolved(Some(base_dir))?))
    }

    /// Wolf answers what the cascade escalates for injection, as in Core: the
    /// injection L1 model reads the text in chunks of Wolf's tokens (its
    /// tokenizer loaded without a second Wolf session) and runs at its cuts
    /// in front of Wolf
    /// ([`patronus_ark_core::cascade::ScanGateMatrix::l1_cuts_before_wolf`]).
    /// The gateway keeps its gates at the model's own cuts too, for the
    /// requests Wolf does not answer ([`Self::wolf_runs`]).
    pub(super) fn wolf_behind_l1(
        &self,
        wolf: &patronus_ark_core::wolf::WolfConfig,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if self.chunk_tokenizer.get().is_some() {
            return Ok(());
        }
        let config = wolf.resolved(Some(&self.model_base_dir()?))?;
        let tokenizer = patronus_ark_core::wolf::WolfTokenizer::load(&config)?;
        let mut execution = self.execution.lock().expect("execution mutex poisoned");
        let own_cuts = execution.gates().clone();
        execution.gates_mut().l1_cuts_before_wolf()?;
        let _ = self.gates_at_own_cuts.set(own_cuts);
        let _ = self.chunk_tokenizer.set(tokenizer);
        Ok(())
    }

    /// The gateway's dynamic PII config without the experts its own gates switch off
    /// (`mglinerx:<id>`): those are never downloaded or loaded.
    pub(super) fn loaded_dynamic_pii(
        &self,
        execution: &crate::ScanExecution,
    ) -> crate::DynamicPiiConfig {
        self.dynamic_pii_config().without_gated_experts(|expert| {
            execution
                .gates()
                .allows_model(&patronus_ark_core::mglinerx::expert_gate(expert))
        })
    }

    /// Whether Wolf answers what `execution`'s cascade escalates for
    /// injection: Wolf is behind L1 ([`Self::wolf_behind_l1`]) and
    /// injection's L3 may run, as Core's scanner takes Wolf's cuts only
    /// where Wolf runs.
    pub(super) fn wolf_runs(&self, execution: &crate::ScanExecution) -> bool {
        self.chunk_tokenizer.get().is_some()
            && execution.allows_level(SecurityLevel::L3)
            && execution.allows_l3_category(SecurityCategory::Injection)
    }
}

fn configured_level_readiness(configured: bool) -> SecurityLevelReadiness {
    if configured {
        SecurityLevelReadiness::Ready
    } else {
        SecurityLevelReadiness::NotConfigured
    }
}

fn failed_configured_level(
    configured: SecurityLevelReadiness,
    failure: SecurityFailure,
) -> SecurityLevelReadiness {
    match configured {
        SecurityLevelReadiness::NotConfigured => SecurityLevelReadiness::NotConfigured,
        SecurityLevelReadiness::Ready | SecurityLevelReadiness::NotReady { .. } => {
            SecurityLevelReadiness::NotReady {
                failures: vec![failure],
            }
        }
    }
}

fn asset_failure(message: String) -> SecurityFailure {
    let mut failure = warmup_failure(message);
    failure.stage = SecurityFailureStage::Asset;
    failure
}

fn warmup_failure(message: String) -> SecurityFailure {
    let lower = message.to_lowercase();
    let (stage, kind, retryable) = if lower.contains("integrity")
        || lower.contains("checksum")
        || lower.contains("hash mismatch")
    {
        (
            SecurityFailureStage::Asset,
            SecurityFailureKind::IntegrityFailure,
            false,
        )
    } else if lower.contains("missing")
        || lower.contains("not found")
        || lower.contains("no such file")
    {
        (
            SecurityFailureStage::Asset,
            SecurityFailureKind::MissingAsset,
            true,
        )
    } else {
        (
            SecurityFailureStage::Warmup,
            SecurityFailureKind::InitializationFailure,
            false,
        )
    };
    SecurityFailure {
        stage,
        level: None,
        detector_id: None,
        kind,
        retryable,
        message,
    }
}

/// An L3 session warmup builds; [`build_in_parallel`] builds them at once. The sessions are
/// boxed, as their sizes differ widely.
enum L3Session {
    /// A dedicated L3 worker model (Wolf, Orca, Panther, Threat) of an NTDB package, warmed;
    /// `None` when the package runs no L3 here.
    Model(NtdbL2ModelConfig, Option<Box<LazyOnnxTextClassifier>>),
    Unified(Box<LazyUnifiedOnnxClassifier>, PathBuf),
    DynamicPii(Box<patronus_ark_core::mglinerx::Runtime>, PathBuf),
    TigerGuard(Box<patronus_ark_core::wolf::WolfRunner>, PathBuf),
}

/// One build of [`build_in_parallel`]; its error is the message warmup reports.
type Build<'a, T> = Box<dyn FnOnce() -> Result<T, String> + Send + 'a>;
type L3Build<'a> = Build<'a, L3Session>;

/// Run every build on a thread of its own and return the results in the order of `builds`;
/// a build that fails leaves the others running to their end.
fn build_in_parallel<T: Send>(builds: Vec<Build<'_, T>>) -> Vec<Result<T, String>> {
    std::thread::scope(|scope| {
        let handles = builds
            .into_iter()
            .map(|build| scope.spawn(build))
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

/// The warmed dedicated L3 worker model of the NTDB package `config` in `category_dir`, or
/// `None` when the package has no L3, L3 cannot run for its category, or the unified model
/// (`multi`) serves it.
fn ntdb_l3_worker_model(
    execution: &crate::ScanExecution,
    l3_models: &L3ModelSettings,
    max_level: SecurityLevel,
    base_dir: &Path,
    config: NtdbL2ModelConfig,
    category_dir: &Path,
    manifest: &PackageManifest,
) -> Result<Option<LazyOnnxTextClassifier>, Box<dyn std::error::Error>> {
    if !config.has_l3
        || max_level < SecurityLevel::L3
        || !execution.allows_l3_category(config.category)
        || execution.l3_strategy() == L3Strategy::Multi
    {
        return Ok(None);
    }
    let ttl = l3_models.ttl()?;
    let model = match config.category {
        SecurityCategory::Injection => {
            ntdb_injection_l3_worker_model(base_dir, execution.wolf(), ttl)?
        }
        SecurityCategory::SensitiveDocument => {
            let asset = revision_pinned_l3_asset(config.category)?;
            LazyOnnxTextClassifier::from_dir_with_paths_at_sha(
                category_dir,
                manifest.task.labels.clone(),
                config.public_model,
                sensitive_l3_onnx_paths(l3_models.fp16()),
                "prompts/tokenizer.json",
                256,
                asset.spec.revision,
                ttl,
            )?
        }
        SecurityCategory::Routing | SecurityCategory::UnsafeAction => {
            let asset = revision_pinned_l3_asset(config.category)?;
            LazyOnnxTextClassifier::from_dir_with_paths_at_sha(
                category_dir,
                manifest.task.labels.clone(),
                config.public_model,
                dedicated_l3_onnx_paths(l3_models.fp16()),
                "l3/tokenizer.json",
                256,
                asset.spec.revision,
                ttl,
            )?
        }
        _ => return Ok(None),
    };
    let Some(mut model) = model else {
        return Ok(None);
    };
    model.warmup_session(
        execution.backend(),
        execution.onnx_runtime_options(),
        execution.wolf().execution,
    )?;
    Ok(Some(model))
}

fn ntdb_injection_l3_worker_model(
    base_dir: &Path,
    wolf: &patronus_ark_core::wolf::WolfConfig,
    ttl: std::time::Duration,
) -> Result<Option<LazyOnnxTextClassifier>, Box<dyn std::error::Error>> {
    let graphs = patronus_ark_core::wolf::graph_candidates(wolf.model.spec(), wolf.precision)?;
    LazyOnnxTextClassifier::wolf(wolf.dir(Some(base_dir))?, wolf, &graphs, ttl)
}

/// Core's download policy for one ARK preparation step.
fn download_policy(download: bool) -> DownloadPolicy {
    if download {
        DownloadPolicy::Missing
    } else {
        DownloadPolicy::Never
    }
}

fn dedicated_l3_onnx_paths(fp16: bool) -> &'static [&'static str] {
    if fp16 {
        &[
            "l3/onnx/onnx_fp16/model_fp16.onnx",
            "l3/onnx/int8_int4_embeddings/model.onnx",
        ]
    } else {
        &[
            "l3/onnx/int8_int4_embeddings/model.onnx",
            "l3/onnx/onnx_fp16/model_fp16.onnx",
        ]
    }
}

fn sensitive_l3_onnx_paths(fp16: bool) -> &'static [&'static str] {
    if fp16 {
        &[
            "prompts/onnx/onnx_fp16/model_fp16.onnx",
            "prompts/onnx/int8_int4_embeddings/model.onnx",
        ]
    } else {
        &[
            "prompts/onnx/int8_int4_embeddings/model.onnx",
            "prompts/onnx/onnx_fp16/model_fp16.onnx",
        ]
    }
}

fn revision_pinned_l3_asset(
    category: SecurityCategory,
) -> Result<assets::PipelineModelAssetSpec, Box<dyn std::error::Error>> {
    assets::dedicated_l3_asset(category).ok_or_else(|| {
        format!(
            "missing revision-pinned L3 asset for '{}'",
            category.as_str()
        )
        .into()
    })
}

/// Where the L2 package `spec` is read from, and whether it is in place without a download: the
/// directory its environment variable names, else the one a configured extension package
/// provides (`provided`, verified with that package), else its cache directory below
/// `base_dir` when that holds its pin.
fn l2_package_dir(
    spec: &patronus_ark_core::model_assets::ModelSpec,
    provided: Option<PathBuf>,
    base_dir: &Path,
) -> (PathBuf, bool) {
    if let Some(dir) = spec.override_dir() {
        return (dir, true);
    }
    if let Some(dir) = provided {
        return (dir, true);
    }
    (
        spec.dir(base_dir),
        assets::ntdb_l2_package_current(spec, base_dir),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A gateway prepares mGLiNERx's shared part and the graphs of the experts it loads: a
    /// cache with only expert A's graphs is complete while K is gated off, and is not once
    /// K runs.
    #[test]
    fn dynamic_pii_prepares_only_the_experts_the_gateway_loads() {
        use patronus_ark_core::mglinerx::{files_for, MGLINERX};
        let root = std::env::temp_dir().join(format!("ark-mglinerx-files-{}", std::process::id()));
        let dir = MGLINERX.cache_dir(&root);
        for file in files_for(&["A".to_string()]) {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        }
        MGLINERX.mark_current(&dir).unwrap();
        let gateway = |models: serde_json::Value| {
            let config: crate::GatewayConfig = serde_json::from_value(serde_json::json!({
                "categories": ["dynamic_pii"],
                "cache_root": root,
                "download": "never",
                "models": models,
                "dynamic_pii": {"labels": ["person"], "experts": ["A", "K"]},
            }))
            .unwrap();
            SecurityGateway::new(config).unwrap()
        };
        gateway(serde_json::json!({"mglinerx:K": false}))
            .prepare_assets_inner(false, None)
            .unwrap();
        assert!(gateway(serde_json::json!({}))
            .prepare_assets_inner(false, None)
            .is_err());
        std::fs::remove_dir_all(root).ok();
    }

    /// An extension's L2 package replaces the cached one and needs no download.
    #[test]
    fn a_provided_l2_package_replaces_the_cached_one() {
        let spec = crate::assets::specs::NTDB_ROUTING.spec;
        let base = Path::new("/nonexistent-cache");
        if spec.override_dir().is_some() {
            return; // the environment names the directory; it wins over both
        }
        assert_eq!(
            l2_package_dir(&spec, Some(PathBuf::from("/ext/l2")), base),
            (PathBuf::from("/ext/l2"), true)
        );
        assert_eq!(l2_package_dir(&spec, None, base), (spec.dir(base), false));
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    /// The builds run at once (each waits for all the others at a barrier), every one runs
    /// to its end although one fails, and each result keeps the place of its build, so
    /// warmup registers the sessions and reports the failure in the order of the builds.
    #[test]
    fn every_build_runs_at_once_and_a_failure_keeps_its_place() {
        let started = Barrier::new(4);
        let built = AtomicUsize::new(0);
        let builds = (0..4)
            .map(|index| -> Build<'_, usize> {
                let (started, built) = (&started, &built);
                Box::new(move || {
                    started.wait();
                    built.fetch_add(1, Ordering::SeqCst);
                    if index == 1 {
                        Err("model 1 failed".into())
                    } else {
                        Ok(index)
                    }
                })
            })
            .collect();

        let results = build_in_parallel(builds);

        assert_eq!(built.load(Ordering::SeqCst), 4);
        assert_eq!(
            results,
            vec![Ok(0), Err("model 1 failed".to_string()), Ok(2), Ok(3)]
        );
    }
}
