// SPDX-License-Identifier: AGPL-3.0-only
//! Asset synchronization and model-runtime initialization.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use crate::{
    assets,
    gliner_onnx_engine::GlinerEngine,
    ml::{
        dynamic_pii::DynamicPiiRuntime,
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
use patronus_ark_core::warmup::DownloadPolicy;

struct PreparedNtdbAssets {
    config: NtdbL2ModelConfig,
    category_dir: PathBuf,
    manifest: PackageManifest,
    spec: NtdbPackageSpec,
}

/// A layered-exit NTDB package (`layered_exit_v1`): it runs on the Wolf slot of the L3 worker.
#[cfg(feature = "l3-early-exit")]
struct PreparedLayeredPackage {
    config: NtdbL2ModelConfig,
    package_dir: PathBuf,
}

#[derive(Default)]
struct PreparedAssets {
    ntdb: Vec<PreparedNtdbAssets>,
    #[cfg(feature = "l3-early-exit")]
    layered: Vec<PreparedLayeredPackage>,
}

impl SecurityGateway {
    /// Backwards-compatible combined lifecycle. New integrations should call
    /// `prepare_assets` in their delivery window and
    /// `warmup_from_local_assets` when starting their runtime.
    pub fn warmup(&mut self) -> Result<(), SecurityFailure> {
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
        self.warmup_from_local_assets_inner()
            .map_err(|error| warmup_failure(error.to_string()))
    }

    fn warmup_from_local_assets_inner(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut metrics = crate::diagnostics::PhaseMetricScope::new(
            "security_local_startup",
            format!("max_level={}", self.max_level.as_str()),
        );
        self.distributed_fingerprints.take();
        let base_dir = self.model_base_dir()?;
        let prepared = self.prepare_assets_inner(false, None)?;
        metrics.checkpoint("asset_validation", "downloads=false");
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
            self.layered_models.clear();
            for package in prepared.layered {
                self.register_layered_l3_worker_model(package.config, package.package_dir)?;
                self.layered_models.insert(package.config.model_id);
            }
        }
        let mut ntdb_specs = Vec::with_capacity(prepared.ntdb.len());
        for assets in prepared.ntdb {
            self.register_ntdb_l3_worker_model(
                assets.config,
                &assets.category_dir,
                &assets.manifest,
            )?;
            ntdb_specs.push(assets.spec);
        }

        metrics.checkpoint("worker_registration", "");
        let execution = self.scan_execution();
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
        if execution.l3_strategy() == L3Strategy::Multi
            && execution.allows_level(SecurityLevel::L3)
            && execution
                .gates()
                .allows_model(crate::ml::unified_onnx::UNIFIED_MODEL)
            && self.categories.iter().copied().any(|category| {
                self.allows_l3_category(category)
                    && super::ntdb_l2::classifier_model_configs_for_category(&execution, category)
                        .iter()
                        .any(|config| config.has_l3)
            })
        {
            let bundle_dir = assets::UNIFIED_L3_ASSET.spec.cache_dir(&base_dir);
            let mut classifier = LazyUnifiedOnnxClassifier::from_dir(&bundle_dir)?;
            classifier.warmup_session(execution.backend(), execution.onnx_runtime_options())?;
            self.l3_worker.register_unified(classifier);
            metrics.checkpoint("unified_l3", "");
            log::info!(
                "unified multi-head L3 worker model warmed and registered from {}",
                bundle_dir.display()
            );
        }

        if self.categories.contains(&SecurityCategory::DynamicPii)
            && self.allows_l3_category(SecurityCategory::DynamicPii)
            && self.max_level >= SecurityLevel::L3
            && self.scan_execution().allows_level(SecurityLevel::L3)
            && self
                .scan_execution()
                .gates()
                .allows_model(assets::DYNAMIC_PII_ASSET.spec.id)
        {
            let bundle_dir = assets::DYNAMIC_PII_ASSET.spec.cache_dir(&base_dir);
            let mut runtime = DynamicPiiRuntime::from_path(&bundle_dir)?;
            runtime.warmup(&self.dynamic_pii_config())?;
            self.l3_worker
                .register_dynamic_pii(assets::DYNAMIC_PII_ASSET.spec.id, runtime);
            metrics.checkpoint("dynamic_pii_l3", "");
            log::info!(
                "dynamic-pii L3 worker model registered from {}",
                bundle_dir.display()
            );
        }

        if let Some(tiger) = self.tiger_guard_config(&execution, &base_dir)? {
            let runner = tiger.runner(execution.backend(), execution.onnx_runtime_options())?;
            self.l3_worker.register_tiger_guard(runner);
            metrics.checkpoint("tiger_guard_l3", "");
            log::info!(
                "tiger_guard L3 worker model registered from {}",
                tiger.dir(None)?.display()
            );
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
            // L2 local inference does not need distributed export identities.
            // Keep the L3 identity bound to the just-loaded background runtime.
            if self.max_level >= SecurityLevel::L3 {
                self.distributed_ntdb_fingerprints()
                    .map_err(std::io::Error::other)?;
                metrics.checkpoint("distributed_fingerprints", "");
            }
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
        let mut prepared = PreparedAssets::default();
        let mut prepared_compact_tokenizers = HashSet::new();

        let unified_strategy_multi = execution.l3_strategy() == L3Strategy::Multi;
        let unified_l3_allowed = execution.allows_level(SecurityLevel::L3);
        let unified_model_allowed = execution
            .gates()
            .allows_model(crate::ml::unified_onnx::UNIFIED_MODEL);
        let unified_category_has_l3 = self.categories.iter().copied().any(|category| {
            self.allows_l3_category(category)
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
                    .filter(|category| self.allows_l3_category(*category))
                    .any(|category| self.should_download_assets_for(category));
            // Runtime startup and readiness checks only consume prepared files.
            // Converting the source tokenizer and weights belongs to delivery.
            assets::UNIFIED_L3_ASSET.prepare(
                &base_dir,
                download_policy(may_download),
                allow_download,
                progress,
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
                if !self.allows_l3_category(*category)
                    || self.max_level < SecurityLevel::L3
                    || !execution.allows_level(SecurityLevel::L3)
                    || !execution
                        .gates()
                        .allows_model(assets::DYNAMIC_PII_ASSET.spec.id)
                {
                    continue;
                }
                if std::env::var("PATRONUS_GLINER_TRITON_URL").is_ok_and(|value| !value.is_empty())
                {
                    // Tokenization stays on the Worker; inference weights live on L4.
                    GlinerEngine::validate_path(
                        assets::DYNAMIC_PII_ASSET.spec.cache_dir(&base_dir),
                    )?;
                } else {
                    assets::DYNAMIC_PII_ASSET.prepare(
                        &base_dir,
                        download_policy(
                            allow_download && self.should_download_assets_for(*category),
                        ),
                        allow_download,
                        progress,
                    )?;
                }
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
                && self.allows_l3_category(*category)
            {
                super::ntdb_l2::classifier_model_configs_for_category(&execution, *category)
            } else {
                ntdb_l2_model_configs_for_category(&execution, *category)
            };
            if configs.is_empty() {
                continue;
            }

            for config in configs {
                let env_override = config.package.override_dir().is_some();
                let package_dir = config.package.dir(&base_dir);
                let official_package_current =
                    env_override || assets::ntdb_l2_package_current(&config.package, &base_dir);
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
                if allow_download && !env_override {
                    if let Err(error) = assets::prepare_cached_ntdb_l2_compact_tokenizer(
                        &manifest,
                        &package_dir,
                        &base_dir,
                        &mut prepared_compact_tokenizers,
                    ) {
                        log::warn!(
                            "failed to prepare compact tokenizer for cached {}/{} package: {error}; tokenizer.json remains available",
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
                && self.allows_l3_category(*category)
            {
                let download = allow_download && self.should_download_assets_for(*category);
                if *category == SecurityCategory::Injection {
                    // Core pins, prepares and caches Wolf; ARK only picks the model.
                    let wolf = patronus_ark_core::wolf::WolfConfig {
                        bundle_dir: Some(execution.wolf().dir(Some(&base_dir))?),
                        ..execution.wolf().clone()
                    };
                    let report = assets::progress_reporter(
                        progress,
                        SecurityCategory::Injection,
                        wolf.model.spec().id,
                    );
                    if std::env::var("PATRONUS_WOLF_TRITON_URL")
                        .is_ok_and(|value| !value.is_empty())
                    {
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
                    asset.prepare(&base_dir, download_policy(download), allow_download, None)?;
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
                    self.allows_l3_category(category)
                        && super::ntdb_l2::classifier_model_configs_for_category(
                            &execution, category,
                        )
                        .iter()
                        .any(|config| config.has_l3)
                })
        } else {
            self.categories.iter().copied().any(|category| {
                self.allows_l3_category(category)
                    && super::ntdb_l2::classifier_model_configs_for_category(&execution, category)
                        .iter()
                        .any(|config| config.has_l3)
            })
        };
        let l3_configured = execution.allows_level(SecurityLevel::L3)
            && (classifier_l3
                || (self.categories.contains(&SecurityCategory::DynamicPii)
                    && self.allows_l3_category(SecurityCategory::DynamicPii)
                    && execution
                        .gates()
                        .allows_model(assets::DYNAMIC_PII_ASSET.spec.id)));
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

    /// Register Wolf with the layered-exit package in `package_dir` on its L3 worker slot.
    #[cfg(feature = "l3-early-exit")]
    fn register_layered_l3_worker_model(
        &self,
        config: NtdbL2ModelConfig,
        package_dir: PathBuf,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let execution = self.scan_execution();
        layered_package_can_run(
            config,
            self.max_level,
            self.allows_l3_category(config.category),
            execution.l3_strategy(),
        )?;
        let Some(model) =
            ntdb_injection_l3_worker_model(&self.model_base_dir()?, execution.wolf())?
        else {
            return Err("the layered-exit NTDB package needs the Wolf bundle".into());
        };
        // Load the engine now: a package without every operating point a request can name
        // fails the start-up instead of the first request.
        let mut model = model.with_layered_package(package_dir);
        model.ensure_layered_loaded(
            execution.ntdb_decision_threshold_point().as_str(),
            execution.backend(),
            execution.onnx_runtime_options(),
            execution.wolf().execution,
        )?;
        self.wolf_behind_l1(execution.wolf())?;
        self.l3_worker.register_model(config.public_model, model);
        Ok(())
    }

    fn register_ntdb_l3_worker_model(
        &self,
        config: NtdbL2ModelConfig,
        category_dir: &Path,
        manifest: &PackageManifest,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !config.has_l3
            || self.max_level < SecurityLevel::L3
            || !self.allows_l3_category(config.category)
        {
            return Ok(());
        }
        if self.scan_execution().l3_strategy() == L3Strategy::Multi {
            return Ok(());
        }
        let model = match config.category {
            SecurityCategory::Injection => ntdb_injection_l3_worker_model(
                &self.model_base_dir()?,
                self.scan_execution().wolf(),
            )?,
            SecurityCategory::SensitiveDocument => {
                let asset = revision_pinned_l3_asset(config.category)?;
                LazyOnnxTextClassifier::from_dir_with_paths_at_sha(
                    category_dir,
                    manifest.task.labels.clone(),
                    config.public_model,
                    sensitive_l3_onnx_paths(),
                    "prompts/tokenizer.json",
                    256,
                    asset.spec.revision,
                )?
            }
            SecurityCategory::Routing | SecurityCategory::UnsafeAction => {
                let asset = revision_pinned_l3_asset(config.category)?;
                LazyOnnxTextClassifier::from_dir_with_paths_at_sha(
                    category_dir,
                    manifest.task.labels.clone(),
                    config.public_model,
                    dedicated_l3_onnx_paths(),
                    "l3/tokenizer.json",
                    256,
                    asset.spec.revision,
                )?
            }
            _ => return Ok(()),
        };
        let Some(mut model) = model else {
            return Ok(());
        };
        let execution = self.scan_execution();
        model.warmup_session(
            execution.backend(),
            execution.onnx_runtime_options(),
            execution.wolf().execution,
        )?;
        if config.category == SecurityCategory::Injection {
            self.wolf_behind_l1(execution.wolf())?;
        }
        self.l3_worker.register_model(config.public_model, model);
        Ok(())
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
                    self.categories.contains(&category) && self.allows_l3_category(category)
                });
        if !runs {
            return Ok(None);
        }
        Ok(Some(patronus_ark_core::tiger_guard::TigerGuardConfig {
            bundle_dir: Some(tiger.dir(Some(base_dir))?),
            ..tiger.clone()
        }))
    }

    /// Wolf answers what the cascade escalates for injection, as in Core: the
    /// injection L1 model runs at its cuts in front of Wolf unless the
    /// cascade names its own, and reads the text in chunks of Wolf's tokens
    /// (its tokenizer loaded without a second Wolf session).
    fn wolf_behind_l1(
        &self,
        wolf: &patronus_ark_core::wolf::WolfConfig,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut execution = self.execution.lock().expect("execution mutex poisoned");
        if let Some(cascade) = execution.gates_mut().cascade.as_mut() {
            cascade.default_l1_cuts(
                SecurityCategory::Injection,
                patronus_ark_core::detectors::text::L1Cuts::Wolf,
            )?;
        }
        drop(execution);
        if self.chunk_tokenizer.get().is_none() {
            let config = patronus_ark_core::wolf::WolfConfig {
                bundle_dir: Some(wolf.dir(Some(&self.model_base_dir()?))?),
                ..wolf.clone()
            };
            let _ = self
                .chunk_tokenizer
                .set(patronus_ark_core::wolf::WolfTokenizer::load(&config)?);
        }
        Ok(())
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

/// A layered-exit package is L2 and L3 in one pass on Wolf: it needs Wolf's dedicated L3 slot
/// for injection. Without L3 only its layer-0 heads would be left, which add next to nothing
/// over the NTDB, so such a configuration does not start.
#[cfg(feature = "l3-early-exit")]
fn layered_package_can_run(
    config: NtdbL2ModelConfig,
    max_level: SecurityLevel,
    l3_allowed: bool,
    strategy: L3Strategy,
) -> Result<(), String> {
    if config.category != SecurityCategory::Injection {
        return Err(format!(
            "a layered-exit NTDB package runs on Wolf (injection), not on {}",
            config.category.as_str()
        ));
    }
    if !config.has_l3 || max_level < SecurityLevel::L3 || !l3_allowed {
        return Err(
            "a layered-exit NTDB package runs with L3 only; L3 is off for injection".into(),
        );
    }
    if strategy != L3Strategy::Dedicated {
        return Err("a layered-exit NTDB package runs on the dedicated Wolf L3 slot".into());
    }
    Ok(())
}

fn ntdb_injection_l3_worker_model(
    base_dir: &Path,
    wolf: &patronus_ark_core::wolf::WolfConfig,
) -> Result<Option<LazyOnnxTextClassifier>, Box<dyn std::error::Error>> {
    let labels = vec!["benign".to_string(), "attack".to_string()];
    let graphs = patronus_ark_core::wolf::graph_candidates(wolf.model.spec(), wolf.precision)?;
    Ok(LazyOnnxTextClassifier::from_dir_with_paths_at_sha(
        wolf.dir(Some(base_dir))?,
        labels,
        assets::WOLF_PIPELINE_MODEL,
        &graphs,
        "tokenizer.json",
        256,
        wolf.model.spec().revision,
    )?
    .map(|model| model.with_wolf(wolf.clone())))
}

/// Core's download policy for one ARK preparation step.
fn download_policy(download: bool) -> DownloadPolicy {
    if download {
        DownloadPolicy::Missing
    } else {
        DownloadPolicy::Never
    }
}

fn dedicated_l3_onnx_paths() -> &'static [&'static str] {
    if assets::prefer_fp16_l3() {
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

fn sensitive_l3_onnx_paths() -> &'static [&'static str] {
    if assets::prefer_fp16_l3() {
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

#[cfg(all(test, feature = "l3-early-exit"))]
mod tests {
    use super::*;

    #[test]
    fn a_layered_package_starts_only_with_wolf_l3_for_injection() {
        let injection = super::super::ntdb_l2::classifier_model_configs_for_category(
            &crate::ScanExecution::new(SecurityLevel::L3),
            SecurityCategory::Injection,
        )[0];
        let can_run = |config, level, allowed, strategy| {
            layered_package_can_run(config, level, allowed, strategy).map_err(|error| {
                assert!(error.contains("layered-exit"));
            })
        };
        assert!(can_run(injection, SecurityLevel::L3, true, L3Strategy::Dedicated).is_ok());
        // Without L3 only the layer-0 heads would be left: such a set-up does not start.
        assert!(can_run(injection, SecurityLevel::L2, true, L3Strategy::Dedicated).is_err());
        assert!(can_run(injection, SecurityLevel::L3, false, L3Strategy::Dedicated).is_err());
        assert!(can_run(injection, SecurityLevel::L3, true, L3Strategy::Multi).is_err());
        let routing = NtdbL2ModelConfig {
            category: SecurityCategory::Routing,
            ..injection
        };
        assert!(can_run(routing, SecurityLevel::L3, true, L3Strategy::Dedicated).is_err());
    }
}
