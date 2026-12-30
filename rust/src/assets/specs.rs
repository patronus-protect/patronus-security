// SPDX-License-Identifier: AGPL-3.0-only
use std::path::{Path, PathBuf};

use crate::{SecurityAssetProgressCallback, SecurityCategory};
use patronus_ark_core::{
    model_assets::{self, ModelSpec, PrepareOptions, Progress},
    warmup::DownloadPolicy,
    wolf::{WolfPrecision, PRECISION_ENV},
    ScanError,
};

#[derive(Debug, Clone, Copy)]
/// A revision-pinned model bundle used by a standalone pipeline.
pub struct PipelineModelAssetSpec {
    /// Scanner category that owns this pipeline model.
    pub category: SecurityCategory,
    /// The pinned bundle below the model cache; its id is the public model name.
    pub spec: ModelSpec,
    /// Files required to load and validate the bundle; for an NTDB L2
    /// package its manifest ([`NTDB_PACKAGE_MANIFEST`]), which lists the
    /// others (see [`super::prepare_ntdb_l2_package`]).
    pub files: &'static [&'static str],
}

pub const UNIFIED_L3_ASSET: PipelineModelAssetSpec = PipelineModelAssetSpec {
    category: SecurityCategory::Injection,
    spec: ModelSpec::new(
        "unified-multitask-model-augmented-v3",
        "patronus-studio/lion-warden-ai-security-classifier",
        "77888f617584758f904faefd6f38d4cf926f6d5d",
        "unified_multitask_v3",
    )
    .with_shared(&[model_assets::MMBERT_TOKENIZER]),
    files: &[
        "onnx/int8_int4_embeddings/model.onnx",
        "onnx/onnx_fp16/model_fp16.onnx",
        "onnx/quantization_manifest.json",
        "config.json",
        "tokenizer.json",
        "tokenizer_config.json",
    ],
};

impl PipelineModelAssetSpec {
    /// The bundle files this process loads: the fp16 graph replaces the quantized one
    /// when `PATRONUS_L3_PRECISION=fp16` and the bundle has one.
    pub fn selected_files(&self) -> Vec<&'static str> {
        self.files_at(prefer_fp16_l3())
    }

    /// The bundle files a gateway loads: the fp16 graph replaces the quantized one when
    /// `fp16` (its `l3_precision`) and the bundle has one.
    pub(crate) fn files_at(&self, fp16: bool) -> Vec<&'static str> {
        const FP16: &str = "onnx/onnx_fp16/model_fp16.onnx";
        let has_fp16 = self.files.contains(&FP16);
        self.files
            .iter()
            .copied()
            .filter(|path| {
                if fp16 && has_fp16 {
                    *path != "onnx/int8_int4_embeddings/model.onnx"
                } else {
                    *path != FP16
                }
            })
            .collect()
    }

    /// Prepare the selected bundle files ([`Self::selected_files`]) below the model cache
    /// `root` with Core's [`ModelSpec::prepare`], reporting fetch progress as this model's
    /// asset progress.
    pub fn prepare(
        &self,
        root: &Path,
        download: DownloadPolicy,
        generate: bool,
        progress: Option<&SecurityAssetProgressCallback>,
    ) -> Result<PathBuf, ScanError> {
        self.prepare_at(root, download, generate, progress, prefer_fp16_l3())
    }

    /// [`Self::prepare`] of the files a gateway loads ([`Self::files_at`] `fp16`).
    pub(crate) fn prepare_at(
        &self,
        root: &Path,
        download: DownloadPolicy,
        generate: bool,
        progress: Option<&SecurityAssetProgressCallback>,
        fp16: bool,
    ) -> Result<PathBuf, ScanError> {
        let report = super::progress_reporter(progress, self.category, self.spec.id);
        self.spec.prepare(
            root,
            &self.files_at(fp16),
            &PrepareOptions {
                download,
                generate,
                progress: report.as_ref().map(|report| report as &Progress<'_>),
            },
        )
    }
}

/// Prepare mGLiNERx (dynamic PII) with the experts `experts` below the model cache `root`: its
/// shared files and the graphs of those experts, no other expert's
/// ([`patronus_ark_core::mglinerx::files_for`]); with `remote` (its graphs run on Triton) only
/// its configs and tokenizer. Fetch progress is reported as the `dynamic-pii` asset progress.
pub fn prepare_mglinerx(
    root: &Path,
    experts: &[String],
    remote: bool,
    download: DownloadPolicy,
    generate: bool,
    progress: Option<&SecurityAssetProgressCallback>,
) -> Result<PathBuf, ScanError> {
    let model = &patronus_ark_core::mglinerx::MGLINERX;
    let report = super::progress_reporter(progress, SecurityCategory::DynamicPii, model.id);
    let files: Vec<&str> = patronus_ark_core::mglinerx::files_for(experts)
        .into_iter()
        .filter(|file| !remote || !file.ends_with(".onnx"))
        .collect();
    model.prepare(
        root,
        &files,
        &PrepareOptions {
            download,
            generate,
            progress: report.as_ref().map(|report| report as &Progress<'_>),
        },
    )
}

/// Whether the non-Wolf L3 models load their fp16 graph (mGLiNERx always runs FP16): only for
/// `PATRONUS_L3_PRECISION=fp16`. Any other value except `auto` changes only
/// Wolf, which is logged once per process.
pub(crate) fn prefer_fp16_l3() -> bool {
    let Ok(value) = std::env::var(PRECISION_ENV) else {
        return false;
    };
    if wolf_only_precision(&value) {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            log::warn!(
                "{PRECISION_ENV}={value} applies only to Wolf; the other L3 models \
                 support only fp16 and keep their quantized graphs"
            );
        });
    }
    value.eq_ignore_ascii_case("fp16")
}

/// `true` for a `PATRONUS_L3_PRECISION` value the non-Wolf L3 models
/// ignore: everything but `fp16` and `auto`.
fn wolf_only_precision(value: &str) -> bool {
    !value.eq_ignore_ascii_case("fp16") && WolfPrecision::parse(value) != Some(WolfPrecision::Auto)
}

const WOLF_SMALL: &patronus_ark_core::wolf::WolfModelSpec =
    &patronus_ark_core::wolf::WOLF_MODELS[patronus_ark_core::wolf::WolfModel::Small as usize];
/// Injection's Wolf pipeline key in results, gates, policies and caches: Core's
/// Wolf Small id, whose repository holds the L2 package. It stays the same for
/// every configured Wolf size; the dedicated L3 runs the Wolf model Core
/// prepares and reports its id as the `wolf_model` metadata.
pub const WOLF_PIPELINE_MODEL: &str = WOLF_SMALL.id;

/// Return the revision-pinned dedicated L3 bundle for a classifier category.
pub fn dedicated_l3_asset(category: SecurityCategory) -> Option<PipelineModelAssetSpec> {
    DEDICATED_L3_ASSETS
        .iter()
        .copied()
        .find(|asset| asset.category == category)
}

/// Injection has no entry: Core prepares and pins the configured Wolf model.
pub const DEDICATED_L3_ASSETS: &[PipelineModelAssetSpec] = &[
    PipelineModelAssetSpec {
        category: SecurityCategory::SensitiveDocument,
        spec: ModelSpec::new(
            "orca-sonar-document-classifier",
            "patronus-studio/orca-sonar-document-classifier",
            "c038771b10b00b8da67d31e2b0280f85e13b808c",
            "sensitive_document/prompts",
        ),
        files: &[
            "onnx/int8_int4_embeddings/model.onnx",
            "onnx/onnx_fp16/model_fp16.onnx",
            "config.json",
            "tokenizer.json",
            "tokenizer_config.json",
        ],
    },
    PipelineModelAssetSpec {
        category: SecurityCategory::Routing,
        spec: ModelSpec::new(
            "unified-v3-routing",
            "patronus-studio/panther-read-intent-classifier-edge",
            "ef7f1e20afda64f06be0e656184ab67c14061e6a",
            "routing/l3",
        )
        .with_shared(&[model_assets::MMBERT_TOKENIZER]),
        files: &[
            "onnx/int8_int4_embeddings/model.onnx",
            "config.json",
            "tokenizer.json",
            "tokenizer_config.json",
        ],
    },
    PipelineModelAssetSpec {
        category: SecurityCategory::UnsafeAction,
        spec: ModelSpec::new(
            "unified-v3-threat",
            "patronus-studio/wolf-defender-threat-classifier",
            "6520c1f43c716d1210321aecc7681446dd5ce317",
            "threat/l3",
        )
        .with_shared(&[model_assets::MMBERT_TOKENIZER]),
        files: &[
            "onnx/int8_int4_embeddings/model.onnx",
            "onnx/onnx_fp16/model_fp16.onnx",
            "config.json",
            "tokenizer.json",
            "tokenizer_config.json",
        ],
    },
];

pub const NTDB_INJECTION: PipelineModelAssetSpec = PipelineModelAssetSpec {
    category: SecurityCategory::Injection,
    spec: model_assets::NTDB_INJECTION,
    files: &[NTDB_PACKAGE_MANIFEST],
};

pub const NTDB_INJECTION_LION: PipelineModelAssetSpec = PipelineModelAssetSpec {
    category: SecurityCategory::Injection,
    spec: model_assets::NTDB_INJECTION_LION,
    files: &[NTDB_PACKAGE_MANIFEST],
};

pub const NTDB_SENSITIVE_DOCUMENT: PipelineModelAssetSpec = PipelineModelAssetSpec {
    category: SecurityCategory::SensitiveDocument,
    spec: model_assets::NTDB_SENSITIVE_DOCUMENT,
    files: &[NTDB_PACKAGE_MANIFEST],
};

pub const NTDB_ROUTING: PipelineModelAssetSpec = PipelineModelAssetSpec {
    category: SecurityCategory::Routing,
    spec: model_assets::NTDB_ROUTING,
    files: &[NTDB_PACKAGE_MANIFEST],
};

pub const NTDB_THREAT: PipelineModelAssetSpec = PipelineModelAssetSpec {
    category: SecurityCategory::UnsafeAction,
    spec: model_assets::NTDB_THREAT,
    files: &[NTDB_PACKAGE_MANIFEST],
};

/// The file of an NTDB L2 package that lists its other files.
pub const NTDB_PACKAGE_MANIFEST: &str = "manifest.json";

/// Every NTDB L2 package; packages live below `<category dir>/l2_ntdb` of the model cache.
pub const NTDB_L2_PACKAGE_MANIFEST: &[PipelineModelAssetSpec] = &[
    NTDB_INJECTION,
    NTDB_INJECTION_LION,
    NTDB_SENSITIVE_DOCUMENT,
    NTDB_ROUTING,
    NTDB_THREAT,
];

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn only_fp16_and_auto_precision_reach_the_non_wolf_l3_models() {
        for value in ["fp16", "FP16", "auto", "Auto"] {
            assert!(!wolf_only_precision(value), "{value}");
        }
        for value in ["fp32", "int8_int4", "int8_int4_x86", "mixed", "fp61", ""] {
            assert!(wolf_only_precision(value), "{value}");
        }
    }

    #[test]
    fn preparing_trusts_a_cached_bundle_at_its_pin_and_checks_one_without() {
        use patronus_ark_core::onnx::{has_inline_weights, testing};
        let root =
            std::env::temp_dir().join(format!("patronus_pipeline_prepare_{}", std::process::id()));
        let asset = PipelineModelAssetSpec {
            category: SecurityCategory::Routing,
            spec: ModelSpec::new("external-data-test", "example/repo", "rev", "pipeline"),
            files: &["onnx/int8_int4_embeddings/model.onnx"],
        };
        let graph = root.join("pipeline/onnx/int8_int4_embeddings/model.onnx");
        fs::create_dir_all(graph.parent().unwrap()).unwrap();
        fs::write(&graph, testing::model_with_weights()).unwrap();

        // Without its revision marker the bundle is not the cached pin: offline
        // preparation fails and leaves it as it is.
        let error = asset
            .prepare(&root, DownloadPolicy::Never, true, None)
            .unwrap_err();
        assert!(error.to_string().contains("downloads disabled"), "{error}");
        assert!(has_inline_weights(&graph).unwrap());

        // At its pin the bundle is used as cached: even a generating preparation
        // does not read or rewrite its graph again.
        fs::write(root.join("pipeline/.patronus-revision"), "rev").unwrap();
        let dir = asset
            .prepare(&root, DownloadPolicy::Never, true, None)
            .unwrap();
        assert_eq!(dir, root.join("pipeline"));
        assert!(has_inline_weights(&graph).unwrap());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn every_l3_bundle_with_the_mmbert_tokenizer_fetches_it_once_as_a_shared_file() {
        let bundles = std::iter::once(UNIFIED_L3_ASSET).chain(DEDICATED_L3_ASSETS.iter().copied());
        let mut shared = Vec::new();
        for asset in bundles.filter(|asset| asset.files.contains(&"tokenizer.json")) {
            // Orca Sonar ships the same vocabulary with its own truncation setting, so
            // its file differs byte for byte and stays its own.
            if asset.spec.id == "orca-sonar-document-classifier" {
                assert!(asset.spec.shared.is_empty());
                continue;
            }
            assert_eq!(
                asset.spec.shared,
                &[model_assets::MMBERT_TOKENIZER],
                "{}",
                asset.spec.id
            );
            shared.push(asset.spec.id);
        }
        assert_eq!(
            shared,
            [
                "unified-multitask-model-augmented-v3",
                "unified-v3-routing",
                "unified-v3-threat"
            ]
        );
    }
}
