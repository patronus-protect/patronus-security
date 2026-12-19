//! Published pooled classifiers (the Wolf Defender sizes and Tiger Guard small): one
//! pinned revision and one file per precision.
use crate::ScanError;
use serde::{Deserialize, Serialize};

/// Environment override for [`WolfPrecision::Auto`]; accepts any precision name. Deprecated for
/// Wolf ([`PRECISION_ENV_FOR_WOLF`]): `wolf.precision` replaces it.
pub const PRECISION_ENV: &str = "PATRONUS_L3_PRECISION";
/// The deprecated use of [`PRECISION_ENV`]: picking Wolf's export for `precision: auto`.
const PRECISION_ENV_FOR_WOLF: &str = "PATRONUS_L3_PRECISION for Wolf's precision auto";
/// Files every precision needs next to its ONNX graph; `POOLING.json` holds the
/// published window, overlap, pooling and threshold.
pub const SUPPORT_FILES: [&str; 4] = [
    "config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    super::POOLING_FILE,
];

/// Wolf Defender size. All sizes share the export format and tokenizer family.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WolfModel {
    Base,
    #[default]
    Small,
    Edge,
}

/// ONNX export of a Wolf model. `Auto` resolves through [`PRECISION_ENV`], then the CPU.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WolfPrecision {
    #[default]
    Auto,
    Fp32,
    Fp16,
    Mixed,
    MixedX86,
    Int8Int4,
    Int8Int4X86,
    /// Dynamic INT8 (Tiger Guard; the Wolf sizes publish no such export).
    Int8,
    /// Dynamic INT8 for x86 CPUs (Tiger Guard).
    Int8X86,
}

/// One published pooled classifier: the Wolf Defender sizes and Tiger Guard small share
/// the export format (`POOLING.json`, two decision logits, the mmBERT tokenizer).
pub struct WolfModelSpec {
    /// Public model id in results, gates and policies.
    pub id: &'static str,
    pub repository: &'static str,
    pub revision: &'static str,
    /// Earlier pins whose managed caches still identify this model.
    pub legacy_revisions: &'static [&'static str],
    /// The `config.json` labels of logit 0 (benign) and logit 1 (the finding),
    /// compared without case.
    pub labels: [&'static str; 2],
    /// The classes its L3 layer answers with, clear then detected.
    pub classes: [&'static str; 2],
    /// Graph path of every precision the repository publishes.
    graphs: &'static [(WolfPrecision, &'static str)],
}

const WOLF_LABELS: [&str; 2] = ["benign", "injection"];

const BASE_SMALL_GRAPHS: &[(WolfPrecision, &str)] = &[
    (WolfPrecision::Fp32, "onnx/onnx_fp32/model.onnx"),
    (WolfPrecision::Fp16, "onnx/onnx_fp16/model_fp16.onnx"),
    (WolfPrecision::Mixed, "onnx/onnx_mixed/model_mixed.onnx"),
    (
        WolfPrecision::MixedX86,
        "onnx/onnx_mixed_x86/model_mixed.onnx",
    ),
    (
        WolfPrecision::Int8Int4,
        "onnx/int8_int4_embeddings/model.onnx",
    ),
    (
        WolfPrecision::Int8Int4X86,
        "onnx/int8_int4_embeddings_x86/model.onnx",
    ),
];

pub const WOLF_MODELS: [WolfModelSpec; 3] = [
    WolfModelSpec {
        id: "wolf-defender-base",
        repository: "patronus-studio/wolf-defender-prompt-injection",
        revision: "72b4c2481d3eb6fe1e4b65c19fe160e5f5969476",
        legacy_revisions: &["af0b16a1d40ca246595e48246ccf9f906a52a50e"],
        labels: WOLF_LABELS,
        classes: crate::aggregation::INJECTION_CLASSES,
        graphs: BASE_SMALL_GRAPHS,
    },
    WolfModelSpec {
        id: "wolf-defender-small",
        repository: "patronus-studio/wolf-defender-prompt-injection-small",
        revision: "e3749b44a0f85268347cdfb6818f4ef39e8ff203",
        legacy_revisions: &[
            "4f7badfd89d5e4b0690f7376df81f962f6f8df14",
            "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07",
            "142fadc5474163d4c483cb761d5a6b02e3aa1741",
        ],
        labels: WOLF_LABELS,
        classes: crate::aggregation::INJECTION_CLASSES,
        graphs: BASE_SMALL_GRAPHS,
    },
    WolfModelSpec {
        id: "wolf-defender-edge",
        repository: "patronus-studio/wolf-defender-prompt-injection-edge",
        revision: "a2fbe150749c769a699e9a8c4654916cfb18e5c2",
        legacy_revisions: &["a65713895aafa398e71f151f50d33449b477b4c9"],
        labels: WOLF_LABELS,
        classes: crate::aggregation::INJECTION_CLASSES,
        graphs: &[
            (WolfPrecision::Fp32, "onnx/onnx_fp32/model.onnx"),
            (WolfPrecision::Fp16, "onnx/onnx_fp16/model_fp16.onnx"),
            (WolfPrecision::Mixed, "onnx/onnx_mixed/model_mixed.onnx"),
            (
                WolfPrecision::MixedX86,
                "onnx/onnx_mixed_x86_weight_only/model.onnx",
            ),
            (
                WolfPrecision::Int8Int4,
                "onnx/int8_int4_embeddings/model.onnx",
            ),
            (
                WolfPrecision::Int8Int4X86,
                "onnx/int8_int4_embeddings_x86_weight_only/model.onnx",
            ),
        ],
    },
];

/// Tiger Guard small, the content-moderation L3 of `toxic_language` and
/// `harmful_content` (Apache-2.0, English and German, labels SAFE / UNSAFE).
pub const TIGER_GUARD_SMALL: WolfModelSpec = WolfModelSpec {
    id: "tiger-guard-content-moderation-small",
    repository: "patronus-studio/tiger-guard-content-moderation-small",
    revision: "588909aede38da44a3480724b581003a433c78d0",
    legacy_revisions: &[],
    labels: ["safe", "unsafe"],
    classes: ["safe", "unsafe"],
    graphs: &[
        (WolfPrecision::Fp32, "onnx/onnx_fp32/model.onnx"),
        (WolfPrecision::Fp16, "onnx/onnx_fp16/model_fp16.onnx"),
        (WolfPrecision::Int8, "onnx/onnx_int8/model_int8.onnx"),
        (WolfPrecision::Int8X86, "onnx/onnx_int8_x86/model_int8.onnx"),
        (
            WolfPrecision::Int8Int4,
            "onnx/int8_int4_embeddings/model.onnx",
        ),
        (
            WolfPrecision::Int8Int4X86,
            "onnx/int8_int4_embeddings_x86/model.onnx",
        ),
    ],
};

/// The registered model a managed cache's revision marker identifies: a Wolf size
/// or Tiger Guard small, at its pin or an earlier one.
pub fn spec_of_revision(revision: &str) -> Option<&'static WolfModelSpec> {
    WOLF_MODELS
        .iter()
        .chain(std::iter::once(&TIGER_GUARD_SMALL))
        .find(|spec| spec.revision == revision || spec.legacy_revisions.contains(&revision))
}

impl WolfModel {
    pub const ALL: [Self; 3] = [Self::Base, Self::Small, Self::Edge];

    pub const fn spec(self) -> &'static WolfModelSpec {
        &WOLF_MODELS[self as usize]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Small => "small",
            Self::Edge => "edge",
        }
    }
}

impl WolfModelSpec {
    /// The graph of one concrete precision; `None` for [`WolfPrecision::Auto`] and
    /// for a precision the repository does not publish.
    pub fn graph(&self, precision: WolfPrecision) -> Option<&'static str> {
        self.graphs
            .iter()
            .find(|(published, _)| *published == precision)
            .map(|(_, graph)| *graph)
    }

    /// Every file a managed cache holds for one concrete precision.
    pub fn files(&self, precision: WolfPrecision) -> Option<[&'static str; 5]> {
        let [config, tokenizer, tokenizer_config, pooling] = SUPPORT_FILES;
        Some([
            self.graph(precision)?,
            config,
            tokenizer,
            tokenizer_config,
            pooling,
        ])
    }
}

impl WolfPrecision {
    pub const CONCRETE: [Self; 8] = [
        Self::Fp32,
        Self::Fp16,
        Self::Mixed,
        Self::MixedX86,
        Self::Int8Int4,
        Self::Int8Int4X86,
        Self::Int8,
        Self::Int8X86,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fp32 => "fp32",
            Self::Fp16 => "fp16",
            Self::Mixed => "mixed",
            Self::MixedX86 => "mixed_x86",
            Self::Int8Int4 => "int8_int4",
            Self::Int8Int4X86 => "int8_int4_x86",
            Self::Int8 => "int8",
            Self::Int8X86 => "int8_x86",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        std::iter::once(Self::Auto)
            .chain(Self::CONCRETE)
            .find(|precision| precision.as_str().eq_ignore_ascii_case(value.trim()))
    }

    /// The quantized export for this CPU: x86 weight-only graphs on `x86_64`.
    pub fn platform_default() -> Self {
        if cfg!(target_arch = "x86_64") {
            Self::Int8Int4X86
        } else {
            Self::Int8Int4
        }
    }

    /// Explicit precisions stay; `auto` takes [`PRECISION_ENV`], then [`Self::platform_default`].
    pub fn resolve(self) -> Result<Self, ScanError> {
        self.resolve_with(std::env::var(PRECISION_ENV).ok().as_deref())
    }

    /// [`Self::resolve`] with `env`, the value of [`PRECISION_ENV`]. A precision taken from it
    /// warns once that this use is deprecated.
    fn resolve_with(self, env: Option<&str>) -> Result<Self, ScanError> {
        if self != Self::Auto {
            return Ok(self);
        }
        let Some(value) = env else {
            return Ok(Self::platform_default());
        };
        match Self::parse(value) {
            Some(Self::Auto) => Ok(Self::platform_default()),
            Some(precision) => {
                crate::deprecation::warn_deprecated(PRECISION_ENV_FOR_WOLF, "wolf.precision");
                Ok(precision)
            }
            None => Err(ScanError::Config(format!(
                "{PRECISION_ENV}: unknown Wolf precision {value}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_order_matches_models_and_names_round_trip() {
        for model in WolfModel::ALL {
            assert_eq!(model.spec().revision.len(), 40);
            let json = serde_json::to_string(&model).unwrap();
            assert_eq!(json, format!("\"{}\"", model.as_str()));
        }
        for precision in std::iter::once(WolfPrecision::Auto).chain(WolfPrecision::CONCRETE) {
            assert_eq!(WolfPrecision::parse(precision.as_str()), Some(precision));
            assert_eq!(
                serde_json::to_string(&precision).unwrap(),
                format!("\"{}\"", precision.as_str())
            );
        }
        assert_eq!(WolfPrecision::parse(" FP16 "), Some(WolfPrecision::Fp16));
        assert!(WolfPrecision::parse("int4").is_none());
        assert_eq!(WolfModel::default().spec().id, "wolf-defender-small");
        let of_revision = |revision| spec_of_revision(revision).map(|spec| spec.id);
        for model in WolfModel::ALL {
            assert_eq!(of_revision(model.spec().revision), Some(model.spec().id));
        }
        assert_eq!(
            of_revision(TIGER_GUARD_SMALL.revision),
            Some(TIGER_GUARD_SMALL.id)
        );
        // A cache of an earlier pin still names its model, so a bundle of
        // one size is never served as another after an upgrade.
        for model in WolfModel::ALL {
            let spec = model.spec();
            assert!(!spec.legacy_revisions.is_empty(), "{}", spec.id);
            for &legacy in spec.legacy_revisions {
                assert_ne!(legacy, spec.revision);
                assert_eq!(of_revision(legacy), Some(spec.id));
            }
        }
        assert_eq!(of_revision("local"), None);
    }

    #[test]
    fn every_model_publishes_its_precisions_and_edge_keeps_its_x86_paths() {
        // Only Tiger Guard publishes plain INT8 graphs, and no mixed ones.
        let int8 = [WolfPrecision::Int8, WolfPrecision::Int8X86];
        let mixed = [WolfPrecision::Mixed, WolfPrecision::MixedX86];
        let specs = WolfModel::ALL.map(WolfModel::spec);
        for spec in specs.into_iter().chain([&TIGER_GUARD_SMALL]) {
            assert!(spec.graph(WolfPrecision::Auto).is_none());
            let unpublished = if spec.id == TIGER_GUARD_SMALL.id {
                mixed
            } else {
                int8
            };
            for precision in WolfPrecision::CONCRETE {
                let published = !unpublished.contains(&precision);
                let Some(files) = spec.files(precision) else {
                    assert!(!published, "{} {}", spec.id, precision.as_str());
                    continue;
                };
                assert!(published, "{} {}", spec.id, precision.as_str());
                assert!(files[0].starts_with("onnx/") && files[0].ends_with(".onnx"));
                assert_eq!(&files[1..], &SUPPORT_FILES);
            }
        }
        assert_eq!(
            TIGER_GUARD_SMALL.graph(WolfPrecision::Int8X86),
            Some("onnx/onnx_int8_x86/model_int8.onnx")
        );
        assert_eq!(TIGER_GUARD_SMALL.labels, ["safe", "unsafe"]);
        assert_eq!(
            WolfModel::Edge.spec().graph(WolfPrecision::Int8Int4X86),
            Some("onnx/int8_int4_embeddings_x86_weight_only/model.onnx")
        );
        assert_eq!(
            WolfModel::Base.spec().graph(WolfPrecision::MixedX86),
            Some("onnx/onnx_mixed_x86/model_mixed.onnx")
        );
    }

    #[test]
    fn explicit_precision_ignores_the_environment_and_auto_follows_the_cpu() {
        assert_eq!(WolfPrecision::Fp32.resolve().unwrap(), WolfPrecision::Fp32);
        let expected = if cfg!(target_arch = "x86_64") {
            WolfPrecision::Int8Int4X86
        } else {
            WolfPrecision::Int8Int4
        };
        assert_eq!(WolfPrecision::platform_default(), expected);
    }

    /// `auto` still takes PATRONUS_L3_PRECISION, and doing so is the deprecated use that warns.
    #[test]
    fn auto_from_the_environment_still_works_and_warns_deprecated() {
        assert_eq!(
            WolfPrecision::Fp32.resolve_with(Some("fp16")).unwrap(),
            WolfPrecision::Fp32
        );
        assert_eq!(
            WolfPrecision::Auto.resolve_with(Some("auto")).unwrap(),
            WolfPrecision::platform_default()
        );
        assert!(WolfPrecision::Auto.resolve_with(Some("fp8")).is_err());
        assert_eq!(
            WolfPrecision::Auto.resolve_with(Some("fp16")).unwrap(),
            WolfPrecision::Fp16
        );
        // The resolve above already logged the once-per-process warning.
        assert!(!crate::deprecation::warn_deprecated(
            PRECISION_ENV_FOR_WOLF,
            "wolf.precision"
        ));
    }
}
