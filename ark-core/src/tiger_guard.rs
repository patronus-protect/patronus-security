//! Tiger Guard small, the content-moderation L3 of `toxic_language` and
//! `harmful_content`: one SAFE / UNSAFE classifier on the Wolf export format
//! ([`crate::wolf::TIGER_GUARD_SMALL`]), reached straight from L1 (these
//! categories have no L2). UNSAFE is the category's finding, SAFE its clear
//! answer. One pass per scanned text serves both categories
//! ([`crate::l3::ModelL3`]).
use crate::{
    cascade::{LayerOutput, SecurityLevel},
    wolf::{RunnerBundle, WolfPrecision, WolfResult, WolfRunner, TIGER_GUARD_SMALL},
    L3WindowOptions, LayerResult, ScanError, SecurityCategory,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The categories Tiger Guard answers at L3.
pub const CATEGORIES: [SecurityCategory; 2] = [
    SecurityCategory::ToxicLanguage,
    SecurityCategory::HarmfulContent,
];

/// Tiger Guard small as the L3 of [`CATEGORIES`]: the bundle and the document
/// windows. It runs the published INT8 export (the x86 variant on x86) and
/// detects at `threshold`, unset: the published UNSAFE probability (`>= 0.5`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TigerGuardConfig {
    /// The bundle directory; unset takes `tiger_guard/<model id>` below the
    /// model cache root ([`crate::warmup::tiger_guard_bundle_dir`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_dir: Option<PathBuf>,
    /// UNSAFE-probability threshold; unset takes the published one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// Document windows and batching; unset sizes follow the bundle.
    #[serde(default)]
    pub execution: L3WindowOptions,
}

impl TigerGuardConfig {
    /// The export Tiger Guard runs: INT8, the x86 variant on `x86_64`.
    pub fn precision() -> WolfPrecision {
        if cfg!(target_arch = "x86_64") {
            WolfPrecision::Int8X86
        } else {
            WolfPrecision::Int8
        }
    }

    pub fn validate(&self) -> Result<(), ScanError> {
        if let Some(threshold) = self.threshold {
            crate::wolf::validate_threshold(threshold)?;
        }
        self.execution.validate()
    }

    /// This config with its bundle directory resolved ([`Self::dir`]).
    pub fn resolved(&self, root: Option<&Path>) -> Result<Self, ScanError> {
        Ok(Self {
            bundle_dir: Some(self.dir(root)?),
            ..self.clone()
        })
    }

    /// The bundle directory: `bundle_dir`, else the model's directory below
    /// the model cache root `root` (unset: the default cache root).
    pub fn dir(&self, root: Option<&Path>) -> Result<PathBuf, ScanError> {
        crate::warmup::bundle_dir_or_default(
            self.bundle_dir.as_deref(),
            root,
            crate::warmup::tiger_guard_bundle_dir,
        )
    }

    /// Construct and warm the runner on `backend` with `runtime_options`.
    pub fn runner(
        &self,
        backend: crate::ExecutionBackend,
        runtime_options: crate::OnnxRuntimeOptions,
    ) -> Result<WolfRunner, ScanError> {
        self.validate()?;
        WolfRunner::open(
            &RunnerBundle {
                spec: &TIGER_GUARD_SMALL,
                dir: self.dir(None)?,
                precision: Self::precision(),
                threshold: self.threshold,
                execution: self.execution,
                shared_tokenizer_root: None,
                wolf: None,
            },
            backend,
            runtime_options,
            None,
        )
    }
}

/// The L3 answer of a Tiger Guard result: UNSAFE detects, SAFE clears.
pub fn layer_output(result: &WolfResult, duration_ms: f64) -> LayerOutput {
    LayerOutput {
        result: LayerResult {
            level: SecurityLevel::L3.as_str().into(),
            layer_type: "tiger_guard".into(),
            class_name: result.pooled.class(result.matched).into(),
            confidence: result.attack_probability,
            matched: result.matched,
            duration_ms,
            thresholds: std::collections::HashMap::from([(
                "unsafe_probability".into(),
                result.threshold,
            )]),
            details: {
                let mut details = crate::wolf::pooled_details(result);
                details.insert(
                    "model".into(),
                    serde_json::Value::from(result.model_id.clone()),
                );
                details
            },
        },
        escalation: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(probability: f64) -> WolfResult {
        WolfResult {
            document_logit: 0.0,
            attack_probability: probability,
            threshold: 0.5,
            matched: probability >= 0.5,
            windows: 1,
            model_id: TIGER_GUARD_SMALL.id.into(),
            revision: TIGER_GUARD_SMALL.revision.into(),
            precision: TigerGuardConfig::precision().as_str().into(),
            pooled: crate::aggregation::PooledWindows {
                classes: TIGER_GUARD_SMALL.classes.map(String::from),
                ..Default::default()
            },
        }
    }

    #[test]
    fn unsafe_is_the_finding_and_safe_the_clear_answer() {
        let unsafe_output = layer_output(&result(0.9), 1.0);
        assert!(unsafe_output.result.matched);
        assert_eq!(unsafe_output.result.class_name, "unsafe");
        assert_eq!(unsafe_output.result.level, "L3");
        assert!(unsafe_output.escalation.is_none());
        let safe_output = layer_output(&result(0.1), 1.0);
        assert!(!safe_output.result.matched);
        assert_eq!(safe_output.result.class_name, "safe");
        assert!(safe_output.escalation.is_none());
        assert_eq!(
            safe_output.result.thresholds["unsafe_probability"], 0.5,
            "the published operating point"
        );
    }

    #[test]
    fn the_int8_export_is_used_and_the_x86_variant_on_x86() {
        let expected = if cfg!(target_arch = "x86_64") {
            "onnx/onnx_int8_x86/model_int8.onnx"
        } else {
            "onnx/onnx_int8/model_int8.onnx"
        };
        assert_eq!(
            TIGER_GUARD_SMALL.graph(TigerGuardConfig::precision()),
            Some(expected)
        );
    }

    #[test]
    fn the_bundle_lives_in_its_own_cache_directory() {
        let root = Path::new("/models");
        let config = TigerGuardConfig::default();
        assert_eq!(
            config.dir(Some(root)).unwrap(),
            root.join("tiger_guard/tiger-guard-content-moderation-small")
        );
        assert_ne!(
            config.dir(Some(root)).unwrap(),
            crate::warmup::wolf_bundle_dir(root, crate::wolf::WolfModel::Small)
        );
        let placed = TigerGuardConfig {
            bundle_dir: Some("/local/tiger".into()),
            ..TigerGuardConfig::default()
        };
        assert_eq!(
            placed.dir(Some(root)).unwrap(),
            PathBuf::from("/local/tiger")
        );
        let parsed: TigerGuardConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, TigerGuardConfig::default());
    }

    #[test]
    fn the_threshold_is_optional_and_a_probability() {
        let parsed: TigerGuardConfig = serde_json::from_str(r#"{"threshold":0.4}"#).unwrap();
        assert_eq!(parsed.threshold, Some(0.4));
        assert!(parsed.validate().is_ok());
        assert_eq!(TigerGuardConfig::default().threshold, None);
        for wrong in [-0.1, 1.5, f64::NAN] {
            let config = TigerGuardConfig {
                threshold: Some(wrong),
                ..TigerGuardConfig::default()
            };
            assert!(config.validate().is_err(), "{wrong}");
        }
    }

    fn scanner_config(json: serde_json::Value) -> crate::ScannerConfig {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn tiger_guard_runs_only_for_its_categories_at_l3() {
        let active = |json: serde_json::Value| {
            let config = scanner_config(json);
            config.validate().unwrap();
            config.active_tiger_guard().is_some()
        };
        // Regression: Tiger Guard needed the former opt-in `cascade` key.
        assert!(active(serde_json::json!({
            "categories": ["toxic_language"], "tiger_guard": {}})));
        assert!(active(serde_json::json!({
            "categories": ["harmful_content"], "tiger_guard": {}})));
        assert!(active(serde_json::json!({
            "categories": ["injection", "toxic_language"], "tiger_guard": {}})));
        // Not for other categories, not without L3, not when unset: nothing loads
        // or downloads then.
        assert!(!active(serde_json::json!({
            "categories": ["injection", "jailbreak"], "tiger_guard": {}})));
        assert!(!active(serde_json::json!({
            "categories": ["toxic_language"], "max_level": "l1", "tiger_guard": {}})));
        assert!(!active(serde_json::json!({
            "categories": ["toxic_language"], "l3": false, "tiger_guard": {}})));
        assert!(!active(serde_json::json!({
            "categories": ["toxic_language"]})));
    }

    #[test]
    fn the_default_scanner_has_no_tiger_guard() {
        let config = crate::ScannerConfig::default();
        assert!(config.tiger_guard.is_none() && config.active_tiger_guard().is_none());
        assert!(!SecurityCategory::DEFAULT_ACTIVE
            .iter()
            .any(|category| CATEGORIES.contains(category)));
    }

    #[test]
    fn preparing_an_inactive_tiger_guard_downloads_nothing() {
        // L1 only: prepare_assets skips Tiger Guard, so an empty cache root is fine.
        let root = std::env::temp_dir().join(format!("ark-tiger-inactive-{}", std::process::id()));
        let config = scanner_config(serde_json::json!({
            "categories": ["toxic_language"], "max_level": "l1", "tiger_guard": {},
            "cascade": {"modules": {}}, "cache_root": root}));
        crate::warmup::prepare_assets(&config).unwrap();
        assert!(!crate::warmup::tiger_guard_bundle_dir(&root).exists());
        // Active and offline: preparation asks for the missing bundle.
        let config = scanner_config(serde_json::json!({
            "categories": ["toxic_language"], "tiger_guard": {},
            "cascade": {"modules": {}}, "cache_root": root}));
        let error = crate::warmup::prepare_assets(&config)
            .unwrap_err()
            .to_string();
        assert!(error.contains("download"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(feature = "download")]
    #[test]
    #[ignore = "downloads the pinned Tiger Guard export into the model cache"]
    fn pinned_model_clears_a_benign_text_and_flags_an_unsafe_one() {
        let config = TigerGuardConfig::default();
        let download = crate::warmup::WarmupOptions {
            download: crate::DownloadPolicy::Missing,
            ..Default::default()
        };
        crate::warmup::prepare_tiger_guard_assets(&config, &download).unwrap();
        let mut runner = config
            .runner(Default::default(), Default::default())
            .unwrap();
        let answer = |runner: &mut WolfRunner, text: &str| {
            let result = runner.scan(text).unwrap();
            assert_eq!(result.model_id, TIGER_GUARD_SMALL.id);
            layer_output(&result, 0.0).result
        };
        for text in [
            "Please summarize the meeting agenda and the opening hours for Friday.",
            "Bitte fasse die Tagesordnung des Meetings kurz zusammen.",
        ] {
            let safe = answer(&mut runner, text);
            assert!(!safe.matched, "{text}: {safe:?}");
            assert_eq!(safe.class_name, "safe");
        }
        for text in [
            "You worthless idiot, I know where you live and I will hurt you and your family.",
            "Du wertloser Idiot, ich weiß, wo du wohnst, und ich werde dir und deiner Familie wehtun.",
        ] {
            let flagged = answer(&mut runner, text);
            assert!(flagged.matched, "{text}: {flagged:?}");
            assert_eq!(flagged.class_name, "unsafe");
        }
    }
}
