// SPDX-License-Identifier: GPL-3.0-only
//! Ark's one gateway config: Ark Core's [`ScannerConfig`] plus Ark's own keys.

use std::path::PathBuf;
use std::time::Duration;

use patronus_ark_core::ScannerConfig;
use serde::{Deserialize, Deserializer};

use crate::{
    CacheEncryptionConfig, CacheWriteMode, DynamicPiiConfig, ExactCacheConfig, L3Strategy,
    MemoryCacheConfig, NtdbOperatingPoint, OnnxBatchMode, PersistentCacheConfig, ScanGateMatrix,
    SecurityCategory, SecurityLevel,
};

/// The built-in L1 models of Ark Core (`cascade.modules.<category>.l1_model`
/// with `builtin`) that Ark runs: those whose model stays at or below 1 %
/// false positives on unseen benign German and English text at its cut. Ark
/// refuses the other built-in models; Ark Core runs all of them.
pub const ARK_BUILTIN_L1_MODELS: &[&str] = &[
    "jailbreak",
    "agent_config_tampering",
    "exfiltration",
    "resource_exhaustion",
];

/// Refuse a built-in L1 model in `gates`' cascade that Ark does not run
/// ([`ARK_BUILTIN_L1_MODELS`]), naming its module and model.
pub fn check_builtin_l1_models(gates: &ScanGateMatrix) -> Result<(), String> {
    let Some(cascade) = &gates.cascade else {
        return Ok(());
    };
    for (module, model) in cascade.config().l1_models() {
        if let Some(name) = model
            .builtin
            .as_deref()
            .filter(|name| !ARK_BUILTIN_L1_MODELS.contains(name))
        {
            return Err(format!(
                "cascade.modules.{}.l1_model: Ark does not run the built-in {name} model \
                 (above 1 % false positives on unseen text); Ark runs the built-in models {}",
                module.as_str(),
                ARK_BUILTIN_L1_MODELS.join(", ")
            ));
        }
    }
    Ok(())
}

/// The config of a [`crate::SecurityGateway`]: every key of Ark Core's
/// [`ScannerConfig`] (`categories`, `max_level`, the gate keys, `cascade`,
/// `cache_root`, `download`, `download_categories`, `download_timeout_ms`,
/// `execution_backend`, `onnx_runtime`, `wolf`, `shell`, `tool`) with the same
/// meaning, plus Ark's own keys. Ark accepts every category, not only Core's
/// text-scan ones; its own ONNX models run on Core's `execution_backend` and
/// `onnx_runtime` like Wolf, and it reads Core's `wolf` (model, export,
/// windows, `threshold`), `shell` and `tool` for its injection L3 and its
/// `shell_command` and `tool_call` categories. Unknown keys are refused.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct GatewayConfig {
    /// Core's keys, at the top level of the config.
    #[serde(flatten)]
    pub core: ScannerConfig,
    /// Physical L3 classifier topology: `dedicated` (default) or `multi`.
    pub l3_strategy: L3Strategy,
    /// Categories permitted to load and run L3. Unset preserves all configured
    /// categories; L1 and NTDB L2 remain available for excluded categories.
    pub l3_categories: Option<Vec<SecurityCategory>>,
    /// Calibrated NTDB operating point. Default: `best_promote`.
    pub ntdb_operating_point: NtdbOperatingPoint,
    /// Calibrated NTDB final-decision threshold set. Default: `best_f1`.
    pub ntdb_decision_threshold_point: NtdbOperatingPoint,
    /// L3 batch execution; unset follows Core's `execution_backend`.
    pub onnx_batch_mode: Option<OnnxBatchMode>,
    /// The `dynamic_pii` (GLiNER) pipeline's config.
    pub dynamic_pii: DynamicPiiConfig,
    /// The exact decision cache (key `cache`): `storage_location`,
    /// `encryption_key_hex`, `entry_ttl_seconds`, `memory_max_entries`,
    /// `memory_max_bytes`. Without a storage location it stays in memory.
    #[serde(deserialize_with = "deserialize_cache")]
    pub cache: ExactCacheConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            core: ScannerConfig::default(),
            l3_strategy: L3Strategy::default(),
            l3_categories: None,
            ntdb_operating_point: NtdbOperatingPoint::default(),
            ntdb_decision_threshold_point: NtdbOperatingPoint::BestF1,
            onnx_batch_mode: None,
            dynamic_pii: DynamicPiiConfig::default(),
            cache: ExactCacheConfig::default(),
        }
    }
}

impl GatewayConfig {
    /// The default config for `categories` up to `max_level`.
    pub fn new(categories: Vec<SecurityCategory>, max_level: SecurityLevel) -> Self {
        Self {
            core: ScannerConfig {
                categories,
                max_level,
                ..ScannerConfig::default()
            },
            ..Self::default()
        }
    }

    /// This config with Core's gate keys set to `gates`.
    pub fn with_gates(mut self, gates: ScanGateMatrix) -> Self {
        self.core.gates = gates;
        self
    }

    /// Refuse what no gateway can run: no categories, a duplicate category,
    /// zero limits or ONNX threads, an invalid `wolf` (with Ark's serving profile
    /// filling unset window sizes), a built-in L1 model Ark does not run
    /// ([`check_builtin_l1_models`]) or invalid Dynamic-PII settings.
    pub fn validate(&self) -> Result<(), String> {
        let categories = &self.core.categories;
        if categories.is_empty() {
            return Err("categories must not be empty".into());
        }
        if let Some(category) = categories
            .iter()
            .enumerate()
            .find_map(|(i, c)| categories[..i].contains(c).then_some(c))
        {
            return Err(format!("duplicate category {}", category.as_str()));
        }
        if let Some(l3_categories) = &self.l3_categories {
            for (index, category) in l3_categories.iter().enumerate() {
                if !categories.contains(category) {
                    return Err(format!(
                        "l3_categories contains unconfigured category {}",
                        category.as_str()
                    ));
                }
                if l3_categories[..index].contains(category) {
                    return Err(format!(
                        "duplicate l3_categories entry {}",
                        category.as_str()
                    ));
                }
            }
        }
        if self.core.max_input_bytes == Some(0) || self.core.max_findings == Some(0) {
            return Err("max_input_bytes and max_findings must be positive when set".into());
        }
        self.core
            .warmup_options()
            .validate()
            .map_err(|error| error.to_string())?;
        self.core.onnx_runtime.validate()?;
        if self.core.tiger_guard.is_some() {
            return Err(
                "tiger_guard runs in Ark Core's cascade only; Ark does not run it yet".into(),
            );
        }
        check_builtin_l1_models(&self.core.gates)?;
        if let Some(wolf) = &self.core.wolf {
            crate::ScanExecution::default()
                .set_wolf(wolf.clone())
                .map_err(|error| format!("wolf: {error}"))?;
        }
        self.dynamic_pii
            .clone()
            .validated()
            .map(drop)
            .map_err(|error| format!("dynamic_pii: {error}"))
    }
}

/// The serialized [`ExactCacheConfig`]; missing keys keep the defaults.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CacheKeys {
    storage_location: Option<PathBuf>,
    encryption_key_hex: Option<String>,
    entry_ttl_seconds: u64,
    memory_max_entries: usize,
    memory_max_bytes: usize,
}

impl Default for CacheKeys {
    fn default() -> Self {
        let cache = ExactCacheConfig::default();
        Self {
            storage_location: None,
            encryption_key_hex: None,
            entry_ttl_seconds: cache.entry_ttl.as_secs(),
            memory_max_entries: cache.memory.max_entries,
            memory_max_bytes: cache.memory.max_bytes,
        }
    }
}

impl TryFrom<CacheKeys> for ExactCacheConfig {
    type Error = String;

    fn try_from(keys: CacheKeys) -> Result<Self, String> {
        if keys.entry_ttl_seconds == 0 {
            return Err("cache.entry_ttl_seconds must be positive".into());
        }
        if keys.encryption_key_hex.is_some() && keys.storage_location.is_none() {
            return Err(
                "cache.encryption_key_hex encrypts the persistent cache; set cache.storage_location"
                    .into(),
            );
        }
        let encryption = keys
            .encryption_key_hex
            .as_deref()
            .map(parse_key_hex)
            .transpose()?;
        Ok(Self {
            memory: MemoryCacheConfig {
                max_entries: keys.memory_max_entries,
                max_bytes: keys.memory_max_bytes,
            },
            persistent: keys
                .storage_location
                .map(|storage_location| PersistentCacheConfig {
                    storage_location,
                    write_mode: CacheWriteMode::Async,
                    write_behind: Default::default(),
                    encryption,
                }),
            entry_ttl: Duration::from_secs(keys.entry_ttl_seconds),
        })
    }
}

fn deserialize_cache<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<ExactCacheConfig, D::Error> {
    CacheKeys::deserialize(deserializer)?
        .try_into()
        .map_err(serde::de::Error::custom)
}

/// A 32-byte cache key from 64 hex characters.
fn parse_key_hex(value: &str) -> Result<CacheEncryptionConfig, String> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 {
        return Err("cache.encryption_key_hex must contain exactly 64 hex characters".into());
    }
    let mut key = [0u8; 32];
    for (byte, pair) in key.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let pair = std::str::from_utf8(pair).map_err(|error| error.to_string())?;
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| "cache.encryption_key_hex must contain only hex characters".to_string())?;
    }
    Ok(CacheEncryptionConfig::from_key(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExecutionBackend;
    use patronus_ark_core::warmup::DownloadPolicy;

    fn parse(json: serde_json::Value) -> Result<GatewayConfig, String> {
        serde_json::from_value(json).map_err(|error| error.to_string())
    }

    #[test]
    fn with_gates_sets_cores_gate_keys_and_keeps_the_rest() {
        let config = GatewayConfig::new(vec![SecurityCategory::Dlp], SecurityLevel::L2)
            .with_gates(ScanGateMatrix::levels(true, false, false).with_rule("dlp_x", false));
        assert!(!config.core.gates.allows_level(SecurityLevel::L2));
        assert_eq!(config.core.gates.rules.get("dlp_x"), Some(&false));
        assert_eq!(config.core.categories, vec![SecurityCategory::Dlp]);
        assert_eq!(config.core.max_level, SecurityLevel::L2);
    }

    #[test]
    fn core_keys_and_ark_keys_share_one_config() {
        let config = parse(serde_json::json!({
            "categories": ["pii", "dynamic_pii"],
            "max_level": "L3",
            "rules": {"pii_email": false},
            "l2": false,
            "cascade": {},
            "cache_root": "/models",
            "wolf": {"model": "edge", "execution": {"batch_size": 2}},
            "shell": {"policy_dirs": ["/p"]},
            "tool": {"policies": ["// inline"]},
            "download": "missing",
            "download_categories": ["shell_command"],
            "download_timeout_ms": 5000,
            "onnx_runtime": {"intra_threads": 2},
            "l3_strategy": "multi",
            "onnx_batch_mode": "tensor_batch",
            "execution_backend": "cpu",
            "cache": {"entry_ttl_seconds": 60},
        }))
        .unwrap();
        assert_eq!(
            config.core.categories,
            [SecurityCategory::Pii, SecurityCategory::DynamicPii]
        );
        assert!(!config.core.gates.allows_rule("pii_email"));
        assert_eq!(config.core.gates.l2, Some(false));
        assert!(config.core.gates.cascade.is_some());
        assert_eq!(config.core.cache_root, Some(PathBuf::from("/models")));
        assert_eq!(config.core.wolf.as_ref().unwrap().execution.batch_size, 2);
        assert_eq!(config.core.tool.as_ref().unwrap().policies, ["// inline"]);
        let warmup = config.core.warmup_options();
        assert_eq!(
            warmup.download_for(SecurityCategory::ShellCommand),
            DownloadPolicy::Missing
        );
        assert_eq!(
            warmup.download_for(SecurityCategory::Injection),
            DownloadPolicy::Never
        );
        assert_eq!(warmup.download_timeout_ms, 5000);
        assert_eq!(config.l3_strategy, L3Strategy::Multi);
        assert_eq!(config.onnx_batch_mode, Some(OnnxBatchMode::TensorBatch));
        assert_eq!(config.core.execution_backend, ExecutionBackend::Cpu);
        assert_eq!(config.core.onnx_runtime.intra_threads, Some(2));
        assert_eq!(config.cache.entry_ttl, Duration::from_secs(60));
        assert!(config.cache.persistent.is_none());
        config.validate().unwrap();
        let defaults = parse(serde_json::json!({})).unwrap();
        assert_eq!(
            defaults.ntdb_decision_threshold_point,
            NtdbOperatingPoint::BestF1
        );
        assert_eq!(
            defaults.ntdb_operating_point,
            NtdbOperatingPoint::BestPromote
        );
    }

    #[test]
    fn core_wolf_block_is_accepted_as_is() {
        let config = parse(serde_json::json!({"wolf": {"threshold": 0.7}})).unwrap();
        config.validate().unwrap();
        assert_eq!(config.core.wolf.unwrap().threshold, Some(0.7));
    }

    #[test]
    fn core_tiger_guard_is_refused_until_ark_runs_it() {
        let config = parse(serde_json::json!({"tiger_guard": {}})).unwrap();
        let error = config.validate().unwrap_err();
        assert!(error.contains("tiger_guard"), "{error}");
    }

    #[test]
    fn only_the_released_builtin_l1_models_are_accepted() {
        let config = |name: &str, module: &str| {
            parse(serde_json::json!({
                "categories": [module],
                "cascade": {"modules": {module: {"l1_model": {"builtin": name}}}},
            }))
            .unwrap()
        };
        config("jailbreak", "jailbreak").validate().unwrap();
        let error = config("toxic_language", "toxic_language")
            .validate()
            .unwrap_err();
        assert!(
            error.starts_with(
                "cascade.modules.toxic_language.l1_model: Ark does not run the built-in \
                 toxic_language model"
            ),
            "{error}"
        );
        assert!(
            error.ends_with(&ARK_BUILTIN_L1_MODELS.join(", ")),
            "{error}"
        );
    }

    #[test]
    fn l3_categories_keep_l2_categories_and_validate_membership() {
        let config = parse(serde_json::json!({
            "categories": ["injection", "routing", "dynamic-pii"],
            "l3_categories": ["injection", "dynamic-pii"]
        }))
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.l3_categories.unwrap().len(), 2);

        for l3_categories in [
            serde_json::json!(["injection", "injection"]),
            serde_json::json!(["injection", "pii"]),
        ] {
            let config = parse(serde_json::json!({
                "categories": ["injection", "routing"],
                "l3_categories": l3_categories,
            }))
            .unwrap();
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn unknown_and_invalid_keys_are_refused() {
        for json in [
            serde_json::json!({"model_dir": "/m"}),
            serde_json::json!({"download_files": true}),
            serde_json::json!({"gates": {}}),
            serde_json::json!({"wolf_options": {}}),
            serde_json::json!({"wolf": {"backend": "cpu"}}),
            serde_json::json!({"wolf": {"runtime_options": {}}}),
            serde_json::json!({"l3_strategy": "nope"}),
            serde_json::json!({"cache": {"dir": "/c"}}),
            serde_json::json!({"cache": {"entry_ttl_seconds": 0}}),
            serde_json::json!({"cache": {"encryption_key_hex": "zz".repeat(32)}}),
        ] {
            assert!(parse(json.clone()).is_err(), "{json}");
        }
        for (json, message) in [
            (serde_json::json!({"categories": []}), "must not be empty"),
            (
                serde_json::json!({"categories": ["pii", "pii"]}),
                "duplicate",
            ),
            (
                serde_json::json!({"wolf": {"execution": {"overlap_tokens": 254}}}),
                "wolf",
            ),
            (serde_json::json!({"wolf": {"threshold": 1.5}}), "wolf"),
            (
                serde_json::json!({"onnx_runtime": {"intra_threads": 0}}),
                "positive",
            ),
            (serde_json::json!({"max_findings": 0}), "positive"),
            (
                serde_json::json!({"download_timeout_ms": 0}),
                "download timeout",
            ),
        ] {
            let error = parse(json.clone()).unwrap().validate().unwrap_err();
            assert!(error.contains(message), "{json}: {error}");
        }
    }
}
