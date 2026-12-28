// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's one gateway config: Ark Core's [`ScannerConfig`] plus Ark's own keys.

use std::path::PathBuf;
use std::time::Duration;

use patronus_ark_core::cascade::{
    ConditionalPipelineGate, GateAction, GateExpression, ResultCondition,
};
use patronus_ark_core::secret_file::inline_or_file_secret;
use patronus_ark_core::wolf::TritonConfig;
use patronus_ark_core::{deprecation::map_without_removed_keys, ScannerConfig};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    check_l3_categories, CacheEncryptionConfig, CacheWriteMode, DynamicPiiConfig, ExactCacheConfig,
    L3Strategy, MemoryCacheConfig, NtdbOperatingPoint, OnnxBatchMode, PersistentCacheConfig,
    ScanGateMatrix, SecurityCategory, SecurityLevel,
};

/// The default of `queue_workers`.
const DEFAULT_QUEUE_WORKERS: usize = 2;

/// The config of a [`crate::SecurityGateway`]: every key of Ark Core's
/// [`ScannerConfig`] (`categories`, `max_level`, the gate keys, `cascade`,
/// `cache_root`, `download`, `download_categories`, `download_timeout_ms`,
/// `execution_backend`, `onnx_runtime`, `wolf`, `shell`, `tool`) with the same
/// meaning, plus Ark's own keys. Ark accepts every category, not only Core's
/// text-scan ones; its own ONNX models run on Core's `execution_backend` and
/// `onnx_runtime` like Wolf, and it reads Core's `wolf` (model, export,
/// windows, `threshold`), `shell` and `tool` for its injection L3 and its
/// `shell_command` and `tool_call` categories. Unknown keys are refused.
/// Without a `conditional` key the gates hold Ark's default conditional
/// gates ([`default_conditional_gates`]). It serializes as the keys it is read
/// from, so the effective config can be written out and read back; the cache's
/// `encryption_key_hex` is written as `<redacted>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", default)]
pub struct GatewayConfig {
    /// Core's keys, at the top level of the config.
    #[serde(flatten)]
    pub core: ScannerConfig,
    /// Physical L3 classifier topology: `dedicated` (default) or `multi`.
    pub l3_strategy: L3Strategy,
    /// Categories permitted to load and run L3. Unset preserves all configured
    /// categories; L1 and NTDB L2 remain available for excluded categories.
    pub l3_categories: Option<Vec<SecurityCategory>>,
    /// Calibrated NTDB operating point: the promoter plan and the decision
    /// thresholds of L2 and L3 together. Default: `best_promote`.
    pub ntdb_operating_point: NtdbOperatingPoint,
    /// Deprecated: changes no execution (`execution_backend` alone picks how
    /// L3 runs); only reported in the L3 result's `batch_mode`. A set value
    /// logs a deprecation warning once; the key is removed in 0.3.0 at the
    /// earliest.
    pub onnx_batch_mode: Option<OnnxBatchMode>,
    /// The number of L1/L2 queue workers, started with the first queued
    /// request. Default 2; must be positive.
    pub queue_workers: usize,
    /// The `dynamic_pii` (mGLiNERx) pipeline's config.
    pub dynamic_pii: DynamicPiiConfig,
    /// The exact decision cache (key `cache`): `storage_location`,
    /// `encryption_key_hex`, `entry_ttl_ms` (its deprecated alias
    /// `entry_ttl_seconds` still reads), `memory_max_entries`,
    /// `memory_max_bytes`. Without a storage location it stays in memory.
    #[serde(
        deserialize_with = "deserialize_cache",
        serialize_with = "serialize_cache"
    )]
    pub cache: ExactCacheConfig,
    /// Idle seconds before a session of Ark's own L3 models or mGLiNERx is
    /// evicted; `-1` keeps loaded sessions resident. Unset reads
    /// `PATRONUS_L3_TTL_SECS` (default 300).
    pub l3_ttl_secs: Option<i64>,
    /// The graph of Ark's own L3 models (Wolf has `wolf.precision`; mGLiNERx
    /// always runs FP16): `quantized` or `fp16`. Unset reads `PATRONUS_L3_PRECISION`.
    pub l3_precision: Option<L3Precision>,
    /// Threads that run L3 jobs (default 1). Jobs on different models, and Wolf documents, run
    /// at once; a Wolf runner's ONNX sessions are shared by all of them.
    pub l3_threads: Option<usize>,
    /// The Triton server of Lion Warden (`unified`): `url` and `timeout_ms`;
    /// Wolf's is `wolf.triton`. Each unset key reads its variable.
    pub triton: L3TritonConfig,
    /// Extensions Ark fetches from pinned Hugging Face repositories, verifies and loads at
    /// warmup ([`crate::extensions`]): each `repo`, `revision` and `options`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<crate::extensions::ExtensionConfig>,
    /// The signed licence file that must cover each of `extensions`
    /// ([`crate::extensions::licence`]); its customer shows in the warmup log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licence_file: Option<std::path::PathBuf>,
}

/// The graph Ark's own L3 models load (`l3_precision`): their
/// quantized graph, or their fp16 graph where a bundle has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L3Precision {
    Quantized,
    Fp16,
}

patronus_ark_core::deserialize_from_str!(L3Precision);
patronus_ark_core::serialize_as_str!(L3Precision);

impl L3Precision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quantized => "quantized",
            Self::Fp16 => "fp16",
        }
    }
}

impl std::str::FromStr for L3Precision {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_lowercase().as_str() {
            "quantized" => Ok(Self::Quantized),
            "fp16" => Ok(Self::Fp16),
            _ => Err(format!(
                "unknown l3_precision {value:?}: expected quantized or fp16"
            )),
        }
    }
}

/// The Triton servers of Ark's own L3 models (key `triton`): mGLiNERx (`mglinerx`) for
/// `dynamic-pii` and Lion Warden (`unified`) for `l3_strategy: multi`. Each key unset reads its
/// variable (`PATRONUS_MGLINERX_TRITON_URL`, `PATRONUS_UNIFIED_TRITON_URL` and their
/// `*_TIMEOUT_MS`). The renamed key `gliner` is refused with its migration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", default, deny_unknown_fields)]
pub struct L3TritonConfig {
    pub mglinerx: TritonConfig,
    pub unified: TritonConfig,
}

/// The error for the renamed key `triton.gliner`, refused through the 0.2.x
/// releases ([`map_without_removed_keys`]).
const TRITON_GLINER_REMOVED: &str = "triton.gliner was renamed to triton.mglinerx: dynamic-pii \
     runs mGLiNERx, whose Triton models ark-api/deploy/l3-triton/prepare_mglinerx.sh stages \
     (PATRONUS_GLINER_TRITON_* became PATRONUS_MGLINERX_TRITON_*)";

impl<'de> Deserialize<'de> for L3TritonConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let keys = map_without_removed_keys(deserializer, &[("gliner", TRITON_GLINER_REMOVED)])?;
        L3TritonConfig::deserialize(serde_json::Value::Object(keys))
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for L3TritonConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        L3TritonConfig::serialize(self, serializer)
    }
}

/// The pipelines Ark's default conditional gates cancel: those Ark runs an L3
/// for (the unified classifier's categories and Tiger Guard's) but
/// `dynamic-pii`, whose mGLiNERx job its own conditional gate decides, as the
/// request-wide early exit left a waiting mGLiNERx job alone.
const DEFAULT_CANCELLED_PIPELINES: [SecurityCategory; 6] = [
    SecurityCategory::Injection,
    SecurityCategory::SensitiveDocument,
    SecurityCategory::Routing,
    SecurityCategory::UnsafeAction,
    SecurityCategory::ToxicLanguage,
    SecurityCategory::HarmfulContent,
];

/// Ark's conditional gates when gate keys set none (the key `conditional`):
/// an L3 answer of `injection` (`attack`) or of `unsafe_action` (an attack
/// class of the threat head) at confidence >= 0.93, or an L1 detection of
/// `injection`, cancels the request's L3 work that has not answered yet
/// (`action: cancel_l3`), one gate per pipeline it cancels
/// ([`DEFAULT_CANCELLED_PIPELINES`]): `dynamic-pii` is left to its own gate.
/// The cascade decides an injection L1 detects at L1, so no L3 `attack`
/// follows it. `injection`'s own gate reads L3 only: when L1 hands
/// `injection` on to L3, its L3 answers.
pub fn default_conditional_gates() -> Vec<ConditionalPipelineGate> {
    let result = |pipeline: SecurityCategory, classes: &[&str], min_confidence, level| {
        GateExpression::Result(ResultCondition {
            pipeline: pipeline.as_str().to_string(),
            classes: classes.iter().map(|class| class.to_string()).collect(),
            min_confidence,
            level: Some(level),
        })
    };
    let threat_attacks = crate::ml::unified_onnx::threat_attack_classes().collect::<Vec<_>>();
    let l3_attacks = vec![
        result(
            SecurityCategory::Injection,
            &["attack"],
            Some(0.93),
            SecurityLevel::L3,
        ),
        result(
            SecurityCategory::UnsafeAction,
            &threat_attacks,
            Some(0.93),
            SecurityLevel::L3,
        ),
    ];
    // The cascade's final L1 detection of injection (by the rules or the
    // injection L1 model): class `injection` at L1. An escalation does not
    // cancel, and a benign L1 model layer does not hide a rule detection.
    let l1_detection = result(
        SecurityCategory::Injection,
        &[SecurityCategory::Injection.as_str()],
        None,
        SecurityLevel::L1,
    );
    let l3_only = GateExpression::Any(l3_attacks.clone());
    let with_l1 = GateExpression::Any(l3_attacks.into_iter().chain([l1_detection]).collect());
    DEFAULT_CANCELLED_PIPELINES
        .iter()
        .map(|pipeline| ConditionalPipelineGate {
            level: SecurityLevel::L3,
            pipeline: Some(pipeline.as_str().to_string()),
            when: if *pipeline == SecurityCategory::Injection {
                l3_only.clone()
            } else {
                with_l1.clone()
            },
            action: GateAction::CancelL3,
            l3_policy: None,
        })
        .collect()
}

/// A request's gate keys (a request's `gates`, the Python
/// `execution_gates`) over the `configured` gates (an API key's or the
/// gateway's): the request's keys replace the configured gates as a whole,
/// with Ark's default conditional gates ([`default_conditional_gates`])
/// when they have no `conditional` key (`conditional: []` sets none). The one
/// exception is `cascade`: the request's overlays the configured cascade field
/// by field ([`overlay_keys`]), so a request that sets only `l3: false`, or
/// `cascade: null`, keeps the configured L1 models and cuts. A config's own
/// gate keys get the default conditional gates by the same rule
/// ([`GatewayConfig`]).
pub fn request_gates(
    configured: &ScanGateMatrix,
    mut keys: serde_json::Map<String, serde_json::Value>,
) -> Result<ScanGateMatrix, serde_json::Error> {
    let mut cascade = serde_json::to_value(configured.cascade.config())?;
    if let Some(request) = keys.remove("cascade").filter(|value| !value.is_null()) {
        overlay_keys(&mut cascade, request);
    }
    keys.insert("cascade".into(), cascade);
    let conditional = keys.contains_key("conditional");
    // The trait's deserializer, not the inherent one `remote` generates: it
    // checks the gates against the cascade's L1 modules.
    let mut gates = <ScanGateMatrix as Deserialize>::deserialize(serde_json::Value::Object(keys))?;
    default_unless_set(conditional, &mut gates);
    Ok(gates)
}

/// Lay `top` over `base` field by field: objects merge per key (recursively),
/// any other value, `null` and lists included, replaces the one below. A
/// model's source is the one exception: an `l1_model` object that names a
/// source (`builtin`, or `bundle_dir` with its `manifest_sha256`) replaces
/// the one below as a whole and never mixes two models' keys; one without a
/// source (only cuts) merges field by field and keeps the model below.
pub fn overlay_keys(base: &mut serde_json::Value, top: serde_json::Value) {
    match (base, top) {
        (serde_json::Value::Object(base), serde_json::Value::Object(top)) => {
            for (key, value) in top {
                let below = base.entry(key.as_str()).or_insert(serde_json::Value::Null);
                if key == "l1_model" && names_model_source(&value) {
                    *below = value;
                } else {
                    overlay_keys(below, value);
                }
            }
        }
        (base, top) => *base = top,
    }
}

/// Whether an `l1_model` object names a model source (`builtin` or
/// `bundle_dir`).
fn names_model_source(model: &serde_json::Value) -> bool {
    ["builtin", "bundle_dir"]
        .iter()
        .any(|key| model.get(key).is_some_and(|source| !source.is_null()))
}

/// Ark's default conditional gates in `gates` unless the gate keys set
/// `conditional` themselves.
fn default_unless_set(conditional: bool, gates: &mut ScanGateMatrix) {
    if !conditional {
        gates.conditional = default_conditional_gates();
    }
}

/// The error for the removed key `ntdb_decision_threshold_point`, refused
/// through the 0.2.x releases ([`map_without_removed_keys`]).
const DECISION_THRESHOLD_POINT_REMOVED: &str = "ntdb_decision_threshold_point was removed: \
     `ntdb_operating_point` picks the promoter plan and the decision thresholds together; set \
     `ntdb_operating_point` instead (its default is `best_promote`)";

/// A config without the key `conditional` gets Ark's default conditional
/// gates ([`default_conditional_gates`]); the removed key
/// `ntdb_decision_threshold_point` is refused with its migration.
impl<'de> Deserialize<'de> for GatewayConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let keys = map_without_removed_keys(
            deserializer,
            &[(
                "ntdb_decision_threshold_point",
                DECISION_THRESHOLD_POINT_REMOVED,
            )],
        )?;
        let conditional = keys.contains_key("conditional");
        let mut config = GatewayConfig::deserialize(serde_json::Value::Object(keys))
            .map_err(serde::de::Error::custom)?;
        default_unless_set(conditional, &mut config.core.gates);
        Ok(config)
    }
}

impl Serialize for GatewayConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        GatewayConfig::serialize(self, serializer)
    }
}

impl Default for GatewayConfig {
    fn default() -> Self {
        let mut core = ScannerConfig::default();
        core.gates.conditional = default_conditional_gates();
        Self {
            core,
            l3_strategy: L3Strategy::default(),
            l3_categories: None,
            ntdb_operating_point: NtdbOperatingPoint::default(),
            onnx_batch_mode: None,
            queue_workers: DEFAULT_QUEUE_WORKERS,
            dynamic_pii: DynamicPiiConfig::default(),
            cache: ExactCacheConfig::default(),
            l3_ttl_secs: None,
            l3_precision: None,
            l3_threads: None,
            triton: L3TritonConfig::default(),
            extensions: Vec::new(),
            licence_file: None,
        }
    }
}

impl GatewayConfig {
    /// The default config for `categories` up to `max_level`.
    pub fn new(categories: Vec<SecurityCategory>, max_level: SecurityLevel) -> Self {
        let mut config = Self::default();
        config.core.categories = categories;
        config.core.max_level = max_level;
        config
    }

    /// This config with Core's gate keys set to `gates`.
    pub fn with_gates(mut self, gates: ScanGateMatrix) -> Self {
        self.core.gates = gates;
        self
    }

    /// The categories L3 may run for: `l3_categories`, else every configured
    /// category.
    pub fn l3_ceiling(&self) -> &[SecurityCategory] {
        self.l3_categories
            .as_deref()
            .unwrap_or(&self.core.categories)
    }

    /// Refuse what no gateway can run: no categories, a duplicate category,
    /// zero limits, queue workers, ONNX threads or `l3_threads`, an invalid `wolf`, an
    /// `l3_ttl_secs` that is neither whole seconds nor `-1`, or invalid Dynamic-PII settings.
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
            check_l3_categories(l3_categories, categories, "the configured categories")
                .map_err(|error| format!("l3_categories: {error}"))?;
        }
        if self.core.max_input_bytes == Some(0) || self.core.max_findings == Some(0) {
            return Err("max_input_bytes and max_findings must be positive when set".into());
        }
        if self.queue_workers == 0 {
            return Err("queue_workers must be positive".into());
        }
        crate::extensions::validate(&self.extensions)?;
        self.core
            .warmup_options()
            .validate()
            .map_err(|error| error.to_string())?;
        self.core.onnx_runtime.validate()?;
        if let Some(tiger) = &self.core.tiger_guard {
            tiger
                .validate()
                .map_err(|error| format!("tiger_guard: {error}"))?;
        }
        if let Some(wolf) = &self.core.wolf {
            crate::ScanExecution::default()
                .set_wolf(wolf.clone())
                .map_err(|error| format!("wolf: {error}"))?;
        }
        if let Some(secs) = self.l3_ttl_secs {
            crate::ml::onnx::l3_ttl_from_key(secs)?;
        }
        if self.l3_threads == Some(0) {
            return Err("l3_threads must be positive when set".into());
        }
        self.dynamic_pii
            .clone()
            .validated()
            .map(drop)
            .map_err(|error| format!("dynamic_pii: {error}"))
    }
}

/// The serialized [`ExactCacheConfig`]; missing keys keep the defaults.
#[derive(Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CacheKeys {
    storage_location: Option<PathBuf>,
    encryption_key_hex: Option<String>,
    /// A file that holds `encryption_key_hex`; read, never written.
    #[serde(skip_serializing)]
    encryption_key_hex_file: Option<PathBuf>,
    entry_ttl_ms: Option<u64>,
    /// The deprecated `entry_ttl_ms` in seconds; read, never written.
    #[serde(skip_serializing)]
    entry_ttl_seconds: Option<u64>,
    memory_max_entries: usize,
    memory_max_bytes: usize,
}

impl Default for CacheKeys {
    fn default() -> Self {
        let cache = ExactCacheConfig::default();
        Self {
            storage_location: None,
            encryption_key_hex: None,
            encryption_key_hex_file: None,
            entry_ttl_ms: None,
            entry_ttl_seconds: None,
            memory_max_entries: cache.memory.max_entries,
            memory_max_bytes: cache.memory.max_bytes,
        }
    }
}

impl TryFrom<CacheKeys> for ExactCacheConfig {
    type Error = String;

    fn try_from(keys: CacheKeys) -> Result<Self, String> {
        let entry_ttl = match (keys.entry_ttl_ms, keys.entry_ttl_seconds) {
            (Some(ms), None) => Duration::from_millis(ms),
            (None, Some(seconds)) => {
                patronus_ark_core::deprecation::warn_deprecated(
                    "cache.entry_ttl_seconds",
                    "cache.entry_ttl_ms",
                );
                Duration::from_secs(seconds)
            }
            (None, None) => ExactCacheConfig::default().entry_ttl,
            (Some(_), Some(_)) => return Err(
                "set cache.entry_ttl_ms or its deprecated alias cache.entry_ttl_seconds, not both"
                    .into(),
            ),
        };
        if entry_ttl.is_zero() {
            return Err("cache.entry_ttl_ms must be positive".into());
        }
        let key_hex = inline_or_file_secret(
            keys.encryption_key_hex,
            keys.encryption_key_hex_file.as_deref(),
            "cache.encryption_key_hex",
            "cache.encryption_key_hex_file",
        )?;
        if key_hex.is_some() && keys.storage_location.is_none() {
            return Err(
                "cache.encryption_key_hex encrypts the persistent cache; set cache.storage_location"
                    .into(),
            );
        }
        let encryption = key_hex.as_deref().map(parse_key_hex).transpose()?;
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
            entry_ttl,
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

/// `cache` as the keys it is read from, its encryption key written as
/// `<redacted>` (which does not read back: the key stays out of every copy).
fn serialize_cache<S: Serializer>(
    cache: &ExactCacheConfig,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let persistent = cache.persistent.as_ref();
    CacheKeys {
        storage_location: persistent.map(|persistent| persistent.storage_location.clone()),
        encryption_key_hex: persistent
            .and_then(|persistent| persistent.encryption.as_ref())
            .map(|_| "<redacted>".to_string()),
        encryption_key_hex_file: None,
        entry_ttl_ms: Some(u64::try_from(cache.entry_ttl.as_millis()).unwrap_or(u64::MAX)),
        entry_ttl_seconds: None,
        memory_max_entries: cache.memory.max_entries,
        memory_max_bytes: cache.memory.max_bytes,
    }
    .serialize(serializer)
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
    use crate::{ExecutionBackend, GateResult};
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
    fn config_serializes_as_the_keys_it_reads_without_the_cache_key() {
        let config = parse(serde_json::json!({
            "categories": ["injection", "dynamic_pii"],
            "l3_strategy": "multi_task",
            "l3_categories": ["injection"],
            "ntdb_operating_point": "best_f1",
            "onnx_batch_mode": "tensor_batch",
            "queue_workers": 1,
            "dynamic_pii": {"labels": ["person"]},
            "cache": {"storage_location": "/c", "encryption_key_hex": "ab".repeat(32),
                "entry_ttl_ms": 60_000},
        }))
        .unwrap();
        let written = serde_json::to_value(&config).unwrap();
        assert_eq!(
            written["categories"],
            serde_json::json!(["injection", "dynamic-pii"])
        );
        assert_eq!(written["l3_strategy"], "multi");
        assert_eq!(written["ntdb_operating_point"], "best_f1");
        assert_eq!(written["onnx_batch_mode"], "tensor_batch");
        assert_eq!(written["queue_workers"], 1);
        assert_eq!(
            written["dynamic_pii"]["labels"],
            serde_json::json!(["person"])
        );
        assert!(written["dynamic_pii"].get("execution_gate").is_none());
        assert_eq!(written["cache"]["entry_ttl_ms"], 60_000);
        assert!(written["cache"].get("entry_ttl_seconds").is_none());
        assert_eq!(written["cache"]["encryption_key_hex"], "<redacted>");
        assert!(!written.to_string().contains(&"ab".repeat(32)));
        // Ark's default conditional gates are written out and read back as set.
        assert_eq!(
            written["conditional"],
            serde_json::to_value(default_conditional_gates()).unwrap()
        );
        let mut without_key = written.clone();
        without_key["cache"]["encryption_key_hex"] = serde_json::Value::Null;
        let read_back = parse(without_key.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&read_back).unwrap()["cache"]["encryption_key_hex"],
            serde_json::Value::Null
        );
        let mut read_back = serde_json::to_value(&read_back).unwrap();
        read_back["cache"]["encryption_key_hex"] = "<redacted>".into();
        assert_eq!(read_back, written);
        assert!(parse(written).unwrap_err().contains("encryption_key_hex"));
    }

    #[test]
    fn core_keys_and_ark_keys_share_one_config() {
        let config = parse(serde_json::json!({
            "categories": ["pii", "dynamic_pii"],
            "max_level": "L3",
            "rules": {"pii_email": false},
            "l2": false,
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
            "cache": {"entry_ttl_ms": 60_000},
        }))
        .unwrap();
        assert_eq!(
            config.core.categories,
            [SecurityCategory::Pii, SecurityCategory::DynamicPii]
        );
        assert!(!config.core.gates.allows_rule("pii_email"));
        assert_eq!(config.core.gates.l2, Some(false));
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
            defaults.ntdb_operating_point,
            NtdbOperatingPoint::BestPromote
        );
        assert_eq!(defaults.queue_workers, 2);
    }

    #[test]
    fn the_request_wide_early_exit_is_the_default_cancel_l3_gate() {
        let gate_result = |pipeline: &str, class_name: &str, confidence, level| GateResult {
            pipeline: pipeline.to_string(),
            class_name: class_name.to_string(),
            confidence,
            level,
        };
        let holds = |config: &GatewayConfig, result: GateResult| {
            patronus_ark_core::cascade::l3_cancelled(
                &config.core.gates.conditional,
                "routing",
                &serde_json::Value::Null,
                &[result],
            )
        };
        for config in [
            parse(serde_json::json!({})).unwrap(),
            GatewayConfig::default(),
            GatewayConfig::new(vec![SecurityCategory::Injection], SecurityLevel::L3),
        ] {
            assert_eq!(config.core.gates.conditional, default_conditional_gates());
            config.validate().unwrap();
            // Today's values: an L3 attack of injection or unsafe_action at >= 0.93.
            let l3 = SecurityLevel::L3;
            assert!(holds(&config, gate_result("injection", "attack", 0.93, l3)));
            assert!(holds(
                &config,
                gate_result("unsafe_action", "tool_abuse", 0.99, l3)
            ));
            assert!(!holds(
                &config,
                gate_result("injection", "attack", 0.92, l3)
            ));
            assert!(!holds(
                &config,
                gate_result("injection", "benign", 0.99, l3)
            ));
            assert!(!holds(
                &config,
                gate_result("unsafe_action", "benign", 0.99, l3)
            ));
            assert!(!holds(&config, gate_result("routing", "attack", 0.99, l3)));
            // mGLiNERx is left to its own gate.
            assert!(!patronus_ark_core::cascade::l3_cancelled(
                &config.core.gates.conditional,
                SecurityCategory::DynamicPii.as_str(),
                &serde_json::Value::Null,
                &[gate_result("injection", "attack", 0.99, l3)],
            ));
            // L2 answers never cancel.
            let l2 = SecurityLevel::L2;
            assert!(!holds(
                &config,
                gate_result("injection", "attack", 0.99, l2)
            ));
            // The cascade's final L1 detection of injection (class `injection`
            // at L1, from the rules or the L1 model) cancels the other
            // pipelines, also next to a benign layer; a raw family result (an
            // escalation hint), a safe label or an error alone does not.
            let l1 = |class| gate_result("injection", class, 0.9, SecurityLevel::L1);
            let cancels = |results: &[GateResult]| {
                patronus_ark_core::cascade::l3_cancelled(
                    &config.core.gates.conditional,
                    "routing",
                    &serde_json::Value::Null,
                    results,
                )
            };
            assert!(!cancels(&[l1("instruction_override")]));
            assert!(cancels(&[l1("injection")]));
            assert!(cancels(&[l1("safe"), l1("injection")]));
            assert!(cancels(&[l1("benign"), l1("injection")]));
            assert!(!cancels(&[l1("safe")]));
            assert!(!cancels(&[l1("safe"), l1("benign")]));
            assert!(!cancels(&[l1("error")]));
            // Injection's own L3 answers what L1 handed on to it.
            assert!(!patronus_ark_core::cascade::l3_cancelled(
                &config.core.gates.conditional,
                SecurityCategory::Injection.as_str(),
                &serde_json::Value::Null,
                &[l1("instruction_override")],
            ));
        }
        // A config's own `conditional` replaces the default, empty included.
        let own = parse(serde_json::json!({"conditional": []})).unwrap();
        assert!(own.core.gates.conditional.is_empty());
        // The same rule for a request's gate keys.
        let keys = |json: serde_json::Value| {
            request_gates(
                &ScanGateMatrix::default(),
                json.as_object().unwrap().clone(),
            )
            .unwrap()
            .conditional
        };
        assert_eq!(
            keys(serde_json::json!({"l2": false})),
            default_conditional_gates()
        );
        assert!(keys(serde_json::json!({"conditional": []})).is_empty());
        let explicit = GatewayConfig::default().with_gates(ScanGateMatrix::default());
        assert!(explicit.core.gates.conditional.is_empty());
    }

    /// A request's gates are checked against the cascade's L1 modules, as a
    /// config's are: a module picked for another text kind is refused.
    #[test]
    fn request_gates_check_the_l1_modules() {
        let configured: ScanGateMatrix = serde_json::from_value(serde_json::json!({
            "cascade": {"modules": {"injection": {"l1_model": {
                "builtin": "instruction_injection", "cuts": "fast",
            }}}},
        }))
        .unwrap();
        let gate = |kind: &str| {
            serde_json::json!({"conditional": [{
                "level": "l1", "pipeline": "injection", "when": {"text_kind": [kind]},
                "action": {"profile": {"module": "terminal"}},
            }]})
        };
        let keys = |json: serde_json::Value| json.as_object().unwrap().clone();
        assert!(request_gates(&configured, keys(gate("terminal"))).is_ok());
        assert!(request_gates(&configured, keys(gate("code"))).is_err());
    }

    /// The default gates cancel the pipelines Ark runs an L3 for but mGLiNERx.
    #[test]
    fn the_default_gates_cancel_ark_l3_pipelines_but_dynamic_pii() {
        for pipeline in DEFAULT_CANCELLED_PIPELINES {
            assert!(
                pipeline.is_unified_classifier()
                    || patronus_ark_core::tiger_guard::CATEGORIES.contains(&pipeline),
                "{pipeline:?}"
            );
        }
        for pipeline in patronus_ark_core::tiger_guard::CATEGORIES {
            assert!(DEFAULT_CANCELLED_PIPELINES.contains(&pipeline));
        }
    }

    #[test]
    fn the_renamed_gliner_triton_server_is_refused_with_its_migration() {
        let error =
            parse(serde_json::json!({"triton": {"gliner": {"url": "http://g"}}})).unwrap_err();
        assert!(
            error.contains("triton.gliner was renamed to triton.mglinerx"),
            "{error}"
        );
    }

    #[test]
    fn the_removed_decision_threshold_point_is_refused_with_its_migration() {
        let error = parse(serde_json::json!({"ntdb_decision_threshold_point": "best_f1"}))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("ntdb_decision_threshold_point was removed")
                && error.contains("set `ntdb_operating_point` instead"),
            "{error}"
        );
        let config = parse(serde_json::json!({"ntdb_operating_point": "best_f1"})).unwrap();
        assert_eq!(config.ntdb_operating_point, NtdbOperatingPoint::BestF1);
    }

    /// Regression: a request's `l1_model: {"builtin": ...}` merged into a
    /// configured `{"bundle_dir": ...}` and named two models at once. A
    /// model's source replaces the one below as a whole; the keys around it
    /// still merge field by field.
    #[test]
    fn a_model_source_replaces_the_configured_one_as_a_whole() {
        let mut cascade = serde_json::json!({"modules": {"injection": {
            "clear_threshold": 0.1,
            "l1_model": {"bundle_dir": "/models/l1", "manifest_sha256": "ab", "detect_threshold": 2.0}}}});
        overlay_keys(
            &mut cascade,
            serde_json::json!({"modules": {"injection": {
                "detect_threshold": 0.9, "l1_model": {"builtin": "instruction_injection"}}}}),
        );
        assert_eq!(
            cascade,
            serde_json::json!({"modules": {"injection": {
                "clear_threshold": 0.1, "detect_threshold": 0.9,
                "l1_model": {"builtin": "instruction_injection"}}}})
        );
    }

    /// Regression: a request's cuts-only `l1_model` replaced a configured
    /// `bundle_dir` model as a whole and dropped its source. Without a
    /// source it merges field by field into the configured model.
    #[test]
    fn a_cuts_only_model_override_keeps_the_configured_source() {
        let mut cascade = serde_json::json!({"modules": {"injection": {"l1_model": {
            "bundle_dir": "/models/l1", "manifest_sha256": "ab",
            "detect_threshold": 2.5, "clear_threshold": 0.1}}}});
        overlay_keys(
            &mut cascade,
            serde_json::json!({"modules": {"injection": {"l1_model": {"detect_threshold": 2.0}}}}),
        );
        assert_eq!(
            cascade,
            serde_json::json!({"modules": {"injection": {"l1_model": {
                "bundle_dir": "/models/l1", "manifest_sha256": "ab",
                "detect_threshold": 2.0, "clear_threshold": 0.1}}}})
        );
    }

    #[test]
    fn a_cancel_l3_gate_is_accepted_in_the_config() {
        let config = parse(
            serde_json::json!({"conditional": [{"level": "l3", "action": "cancel_l3",
            "when": {"metadata": {"path": "fast", "exists": true}}}]}),
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.core.gates.conditional.len(), 1);
    }

    #[test]
    fn core_wolf_block_is_accepted_as_is() {
        let config = parse(serde_json::json!({"wolf": {"threshold": 0.7}})).unwrap();
        config.validate().unwrap();
        assert_eq!(config.core.wolf.unwrap().threshold, Some(0.7));
    }

    #[test]
    fn core_tiger_guard_needs_no_cascade_key_as_in_core() {
        // Regression: Tiger Guard was refused without the former opt-in `cascade` key.
        let config = parse(serde_json::json!({"tiger_guard": {}})).unwrap();
        config.validate().unwrap();
        let config = parse(serde_json::json!({"tiger_guard": {"threshold": 0.6}})).unwrap();
        config.validate().unwrap();
        assert_eq!(config.core.tiger_guard.unwrap().threshold, Some(0.6));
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
    fn cache_entry_ttl_reads_milliseconds_and_the_deprecated_seconds() {
        let ttl = |cache: serde_json::Value| {
            parse(serde_json::json!({ "cache": cache }))
                .unwrap()
                .cache
                .entry_ttl
        };
        assert_eq!(
            ttl(serde_json::json!({"entry_ttl_ms": 1_500})),
            Duration::from_millis(1_500)
        );
        assert_eq!(
            ttl(serde_json::json!({"entry_ttl_seconds": 60})),
            Duration::from_secs(60)
        );
        assert_eq!(
            ttl(serde_json::json!({})),
            ExactCacheConfig::default().entry_ttl
        );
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
            serde_json::json!({"cache": {"entry_ttl_ms": 0}}),
            serde_json::json!({"cache": {"entry_ttl_seconds": 0}}),
            serde_json::json!({"cache": {"entry_ttl_ms": 1, "entry_ttl_seconds": 1}}),
            serde_json::json!({"cache": {"encryption_key_hex": "zz".repeat(32)}}),
            serde_json::json!({"cache": {"storage_location": "/c",
                "encryption_key_hex_file": "/nonexistent/ark-cache-key"}}),
            serde_json::json!({"l3_precision": "int8"}),
            serde_json::json!({"l3_ttl_secs": "300"}),
            serde_json::json!({"triton": {"lion": {}}}),
            serde_json::json!({"wolf": {"triton": {"host": "t"}}}),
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
                serde_json::json!({"wolf": {"execution": {"window_tokens": 256, "overlap_tokens": 254}}}),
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
            (serde_json::json!({"l3_ttl_secs": -2}), "l3_ttl_secs"),
            (serde_json::json!({"l3_threads": 0}), "l3_threads"),
            (serde_json::json!({"queue_workers": 0}), "queue_workers"),
        ] {
            let error = parse(json.clone()).unwrap().validate().unwrap_err();
            assert!(error.contains(message), "{json}: {error}");
        }
    }

    #[test]
    fn the_l3_model_keys_read_and_write_back() {
        let config = parse(serde_json::json!({
            "l3_ttl_secs": -1,
            "l3_precision": "FP16",
            "l3_threads": 4,
            "triton": {
                "mglinerx": {"url": "http://mglinerx.test:8000", "timeout_ms": 900},
                "unified": {"url": "http://unified.test:8000", "timeout_ms": 500},
            },
            "wolf": {"triton": {"url": "http://wolf.test"}},
        }))
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.l3_ttl_secs, Some(-1));
        assert_eq!(config.l3_precision, Some(L3Precision::Fp16));
        assert_eq!(config.l3_threads, Some(4));
        assert_eq!(
            config.triton.unified,
            TritonConfig {
                url: Some("http://unified.test:8000".into()),
                timeout_ms: Some(500),
            }
        );
        assert_eq!(
            config.triton.mglinerx.url.as_deref(),
            Some("http://mglinerx.test:8000")
        );
        assert_eq!(
            config.core.wolf.as_ref().unwrap().triton.url.as_deref(),
            Some("http://wolf.test")
        );
        let written = serde_json::to_value(&config).unwrap();
        assert_eq!(written["l3_precision"], "fp16");
        assert_eq!(written["triton"]["unified"]["timeout_ms"], 500);
        assert_eq!(written["triton"]["mglinerx"]["timeout_ms"], 900);
        assert_eq!(written["wolf"]["triton"]["url"], "http://wolf.test");
        let read_back = parse(written).unwrap();
        assert_eq!(read_back.l3_ttl_secs, config.l3_ttl_secs);
        assert_eq!(read_back.l3_precision, config.l3_precision);
        assert_eq!(read_back.l3_threads, config.l3_threads);
        assert_eq!(read_back.triton, config.triton);
        assert_eq!(read_back.core.wolf, config.core.wolf);
        // Unset keys stay unset, so each reads its variable.
        let unset = parse(serde_json::json!({})).unwrap();
        assert_eq!(unset.l3_ttl_secs, None);
        assert_eq!(unset.l3_precision, None);
        assert_eq!(unset.triton, L3TritonConfig::default());
        assert_eq!(
            serde_json::to_value(GatewayConfig::default().core.wolf.unwrap_or_default())
                .unwrap()
                .get("triton"),
            None
        );
    }

    #[test]
    fn the_cache_key_reads_from_a_file_and_is_never_written() {
        let path = std::env::temp_dir().join(format!("ark-cache-key-{}", std::process::id()));
        std::fs::write(&path, format!("{}\n", "ab".repeat(32))).unwrap();
        let config = parse(serde_json::json!({"cache": {
            "storage_location": "/c",
            "encryption_key_hex_file": path,
        }}))
        .unwrap();
        let persistent = config.cache.persistent.as_ref().unwrap();
        assert!(persistent.encryption.is_some());
        let written = serde_json::to_value(&config).unwrap();
        assert_eq!(written["cache"]["encryption_key_hex"], "<redacted>");
        assert!(written["cache"].get("encryption_key_hex_file").is_none());
        let error = parse(serde_json::json!({"cache": {
            "storage_location": "/c",
            "encryption_key_hex": "ab".repeat(32),
            "encryption_key_hex_file": path,
        }}))
        .unwrap_err();
        assert!(
            error.contains("set cache.encryption_key_hex or cache.encryption_key_hex_file"),
            "{error}"
        );
        let error =
            parse(serde_json::json!({"cache": {"encryption_key_hex_file": path}})).unwrap_err();
        assert!(error.contains("set cache.storage_location"), "{error}");
        std::fs::remove_file(path).unwrap();
    }
}
