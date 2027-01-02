use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use patronus_ark::extensions::lock::{lock_path, Lock};
use patronus_ark::extensions::package;
use patronus_ark::{check_l3_categories, GatewayConfig, ScanCeiling};

use patronus_ark_core::{
    cascade::{ScanGateMatrix, SecurityLevel},
    SecurityCategory,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    server: RawServer,
    auth: RawAuth,
    /// The gateway config: Ark Core's keys plus Ark's (see
    /// `patronus_ark::GatewayConfig`); `categories` and `max_level` are
    /// required; unset keys take the Rust defaults. The
    /// decision cache is the pipeline's `cache` key.
    pipeline: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    bind: String,
    #[serde(default = "default_max_upload_mb")]
    max_upload_mb: usize,
}

fn default_max_upload_mb() -> usize {
    25
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuth {
    keys: Vec<RawApiKey>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApiKey {
    name: String,
    /// SHA-256 hex digest of the raw bearer token, bare or with a `sha256:` prefix
    /// ([`ark_distributed_protocol::parse_key_hash`]). Exactly one of `key_hash` and `key_env`.
    #[serde(default)]
    key_hash: Option<String>,
    /// The environment variable that holds the raw bearer token (an `--env-file` of the
    /// container); the worker keeps only its digest.
    #[serde(default)]
    key_env: Option<String>,
    /// The categories this key may request; `None` permits every pipeline category.
    #[serde(default)]
    allowed_categories: Option<Vec<SecurityCategory>>,
    /// Deprecated name of `allowed_categories`.
    #[serde(default)]
    categories: Option<Vec<SecurityCategory>>,
    #[serde(default)]
    default_categories: Option<Vec<SecurityCategory>>,
    /// Per-key override of the pipeline gates: Core's gate keys, laid over the
    /// pipeline's (see [`overlay_gates`]).
    #[serde(default)]
    gates: Option<serde_json::Map<String, serde_json::Value>>,
    /// The deepest layer this key's requests may run; see [`ApiKeyConfig::ceiling`].
    #[serde(default)]
    max_level: Option<SecurityLevel>,
    /// The categories whose L3 this key's requests may run; see
    /// [`ApiKeyConfig::ceiling`].
    #[serde(default)]
    l3_categories: Option<Vec<SecurityCategory>>,
    /// May call `POST /admin/reload`.
    #[serde(default)]
    admin: bool,
}

#[derive(Debug, Clone)]
pub struct ApiKeyConfig {
    pub name: String,
    /// Lowercase hex-encoded SHA-256 digest of the raw bearer token, without a `sha256:` prefix.
    pub key_hash: String,
    /// `None` means all pipeline categories are permitted for this key.
    pub allowed_categories: Option<Vec<SecurityCategory>>,
    /// Categories used when the caller omits request-local configuration.
    pub default_categories: Option<Vec<SecurityCategory>>,
    /// The pipeline gates with this key's override laid over them; `None`
    /// when the key sets no `gates`.
    pub gates: Option<ScanGateMatrix>,
    /// The key's own `gates` keys as written (empty when it sets none): what
    /// they turn off, a request's gates cannot turn on
    /// ([`patronus_ark_core::cascade::limit_gate_keys`]).
    pub gate_ceiling: serde_json::Map<String, serde_json::Value>,
    /// The key's `max_level` and `l3_categories`, built once: they only
    /// lower the pipeline's, and a request's gates never lift them.
    pub ceiling: ScanCeiling,
    /// May call `POST /admin/reload` (the `admin` key, default `false`).
    pub admin: bool,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub max_upload_bytes: usize,
    pub keys: Vec<ApiKeyConfig>,
    /// The `pipeline` section: the gateway's config. Its gate keys apply
    /// when the authenticated key has no gate override.
    pub gateway: GatewayConfig,
}

impl Config {
    /// Effective gate matrix for a given key: its own override, else the
    /// pipeline's gates.
    pub fn gates_for(&self, key: &ApiKeyConfig) -> ScanGateMatrix {
        key.gates
            .clone()
            .unwrap_or_else(|| self.gateway.core.gates.clone())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file {path} as YAML: {source}")]
    ParseYaml {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("failed to parse config file {path}: {source}")]
    ParseStructure {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        // Route through `serde_json::Value` rather than deserializing
        // `RawConfig` straight out of `serde_yaml`: serde_yaml 0.9 has a
        // known bug deserializing recursive enums nested inside sequences
        // (exactly the shape of `conditional: [{ when: { any: [...] } }]`),
        // failing with a misleading "expected a YAML tag" error. Its `Value`
        // type doesn't hit that path, and converting through JSON's
        // `Deserializer` for the typed structs sidesteps it entirely.
        let yaml_value: serde_yaml::Value =
            serde_yaml::from_str(&raw).map_err(|source| ConfigError::ParseYaml {
                path: path.to_path_buf(),
                source,
            })?;
        let json_value =
            serde_json::to_value(yaml_value).map_err(|source| ConfigError::ParseStructure {
                path: path.to_path_buf(),
                source,
            })?;
        let raw: RawConfig =
            serde_json::from_value(json_value).map_err(|source| ConfigError::ParseStructure {
                path: path.to_path_buf(),
                source,
            })?;
        raw.into_config()
    }

    /// Run the extension revisions that the lock in the model cache pins (what `ark-api
    /// extensions update` installed; see `patronus_ark::extensions::lock`), unless the
    /// config has moved since or the pinned files are gone (a container created anew from its
    /// image); the lock, if there is one.
    pub fn apply_extension_lock(&mut self) -> Result<Option<Lock>, ConfigError> {
        if self.gateway.extensions.is_empty() {
            return Ok(None);
        }
        let root =
            patronus_ark_core::warmup::model_cache_root(self.gateway.core.cache_root.as_deref())
                .map_err(|error| ConfigError::Invalid(error.to_string()))?;
        let Some(lock) = Lock::read(&lock_path(&root)).map_err(ConfigError::Invalid)? else {
            return Ok(None);
        };
        let configured = self.gateway.extensions.clone();
        for repo in lock.apply(&mut self.gateway.extensions) {
            tracing::warn!(
                repo,
                "the config names another revision than when the extension lock was written: the config's runs"
            );
        }
        for (running, configured) in self.gateway.extensions.iter_mut().zip(configured) {
            let present = package::cache_dir(running, &root)
                .join(package::SUMS_FILE)
                .exists();
            if running.revision != configured.revision && !present {
                tracing::warn!(
                    repo = running.repo,
                    pinned = running.revision,
                    "the pinned extension revision is not here (a new container?): the config's runs"
                );
                *running = configured;
            }
        }
        Ok(Some(lock))
    }
}

/// The SHA-256 hex digest of key `name`: its `key_hash`, or the digest of the token in the
/// environment variable `key_env`.
fn key_digest(
    name: &str,
    key_hash: Option<&str>,
    key_env: Option<&str>,
) -> Result<String, ConfigError> {
    match (key_hash, key_env) {
        (Some(key_hash), None) => {
            ark_distributed_protocol::parse_key_hash(key_hash).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "auth.keys[{name}].key_hash must be a 64-char hex sha256 digest"
                ))
            })
        }
        (None, Some(variable)) => match std::env::var(variable) {
            Ok(token) if !token.trim().is_empty() => {
                Ok(format!("{:x}", Sha256::digest(token.trim().as_bytes())))
            }
            _ => Err(ConfigError::Invalid(format!(
                "auth.keys[{name}].key_env: the environment variable {variable} holds no key"
            ))),
        },
        _ => Err(ConfigError::Invalid(format!(
            "auth.keys[{name}] needs exactly one of key_hash and key_env"
        ))),
    }
}

/// The most queue workers and L3 threads a worker runs when they are unset.
const MAX_DEFAULT_WORKER_THREADS: usize = 16;

/// A worker's queue workers (L1 and L2) and L3 threads when `queue_workers` or `l3_threads` is
/// unset: one per CPU core the process may use (a container's CPU limit counts), at most
/// [`MAX_DEFAULT_WORKER_THREADS`].
fn default_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_DEFAULT_WORKER_THREADS)
}

/// ONNX Runtime threads per session when `onnx_runtime.intra_threads` is unset: two, so a worker
/// runs a Wolf session for every two cores and each window computes on two threads. Measured on
/// 8 vCPU against one and four threads, it is the only count that keeps single texts as fast as
/// before and serves the most requests under load (see research/architecture/ark-api-cpu-threads.md).
const DEFAULT_INTRA_THREADS: usize = 2;

/// A key's `gates` laid over the pipeline's gate keys, field by field
/// ([`patronus_ark::overlay_keys`]): a key that sets `l2` keeps the pipeline's
/// `rules`. Maps (`rules`, `models`, `l3_policy`, `cascade`) merge per entry;
/// other values, `conditional` included, replace the pipeline's. Only Core's
/// gate keys are accepted.
pub fn overlay_gates(
    pipeline: &serde_json::Map<String, serde_json::Value>,
    gates: serde_json::Map<String, serde_json::Value>,
) -> Result<ScanGateMatrix, serde_json::Error> {
    let gates = serde_json::Value::Object(gates);
    ScanGateMatrix::deserialize(&gates)?;
    let mut merged = serde_json::Value::Object(pipeline.clone());
    patronus_ark::overlay_keys(&mut merged, gates);
    Ok(serde_json::from_value::<GatewayConfig>(merged)?.core.gates)
}

impl RawConfig {
    fn into_config(self) -> Result<Config, ConfigError> {
        let pipeline = self.pipeline;
        for required in ["categories", "max_level"] {
            if !pipeline.contains_key(required) {
                return Err(ConfigError::Invalid(format!(
                    "pipeline.{required} is required"
                )));
            }
        }
        let mut gateway: GatewayConfig = serde_json::from_value(pipeline.clone().into())
            .map_err(|error| ConfigError::Invalid(format!("pipeline: {error}")))?;
        // One queue worker (L1 and L2) and one L3 thread per CPU core unless set: a worker owns
        // its container, and the gateway sends it as many submissions at once as it reports.
        if !pipeline.contains_key("queue_workers") {
            gateway.queue_workers = default_worker_threads();
        }
        gateway
            .l3_threads
            .get_or_insert_with(default_worker_threads);
        // Two ONNX Runtime threads per session unless `onnx_runtime.intra_threads` is set, and the
        // memory of long texts is kept unless `onnx_runtime.release_idle_memory` is: a worker owns
        // its memory, and the first requests after a pause would pay for new sessions.
        let onnx_set = |key| {
            let options = pipeline.get("onnx_runtime");
            options.and_then(|options| options.get(key)).is_some()
        };
        if !onnx_set("intra_threads") {
            gateway.core.onnx_runtime.intra_threads = Some(DEFAULT_INTRA_THREADS);
        }
        if !onnx_set("release_idle_memory") {
            gateway.core.onnx_runtime.release_idle_memory = false;
        }
        // Every L3 model (Wolf, Tiger Guard, mGLiNERx) scans the windows of one document side by
        // side on the places of the worker's L3 pool unless its `execution.parallel_windows` is
        // set: the worker's cores serve one long document as well as many. The library keeps
        // one session per document. Wolf runs by default, so its config is filled in.
        gateway.core.wolf.get_or_insert_with(Default::default);
        for (model, pool) in gateway.core.l3_pools_mut() {
            let set = pipeline
                .get(model)
                .and_then(|config| config.get("execution"))
                .and_then(|execution| execution.get("parallel_windows"))
                .is_some();
            if !set {
                pool.parallel_windows = true;
            }
        }
        gateway
            .validate()
            .map_err(|error| ConfigError::Invalid(format!("pipeline: {error}")))?;
        let bind = self
            .server
            .bind
            .parse::<SocketAddr>()
            .map_err(|err| ConfigError::Invalid(format!("server.bind: {err}")))?;

        if self.auth.keys.is_empty() {
            return Err(ConfigError::Invalid(
                "auth.keys must contain at least one entry".to_string(),
            ));
        }
        // A key category without L3 in the pipeline would switch L3 off for this key
        // without a word: refused at start.
        let l3_ceiling = gateway.l3_ceiling();
        let mut keys = Vec::with_capacity(self.auth.keys.len());
        for key in self.auth.keys {
            let key_hash = key_digest(&key.name, key.key_hash.as_deref(), key.key_env.as_deref())?;
            let gate_ceiling = key.gates.clone().unwrap_or_default();
            let gates = key
                .gates
                .map(|gates| overlay_gates(&pipeline, gates))
                .transpose()
                .map_err(|error| {
                    ConfigError::Invalid(format!("auth.keys[{}].gates: {error}", key.name))
                })?;
            if let Some(l3_categories) = &key.l3_categories {
                check_l3_categories(l3_categories, l3_ceiling, "the pipeline's l3_categories")
                    .map_err(|error| {
                        ConfigError::Invalid(format!(
                            "auth.keys[{}].l3_categories: {error}",
                            key.name
                        ))
                    })?;
            }
            let allowed_categories = ark_distributed_protocol::renamed_key(
                key.allowed_categories,
                key.categories,
                "auth.keys[].allowed_categories",
                "auth.keys[].categories",
            )
            .map_err(|error| ConfigError::Invalid(format!("auth.keys[{}]: {error}", key.name)))?;
            keys.push(ApiKeyConfig {
                name: key.name,
                key_hash,
                allowed_categories,
                default_categories: key.default_categories,
                gates,
                gate_ceiling,
                ceiling: ScanCeiling {
                    max_level: key.max_level,
                    l3_categories: key.l3_categories.into(),
                },
                admin: key.admin,
            });
        }

        let categories = &gateway.core.categories;
        for key in &keys {
            if let Some(defaults) = &key.default_categories {
                for category in defaults {
                    if !categories.contains(category)
                        || key
                            .allowed_categories
                            .as_ref()
                            .is_some_and(|allowed| !allowed.contains(category))
                    {
                        return Err(ConfigError::Invalid(format!(
                            "auth.keys[{}].default_categories contains unavailable category '{}'",
                            key.name,
                            category.as_str()
                        )));
                    }
                }
            }
        }
        Ok(Config {
            bind,
            max_upload_bytes: self.server.max_upload_mb.saturating_mul(1024 * 1024),
            keys,
            gateway,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use patronus_ark::{GatewayConfig, SecurityGateway};

    use patronus_ark_core::{
        cascade::SecurityLevel, detectors::dlp::dlp::DLP_PATTERNS, SecurityCategory,
    };

    use patronus_ark_core::cascade::ScanGateMatrix;

    use super::{Config, RawConfig};

    #[test]
    fn a_key_comes_from_its_hash_or_from_the_environment_but_not_both() {
        use sha2::{Digest, Sha256};

        let variable = format!("ARK_API_TEST_KEY_{}", std::process::id());
        std::env::set_var(&variable, " token-of-the-customer\n");
        let with = |key: serde_json::Value| {
            let mut value = startup_config();
            value["auth"]["keys"] = serde_json::json!([key]);
            load(value)
        };
        let from_env = with(serde_json::json!({"name": "c", "key_env": variable})).unwrap();
        assert_eq!(
            from_env.keys[0].key_hash,
            format!("{:x}", Sha256::digest(b"token-of-the-customer"))
        );
        let hash = "a".repeat(64);
        let from_hash = with(serde_json::json!({"name": "c", "key_hash": hash})).unwrap();
        assert_eq!(from_hash.keys[0].key_hash, hash);

        let both = with(serde_json::json!({"name": "c", "key_hash": hash, "key_env": variable}));
        assert!(both.unwrap_err().contains("exactly one"));
        assert!(with(serde_json::json!({"name": "c"}))
            .unwrap_err()
            .contains("exactly one"));
        let unset = with(serde_json::json!({"name": "c", "key_env": "ARK_API_TEST_KEY_UNSET"}));
        assert!(unset.unwrap_err().contains("holds no key"));
        std::env::remove_var(&variable);
    }

    fn startup_config() -> serde_json::Value {
        serde_json::json!({
            "server": {"bind": "127.0.0.1:0"},
            "auth": {"keys": [{"name": "fixture", "key_hash": "0".repeat(64)}]},
            "pipeline": {"categories": ["pii"], "max_level": "L1"}
        })
    }

    fn load(value: serde_json::Value) -> Result<Config, String> {
        serde_json::from_value::<RawConfig>(value)
            .map_err(|error| error.to_string())?
            .into_config()
            .map_err(|error| error.to_string())
    }

    #[test]
    fn a_pinned_revision_runs_only_while_its_files_are_here_and_the_config_has_not_moved() {
        use patronus_ark::extensions::lock::{lock_path, Lock};
        use patronus_ark::extensions::{package, ExtensionConfig};
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!(
            "ark_api_lock_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let licence = dir.join("licence/licence.json");
        std::fs::create_dir_all(licence.parent().unwrap()).unwrap();
        let mut value = startup_config();
        value["pipeline"]["cache_root"] = dir.join("models").to_string_lossy().into();
        value["pipeline"]["licence_file"] = licence.to_string_lossy().into();
        value["pipeline"]["extensions"] = serde_json::json!([{"repo": "o/a", "revision": "r1"}, {"repo": "o/b", "revision": "s1"}]);
        let configured = |config: &Config| -> Vec<String> {
            config
                .gateway
                .extensions
                .iter()
                .map(|extension| extension.revision.clone())
                .collect()
        };

        let mut config = load(value.clone()).unwrap();
        assert_eq!(config.apply_extension_lock().unwrap(), None);
        assert_eq!(configured(&config), ["r1", "s1"]);

        let file = config.gateway.extensions.clone();
        let targets = BTreeMap::from([
            ("o/a".to_string(), "r2".to_string()),
            ("o/b".to_string(), "s2".to_string()),
        ]);
        Lock::moved(&file, &file, &targets)
            .unwrap()
            .write(&lock_path(&dir.join("models")))
            .unwrap();
        // Only o/a's pinned files are here: o/b runs what the config names.
        let pinned = ExtensionConfig {
            revision: "r2".into(),
            ..file[0].clone()
        };
        let pinned_dir = package::cache_dir(&pinned, &dir.join("models"));
        std::fs::create_dir_all(&pinned_dir).unwrap();
        std::fs::write(pinned_dir.join(package::SUMS_FILE), "").unwrap();
        let mut config = load(value.clone()).unwrap();
        assert!(config.apply_extension_lock().unwrap().is_some());
        assert_eq!(configured(&config), ["r2", "s1"]);

        // A config that moved o/a (a new image) runs its own revision.
        value["pipeline"]["extensions"][0]["revision"] = "r3".into();
        let mut config = load(value).unwrap();
        config.apply_extension_lock().unwrap();
        assert_eq!(configured(&config), ["r3", "s1"]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pipeline_cache_is_the_one_cache_location_and_keeps_encryption_ttl_and_limits() {
        let mut value = startup_config();
        value["pipeline"]["cache"] = serde_json::json!({
            "storage_location": "/var/cache/ark/decisions.redb",
            "encryption_key_hex": "ab".repeat(32),
            "entry_ttl_ms": 60_000,
            "memory_max_entries": 7,
            "memory_max_bytes": 4096,
        });
        let cache = load(value.clone()).unwrap().gateway.cache;
        let persistent = cache
            .persistent
            .expect("storage_location enables the persistent cache");
        assert_eq!(
            persistent.storage_location,
            Path::new("/var/cache/ark/decisions.redb")
        );
        assert!(
            persistent.encryption.is_some(),
            "the encryption key is kept"
        );
        assert_eq!(cache.entry_ttl, std::time::Duration::from_secs(60));
        assert_eq!(
            (cache.memory.max_entries, cache.memory.max_bytes),
            (7, 4096)
        );
        // The former top-level `cache.dir` is refused, not silently ignored.
        value["cache"] = serde_json::json!({"dir": "/var/cache/ark"});
        assert!(load(value).unwrap_err().contains("unknown field `cache`"));
    }

    #[test]
    fn the_removed_l3_policy_enabled_key_fails_at_start_naming_the_l3_switch() {
        let mut value = startup_config();
        value["pipeline"]["l3_policy"] = serde_json::json!({"enabled": false});
        let error = load(value).unwrap_err();
        assert!(
            error.contains("`l3_policy.enabled` was removed") && error.contains("`l3` switch"),
            "{error}"
        );
    }

    #[test]
    fn an_encryption_key_without_a_cache_location_is_refused() {
        let mut value = startup_config();
        value["pipeline"]["cache"] = serde_json::json!({"encryption_key_hex": "ab".repeat(32)});
        assert!(load(value)
            .unwrap_err()
            .contains("set cache.storage_location"));
    }

    #[test]
    fn unknown_keys_under_server_auth_and_api_keys_are_refused() {
        // A typo such as `max_levl` used to be dropped, which lifted the key's ceiling.
        for (section, typo) in [
            ("/server", "max_upload"),
            ("/auth", "key"),
            ("/auth/keys/0", "max_levl"),
            ("/auth/keys/0", "l3_categorie"),
        ] {
            let mut value = startup_config();
            value
                .pointer_mut(section)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(typo.into(), serde_json::json!("L1"));
            let error = load(value).unwrap_err();
            assert!(
                error.contains(&format!("unknown field `{typo}`")),
                "{section}: {error}"
            );
        }
    }

    /// A key's categories are `allowed_categories`; the deprecated name `categories` still
    /// reads, and a key that sets both is refused.
    #[test]
    fn key_allowed_categories_take_the_deprecated_name_categories() {
        let allowed = |names: serde_json::Value| {
            let mut value = startup_config();
            value["auth"]["keys"][0]
                .as_object_mut()
                .unwrap()
                .extend(names.as_object().unwrap().clone());
            load(value).map(|config| config.keys[0].allowed_categories.clone())
        };
        let pii = Some(vec![SecurityCategory::Pii]);
        assert_eq!(
            allowed(serde_json::json!({"allowed_categories": ["pii"]})),
            Ok(pii.clone())
        );
        assert_eq!(allowed(serde_json::json!({"categories": ["pii"]})), Ok(pii));
        assert_eq!(allowed(serde_json::json!({})), Ok(None));
        let error =
            allowed(serde_json::json!({"allowed_categories": ["pii"], "categories": ["pii"]}))
                .unwrap_err();
        assert!(error.contains("not both"), "{error}");
    }

    #[test]
    fn pipeline_categories_and_level_accept_their_from_str_names() {
        let mut value = startup_config();
        value["pipeline"] =
            serde_json::json!({"categories": ["PII", "dynamic_pii"], "max_level": "l2"});
        let config = load(value).unwrap();
        assert_eq!(
            config.gateway.core.categories,
            [SecurityCategory::Pii, SecurityCategory::DynamicPii]
        );
        assert_eq!(config.gateway.core.max_level, SecurityLevel::L2);
        for (key, invalid) in [
            ("categories", serde_json::json!(["nope"])),
            ("categories", serde_json::json!([])),
            ("model_dir", serde_json::json!("/models")),
        ] {
            let mut value = startup_config();
            value["pipeline"][key] = invalid;
            assert!(load(value).is_err(), "{key}");
        }
        for required in ["categories", "max_level"] {
            let mut value = startup_config();
            value["pipeline"].as_object_mut().unwrap().remove(required);
            assert!(load(value).unwrap_err().contains(required));
        }
    }

    #[test]
    fn gates_keep_flat_native_keys_and_reject_unknown_keys() {
        let gates: ScanGateMatrix = serde_yaml::from_str(
            "rules: {pii_email: false}\nmodels: {'native:pii': false}\nl2: false\n",
        )
        .unwrap();
        assert!(!gates.allows_rule("pii_email"));
        assert!(!gates.allows_model("native:pii"));
        assert_eq!(gates.l2, Some(false));
        assert!(serde_yaml::from_str::<ScanGateMatrix>("rule: {pii_email: false}").is_err());
        // The pipeline's gate keys sit at its top level, like Core's.
        let mut value = startup_config();
        value["pipeline"]["rules"] = serde_json::json!({"pii_email": false});
        let config = load(value).unwrap();
        assert!(!config.gateway.core.gates.allows_rule("pii_email"));
    }

    #[test]
    fn key_gates_override_only_the_pipeline_gate_keys_they_set() {
        let mut value = startup_config();
        value["pipeline"]["l2"] = serde_json::json!(false);
        value["pipeline"]["pii_mode"] = serde_json::json!("balanced");
        value["pipeline"]["rules"] = serde_json::json!({"pii_email": false, "pii_ssn": false});
        value["auth"]["keys"] = serde_json::json!([
            {"name": "plain", "key_hash": "0".repeat(64)},
            {"name": "tenant", "key_hash": "1".repeat(64), "gates": {
                "l3": false,
                "rules": {"pii_ssn": true, "dlp_openai_key": false}
            }}
        ]);
        let config = load(value).unwrap();
        assert!(config.keys[0].gates.is_none());
        let pipeline = config.gates_for(&config.keys[0]);
        assert_eq!((pipeline.l2, pipeline.l3), (Some(false), None));
        let tenant = config.gates_for(&config.keys[1]);
        assert_eq!((tenant.l2, tenant.l3), (Some(false), Some(false)));
        assert_ne!(pipeline.pii_mode, Default::default());
        assert_eq!(tenant.pii_mode, pipeline.pii_mode);
        assert!(!tenant.allows_rule("pii_email"));
        assert!(tenant.allows_rule("pii_ssn"));
        assert!(!tenant.allows_rule("dlp_openai_key"));
        assert!(pipeline.allows_rule("dlp_openai_key"));
    }

    #[test]
    fn key_gates_accept_only_core_gate_keys() {
        for gates in [
            serde_json::json!({"categories": ["pii"]}),
            serde_json::json!({"l2": "sometimes"}),
        ] {
            let mut value = startup_config();
            value["auth"]["keys"][0]["gates"] = gates;
            let error = load(value).unwrap_err();
            assert!(error.contains("auth.keys[fixture].gates"), "{error}");
        }
    }

    #[test]
    fn queue_workers_default_to_one_per_core_and_reach_the_gateway() {
        let config = load(startup_config()).unwrap();
        assert_eq!(
            config.gateway.queue_workers,
            super::default_worker_threads()
        );
        let mut value = startup_config();
        value["pipeline"]["queue_workers"] = serde_json::json!(3);
        let config = load(value).unwrap();
        let gateway = SecurityGateway::new(config.gateway).unwrap();
        assert_eq!(gateway.queue_worker_count(), 3);
        let mut value = startup_config();
        value["pipeline"]["queue_workers"] = serde_json::json!(0);
        assert!(load(value).unwrap_err().contains("queue_workers"));
    }

    #[test]
    fn a_worker_runs_one_l3_thread_per_core_unless_l3_threads_is_set() {
        let config = load(startup_config()).unwrap();
        assert_eq!(
            config.gateway.l3_threads,
            Some(super::default_worker_threads())
        );
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        assert_eq!(
            super::default_worker_threads(),
            cores.min(super::MAX_DEFAULT_WORKER_THREADS)
        );
        let mut value = startup_config();
        value["pipeline"]["l3_threads"] = serde_json::json!(3);
        let gateway = SecurityGateway::new(load(value).unwrap().gateway).unwrap();
        assert_eq!(gateway.l3_threads(), 3);
    }

    /// Every L3 model's windows run side by side in a worker unless its own
    /// `execution.parallel_windows` is set, all in one place and the same way.
    #[test]
    fn a_worker_runs_the_windows_of_one_document_in_parallel_unless_set() {
        let parallel = |value: serde_json::Value| {
            let mut config = load(value).unwrap().gateway.core;
            config
                .l3_pools_mut()
                .into_iter()
                .map(|(model, pool)| (model, pool.parallel_windows))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            parallel(startup_config()),
            [("wolf", true), ("dynamic_pii", true)]
        );
        let mut value = startup_config();
        value["pipeline"]["tiger_guard"] = serde_json::json!({});
        assert_eq!(
            parallel(value),
            [("wolf", true), ("tiger_guard", true), ("dynamic_pii", true)]
        );
        let mut value = startup_config();
        for model in ["wolf", "tiger_guard", "dynamic_pii"] {
            value["pipeline"][model] =
                serde_json::json!({"execution": {"parallel_windows": false}});
        }
        assert_eq!(
            parallel(value),
            [
                ("wolf", false),
                ("tiger_guard", false),
                ("dynamic_pii", false)
            ]
        );
    }

    #[test]
    fn unset_l3_strategy_is_the_rust_default_dedicated() {
        let config = load(startup_config()).unwrap();
        assert_eq!(
            config.gateway.l3_strategy,
            patronus_ark::L3Strategy::Dedicated
        );
        // Unset Wolf keys take the defaults, but for the worker's parallel windows.
        let wolf = config.gateway.core.wolf.unwrap();
        assert!(wolf.execution.pool.parallel_windows);
        assert_eq!(
            patronus_ark_core::wolf::WolfConfig {
                execution: patronus_ark_core::L3WindowOptions::default(),
                ..wolf
            },
            patronus_ark_core::wolf::WolfConfig::default()
        );
    }

    #[test]
    fn startup_wolf_settings_reach_the_real_gateway_before_warmup() {
        let mut value = startup_config();
        value["pipeline"]["l3_strategy"] = serde_json::json!("dedicated");
        value["pipeline"]["wolf"] = serde_json::json!({
            "model": "edge",
            "precision": "mixed_x86",
            "execution": {"window_tokens": 32, "overlap_tokens": 4, "batch_size": 2}
        });
        let config = load(value).unwrap();
        let gateway = SecurityGateway::new(config.gateway.clone()).unwrap();
        assert_eq!(gateway.l3_strategy(), patronus_ark::L3Strategy::Dedicated);
        let execution = gateway.distributed_execution();
        let wolf = execution.wolf();
        assert_eq!(
            wolf.execution,
            config.gateway.core.wolf.as_ref().unwrap().execution
        );
        assert_eq!(wolf.model, patronus_ark_core::wolf::WolfModel::Edge);
        assert_eq!(
            wolf.precision,
            patronus_ark_core::wolf::WolfPrecision::MixedX86
        );
    }

    #[test]
    fn startup_wolf_selection_rejects_unknown_models_and_precisions() {
        for wolf in [
            serde_json::json!({"model": "large"}),
            serde_json::json!({"precision": "int4"}),
            serde_json::json!({"model": "small", "quant": "x86"}),
        ] {
            let mut value = startup_config();
            value["pipeline"]["wolf"] = wolf;
            assert!(load(value).is_err());
        }
    }

    #[test]
    fn shell_command_policies_load_at_startup_and_reach_the_gateway() {
        let dir = std::env::temp_dir().join(format!("ark_api_shell_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("kubectl.cedar"),
            r#"@id("user.no_kubectl_delete") @decision("block")
forbid (principal, action == Action::"segment", resource)
when { context.program == "kubectl" && context.verb == "DELETE" };"#,
        )
        .unwrap();
        let mut value = startup_config();
        value["pipeline"]["categories"] = serde_json::json!(["shell_command"]);
        value["pipeline"]["shell"] = serde_json::json!({
            "policy_dirs": [dir],
            "allowlist": {"C2-WEBHOOK-SITE": "ask"}
        });
        let config = load(value.clone()).unwrap();
        let gateway = SecurityGateway::new(config.gateway.clone()).unwrap();
        let shell = gateway.shell_config();
        assert_eq!(shell.policy_dirs, std::slice::from_ref(&dir));
        assert_eq!(shell.allowlist["C2-WEBHOOK-SITE"], "ask");

        value["pipeline"]["shell"]["policy_dirs"] = serde_json::json!([dir.join("missing")]);
        let config = load(value.clone()).unwrap();
        let error = SecurityGateway::new(config.gateway).err().unwrap();
        assert!(error.contains("shell"), "{error}");
        // Inline Cedar policies are Core's `shell.policies`.
        value["pipeline"]["shell"] = serde_json::json!({"policies": ["// inline"]});
        let config = load(value.clone()).unwrap();
        let gateway = SecurityGateway::new(config.gateway).unwrap();
        assert_eq!(gateway.shell_config().policies, ["// inline"]);
        value["pipeline"]["shell"] = serde_json::json!({"policy": []});
        assert!(load(value).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn startup_wolf_settings_validate_profiles_and_strategy_during_config_loading() {
        for execution in [
            serde_json::json!({"batch_size": 0}),
            serde_json::json!({"window_tokens": 2}),
            serde_json::json!({"window_tokens": 256, "overlap_tokens": 254}),
            serde_json::json!({"unknown": 4}),
        ] {
            let mut value = startup_config();
            value["pipeline"]["wolf"] = serde_json::json!({ "execution": execution });
            assert!(load(value).unwrap_err().contains("pipeline"), "{execution}");
        }
        let mut value = startup_config();
        value["pipeline"]["l3_strategy"] = serde_json::json!("unknown");
        assert!(load(value).unwrap_err().contains("pipeline"));
    }

    #[test]
    fn a_worker_runs_two_onnx_threads_per_session_unless_intra_threads_is_set() {
        let options = load(startup_config()).unwrap().gateway.core.onnx_runtime;
        assert_eq!(options.intra_threads, Some(2));
        // The other settings keep the library's defaults.
        assert_eq!(options.inter_threads, Some(1));
        assert_eq!(options.spinning, Some(false));
        let mut value = startup_config();
        value["pipeline"]["onnx_runtime"] = serde_json::json!({"spinning": false});
        let options = load(value).unwrap().gateway.core.onnx_runtime;
        assert_eq!(options.intra_threads, Some(2));
        let mut value = startup_config();
        value["pipeline"]["onnx_runtime"] = serde_json::json!({"intra_threads": 1});
        assert_eq!(
            load(value).unwrap().gateway.core.onnx_runtime.intra_threads,
            Some(1)
        );
    }

    #[test]
    fn a_worker_keeps_idle_memory_unless_told_to_release_it() {
        let released = |onnx_runtime: serde_json::Value| {
            let mut value = startup_config();
            value["pipeline"]["onnx_runtime"] = onnx_runtime;
            let options = load(value).unwrap().gateway.core.onnx_runtime;
            options.release_idle_memory
        };
        assert!(
            !load(startup_config())
                .unwrap()
                .gateway
                .core
                .onnx_runtime
                .release_idle_memory
        );
        assert!(!released(serde_json::json!({"intra_threads": 1})));
        assert!(released(serde_json::json!({"release_idle_memory": true})));
        // The library's default, which the plugins run.
        assert!(patronus_ark_core::OnnxRuntimeOptions::default().release_idle_memory);
    }

    #[test]
    fn onnx_runtime_config_accepts_bounded_threads_and_rejects_zero() {
        let mut value = startup_config();
        value["pipeline"]["onnx_runtime"] =
            serde_json::json!({"intra_threads": 2, "inter_threads": 1, "spinning": false});
        let options = load(value).unwrap().gateway.core.onnx_runtime;
        assert_eq!(options.intra_threads, Some(2));
        assert_eq!(options.inter_threads, Some(1));
        assert_eq!(options.spinning, Some(false));
        let mut value = startup_config();
        value["pipeline"]["onnx_runtime"] = serde_json::json!({"intra_threads": 0});
        assert!(load(value).is_err());
    }

    #[test]
    fn rejects_key_defaults_outside_allowed_categories() {
        let yaml = format!(
            "server: {{bind: '127.0.0.1:0'}}\nauth:\n  keys:\n    - name: limited\n      key_hash: '{}'\n      categories: [injection]\n      default_categories: [dlp]\npipeline:\n  categories: [injection, dlp]\n  max_level: L1\n",
            "0".repeat(64)
        );
        let raw: RawConfig = serde_yaml::from_str(&yaml).unwrap();
        assert!(raw
            .into_config()
            .unwrap_err()
            .to_string()
            .contains("default_categories"));
    }

    /// A key's `max_level` and `l3_categories` become its ceiling.
    #[test]
    fn a_keys_max_level_and_l3_categories_are_its_ceiling() {
        let yaml = format!(
            "server: {{bind: '127.0.0.1:0'}}\nauth:\n  keys:\n    - name: k\n      key_hash: '{}'\n      max_level: l2\n      l3_categories: [injection]\n    - name: open\n      key_hash: '{}'\npipeline:\n  categories: [injection, dlp]\n  max_level: L3\n",
            "0".repeat(64),
            "1".repeat(64)
        );
        let raw: RawConfig = serde_yaml::from_str(&yaml).unwrap();
        let keys = raw.into_config().unwrap().keys;
        assert_eq!(
            keys[0].ceiling,
            patronus_ark::ScanCeiling {
                max_level: Some(SecurityLevel::L2),
                l3_categories: Some(vec![SecurityCategory::Injection]).into(),
            }
        );
        assert_eq!(keys[1].ceiling, patronus_ark::ScanCeiling::default());
    }

    /// Regression: a key's `l3_categories` entry outside the pipeline's was
    /// accepted and silently switched L3 off for that key's requests. It is
    /// refused at start, as a duplicate is.
    #[test]
    fn a_keys_l3_categories_outside_the_pipelines_are_refused_at_start() {
        let config = |pipeline_l3: &str, key_l3: &str| {
            format!(
                "server: {{bind: '127.0.0.1:0'}}\nauth:\n  keys:\n    - name: k\n      key_hash: '{}'\n      l3_categories: {key_l3}\npipeline:\n  categories: [injection, dlp]\n  max_level: L3\n{pipeline_l3}",
                "0".repeat(64)
            )
        };
        let into_config = |yaml: String| {
            serde_yaml::from_str::<RawConfig>(&yaml)
                .unwrap()
                .into_config()
        };
        assert!(into_config(config("  l3_categories: [injection]\n", "[injection]")).is_ok());
        assert!(into_config(config("", "[dlp]")).is_ok());
        for (pipeline_l3, key_l3) in [
            ("  l3_categories: [injection]\n", "[dlp]"),
            ("", "[toxic_language]"),
            ("", "[injection, injection]"),
        ] {
            let error = into_config(config(pipeline_l3, key_l3))
                .unwrap_err()
                .to_string();
            assert!(error.contains("auth.keys[k].l3_categories"), "{error}");
        }
    }

    #[test]
    fn explain_is_explicit_and_disabled_by_default() {
        assert!(!ScanGateMatrix::default().explain);
        let gates: ScanGateMatrix = serde_yaml::from_str("explain: true").unwrap();
        assert!(gates.explain);
        assert!(serde_yaml::from_str::<ScanGateMatrix>("explain: verbose").is_err());
    }

    #[test]
    fn category_modes_are_strict_by_default_and_explicitly_configurable() {
        use patronus_ark_core::native::ScoreMode;
        for category in [
            "pii",
            "dlp",
            "injection",
            "jailbreak",
            "prompt_extraction",
            "tool_poisoning",
            "agent_config_tampering",
            "memory_poisoning",
            "exfiltration",
            "unsafe_action",
            "resource_exhaustion",
            "harmful_content",
            "toxic_language",
        ] {
            let category_id: SecurityCategory = category.parse().unwrap();
            assert_eq!(
                ScanGateMatrix::default().mode(category_id),
                ScoreMode::Strict
            );
            for mode in [ScoreMode::Strict, ScoreMode::Balanced, ScoreMode::Recall] {
                let gates: ScanGateMatrix =
                    serde_yaml::from_str(&format!("{category}_mode: {mode}")).unwrap();
                assert_eq!(gates.mode(category_id), mode, "{category}");
            }
            for invalid in ["fast", "Balanced"] {
                let yaml = format!("{category}_mode: {invalid}");
                assert!(
                    serde_yaml::from_str::<ScanGateMatrix>(&yaml).is_err(),
                    "{yaml}"
                );
            }
        }
        assert!(serde_yaml::from_str::<ScanGateMatrix>("threat_mode: strict").is_err());
    }

    #[test]
    fn rule_gates_parse_from_yaml_and_default_to_enabled() {
        let gates: ScanGateMatrix =
            serde_yaml::from_str("rules:\n  pii_email: false\n  dlp_openai_key: true\n").unwrap();

        assert!(!gates.allows_rule("pii_email"));
        assert!(gates.allows_rule("dlp_openai_key"));
        assert!(gates.allows_rule("ark.injection.override.discard_prior"));
    }

    /// The image from `ark-api/Dockerfile` ships no Husky asset, so an example
    /// listing `tool_call` did not start with it.
    #[test]
    fn example_config_lists_no_tool_call() {
        let config = Config::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.yaml"
        )))
        .unwrap();

        assert!(!config
            .gateway
            .core
            .categories
            .contains(&SecurityCategory::ToolCall));
        for key in &config.keys {
            for categories in [&key.allowed_categories, &key.default_categories] {
                assert!(!categories
                    .iter()
                    .flatten()
                    .any(|category| *category == SecurityCategory::ToolCall));
            }
        }
    }

    #[test]
    fn example_config_defaults_dlp_l1_to_credentials_secrets_and_markings() {
        let config = Config::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config.example.yaml"
        )))
        .unwrap();
        let credential_groups = [
            "API_KEY",
            "CLOUD_KEY",
            "CREDENTIAL",
            "CRYPTO_KEY",
            "PASSWORD_HASH",
            "PAYMENT_KEY",
            "PRIVATE_KEY",
            "SECRET_TOKEN",
        ];
        // M23 default profile: classification markings are the one document class on by default.
        let default_on_groups = ["dlp.document.classification_marking"];

        for pattern in DLP_PATTERNS {
            assert_eq!(
                config.gateway.core.gates.allows_rule(pattern.name),
                credential_groups.contains(&pattern.entity_group)
                    || default_on_groups.contains(&pattern.entity_group),
                "unexpected default DLP gate for {} ({})",
                pattern.name,
                pattern.entity_group
            );
        }

        assert!(config
            .gateway
            .core
            .gates
            .allows_rule("dlp_sensitive_material"));
        assert!(config.gateway.core.gates.allows_rule("dlp_secret_transfer"));
        assert!(!config
            .gateway
            .core
            .gates
            .allows_rule("dlp_mcp_runtime_risk"));
        assert!(!config.gateway.core.gates.allows_rule("dlp_mcp_policy"));
        assert!(!config
            .gateway
            .core
            .gates
            .allows_rule("dlp_destructive_operation"));

        let gateway = SecurityGateway::new(GatewayConfig {
            core: patronus_ark_core::ScannerConfig {
                categories: vec![SecurityCategory::Dlp],
                max_level: SecurityLevel::L1,
                ..config.gateway.core
            },
            ..GatewayConfig::default()
        })
        .unwrap();
        let results = gateway
            .scan_all(
                "password = CorrectHorseBatteryStaple\n\
             SELECT * FROM customer;\n\
             Gehalt 74.500 EUR\n\
             Fallnummer: FALL-2026-4711",
            )
            .native;
        let labels = results
            .iter()
            .flat_map(|result| result.evidence_spans.iter())
            .map(|span| span.label.as_str())
            .collect::<Vec<_>>();

        assert!(labels.contains(&"CREDENTIAL"));
        assert!(!labels.iter().any(|label| label.starts_with("dlp.")));
    }
}
