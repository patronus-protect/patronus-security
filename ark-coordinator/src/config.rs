// SPDX-License-Identifier: AGPL-3.0-only
use ark_distributed_protocol::parse_key_hash;
use patronus_ark_core::{cascade::ScanGateMatrix, SecurityCategory};
use serde::Deserialize;
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorConfig {
    pub server: ServerConfig,
    pub auth: CoordinatorAuthConfig,
    pub gateway: FleetConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    #[serde(default = "default_max_upload_mb")]
    pub max_upload_mb: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorAuthConfig {
    pub keys: Vec<CoordinatorApiKey>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorApiKey {
    /// SHA-256 hex digest of the raw client key, bare or with a `sha256:` prefix, as on a worker
    /// key ([`parse_key_hash`]); [`CoordinatorConfig::load`] stores the lowercase bare digest.
    pub key_hash: String,
    /// The categories this key may request, as on a worker key; `None`
    /// permits every category of `gateway.categories`.
    #[serde(default)]
    pub categories: Option<Vec<SecurityCategory>>,
    /// The categories of a request that names none; `None` falls back to
    /// `categories`, and a key with neither leaves the choice to the workers.
    #[serde(default)]
    pub default_categories: Option<Vec<SecurityCategory>>,
    /// The gates of a request that sets none: the worker's gate keys
    /// (`l1`, `l2`, `l3`, `rules`, `cascade`, …), checked at start and
    /// forwarded to the workers as the request's `gates`.
    #[serde(default)]
    pub gates: Option<serde_json::Map<String, serde_json::Value>>,
}

/// The `gateway` section: the cube fleet behind the coordinator, its Redis
/// queue and the chunking limits.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    /// The categories the cubes serve; a request or key naming another one
    /// is refused, as on a worker.
    pub categories: Vec<SecurityCategory>,
    pub redis_url_file: PathBuf,
    pub cube_token_file: PathBuf,
    pub cubes: Vec<Cube>,
    #[serde(default = "default_redis_prefix")]
    pub redis_prefix: String,
    #[serde(default = "default_retention_secs")]
    pub retention_secs: u64,
    #[serde(default = "default_max_waiting_requests")]
    pub max_waiting_requests: usize,
    #[serde(default = "default_chunk_bytes")]
    pub chunk_bytes: usize,
    #[serde(default = "default_chunks_per_batch")]
    pub chunks_per_batch: usize,
    #[serde(default = "default_parent_deadline_ms")]
    pub parent_deadline_ms: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Cube {
    pub name: String,
    pub url: String,
    #[serde(default = "default_cube_slots")]
    pub max_in_flight: usize,
}

fn default_max_upload_mb() -> usize {
    2
}
fn default_redis_prefix() -> String {
    "ark:coordinator:v1:".into()
}
fn default_retention_secs() -> u64 {
    900
}
fn default_max_waiting_requests() -> usize {
    64
}
fn default_chunk_bytes() -> usize {
    4096
}
fn default_chunks_per_batch() -> usize {
    4
}
fn default_parent_deadline_ms() -> u64 {
    300_000
}
fn default_cube_slots() -> usize {
    3
}

impl CoordinatorConfig {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let mut config: Self = serde_yaml::from_slice(&std::fs::read(path)?)?;
        config.validate()?;
        for key in &mut config.auth.keys {
            if let Some(digest) = parse_key_hash(&key.key_hash) {
                key.key_hash = digest;
            }
        }
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.auth.keys.is_empty()
            || self
                .auth
                .keys
                .iter()
                .any(|key| parse_key_hash(&key.key_hash).is_none())
        {
            return Err("auth.keys must contain SHA-256 hashes");
        }
        if self.gateway.categories.is_empty() {
            return Err("gateway.categories must not be empty");
        }
        for key in &self.auth.keys {
            let configured = |categories: &Option<Vec<SecurityCategory>>| {
                categories.as_ref().is_none_or(|categories| {
                    !categories.is_empty()
                        && categories
                            .iter()
                            .all(|category| self.gateway.categories.contains(category))
                })
            };
            if !configured(&key.categories) || !configured(&key.default_categories) {
                return Err("auth.keys categories must be non-empty and in gateway.categories");
            }
            if let (Some(defaults), Some(allowed)) = (&key.default_categories, &key.categories) {
                if !defaults.iter().all(|category| allowed.contains(category)) {
                    return Err("auth.keys default_categories must be within the key's categories");
                }
            }
            if let Some(gates) = &key.gates {
                serde_json::from_value::<ScanGateMatrix>(serde_json::Value::Object(gates.clone()))
                    .map_err(|_| "auth.keys gates must be valid scan gates")?;
            }
        }
        if self.server.max_upload_mb == 0
            || self.server.max_upload_mb > 1024
            || self.gateway.max_waiting_requests > 1024
            || self.gateway.retention_secs < 900
            || self.gateway.redis_prefix.is_empty()
            || self.gateway.chunk_bytes < 4
            || !(4..=8).contains(&self.gateway.chunks_per_batch)
            || !(1..=MAX_COORDINATOR_PARENT_DEADLINE_MS).contains(&self.gateway.parent_deadline_ms)
        {
            return Err("invalid coordinator limits or Redis retention");
        }
        if self.gateway.cubes.is_empty() {
            return Err("gateway.cubes must not be empty");
        }
        let admitted = self
            .gateway
            .cubes
            .iter()
            .try_fold(self.gateway.max_waiting_requests, |total, cube| {
                total.checked_add(cube.max_in_flight)
            });
        if admitted.is_none_or(|requests| requests > crate::fair_queue::MAX_REQUESTS) {
            return Err("coordinator admission must not exceed FairQueue capacity");
        }
        let buffered_mb = admitted.and_then(|slots| slots.checked_mul(self.server.max_upload_mb));
        if buffered_mb.is_none_or(|mb| mb > 512) {
            return Err("upload limit times admitted requests must not exceed 512 MiB");
        }
        let mut names = HashSet::new();
        let mut urls = HashSet::new();
        for cube in &self.gateway.cubes {
            let url = reqwest::Url::parse(&cube.url).map_err(|_| "invalid Cube URL")?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
                || cube.name.trim().is_empty()
                || !names.insert(cube.name.as_str())
                || !urls.insert(cube.url.trim_end_matches('/'))
                || cube.max_in_flight != 3
            {
                return Err("Cubes need unique HTTP(S) origins and exactly three slots");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coordinator_config_requires_three_slots_per_cube() {
        let yaml = "server: { bind: '127.0.0.1:0' }\nauth: { keys: [{ key_hash: '0000000000000000000000000000000000000000000000000000000000000000' }] }\ngateway:\n  categories: [injection, dlp]\n  redis_url_file: redis.url\n  cube_token_file: cube.token\n  cubes: [{ name: a, url: 'http://cube.example', max_in_flight: 3 }]\n";
        let config: CoordinatorConfig = serde_yaml::from_str(yaml).unwrap();
        config.validate().unwrap();
        assert_eq!(config.server.max_upload_mb, 2);
        assert_eq!(config.gateway.chunk_bytes, 4096);
        assert_eq!(config.gateway.chunks_per_batch, 4);
        assert_eq!(config.gateway.parent_deadline_ms, 300_000);

        let mut invalid = config;
        invalid.gateway.cubes[0].max_in_flight = 2;
        assert!(invalid.validate().is_err());

        let mut excessive: CoordinatorConfig = serde_yaml::from_str(yaml).unwrap();
        excessive.server.max_upload_mb = 8;
        excessive.gateway.max_waiting_requests = 64;
        assert!(excessive.validate().unwrap_err().contains("512 MiB"));

        let mut queue_at_limit: CoordinatorConfig = serde_yaml::from_str(yaml).unwrap();
        queue_at_limit.gateway.max_waiting_requests = crate::fair_queue::MAX_REQUESTS - 3;
        queue_at_limit.validate().unwrap();

        let mut queue_overflow = queue_at_limit;
        queue_overflow.gateway.max_waiting_requests += 1;
        assert!(queue_overflow.validate().unwrap_err().contains("FairQueue"));
    }

    /// Key hashes take the worker's format: bare or `sha256:`-prefixed hex, in
    /// either case; loading stores the lowercase bare digest.
    #[test]
    fn key_hashes_take_the_worker_format() {
        let digest = "3d46dab01df11228e2ccf88613ed995487c65cba309568731273f0988e5416b1";
        let path = std::env::temp_dir().join(format!(
            "ark-coordinator-key-hash-{}.yaml",
            std::process::id()
        ));
        let config = |key_hash: &str| {
            format!("server: {{ bind: '127.0.0.1:0' }}\nauth: {{ keys: [{{ key_hash: '{key_hash}' }}] }}\ngateway:\n  categories: [injection, dlp]\n  redis_url_file: redis.url\n  cube_token_file: cube.token\n  cubes: [{{ name: a, url: 'http://cube.example', max_in_flight: 3 }}]\n")
        };
        for key_hash in [
            digest.to_string(),
            format!("sha256:{digest}"),
            format!("sha256:{}", digest.to_uppercase()),
        ] {
            std::fs::write(&path, config(&key_hash)).unwrap();
            let loaded = CoordinatorConfig::load(&path).unwrap();
            assert_eq!(loaded.auth.keys[0].key_hash, digest, "{key_hash}");
        }
        for key_hash in [&digest[1..], &format!("sha512:{digest}")] {
            std::fs::write(&path, config(key_hash)).unwrap();
            assert!(CoordinatorConfig::load(&path).is_err(), "{key_hash}");
        }
        std::fs::remove_file(path).unwrap();
    }

    /// The shipped example config loads with the categories of the cubes.
    #[test]
    fn example_config_is_valid() {
        let config: CoordinatorConfig =
            serde_yaml::from_str(include_str!("../config.example.yaml")).unwrap();
        config.validate().unwrap();
        assert!(config
            .gateway
            .categories
            .contains(&SecurityCategory::Injection));
    }

    /// Keys take `categories`, `default_categories` and `gates` like a
    /// worker's keys; each is checked once, when the config loads.
    #[test]
    fn key_categories_defaults_and_gates_are_checked_at_start() {
        let config = |key: &str| {
            let yaml = format!("server: {{ bind: '127.0.0.1:0' }}\nauth: {{ keys: [{{ key_hash: '0000000000000000000000000000000000000000000000000000000000000000'{key} }}] }}\ngateway:\n  categories: [injection, dlp]\n  redis_url_file: redis.url\n  cube_token_file: cube.token\n  cubes: [{{ name: a, url: 'http://cube.example', max_in_flight: 3 }}]\n");
            serde_yaml::from_str::<CoordinatorConfig>(&yaml).map_err(|error| error.to_string())
        };
        let valid = config(", categories: [injection, dlp], default_categories: [injection], gates: { l3: false, rules: { pii_email: false } }").unwrap();
        valid.validate().unwrap();
        assert_eq!(
            valid.auth.keys[0].default_categories,
            Some(vec![SecurityCategory::Injection])
        );
        for refused in [
            ", categories: [jailbreak]",
            ", default_categories: [pii]",
            ", categories: []",
            ", categories: [injection], default_categories: [dlp]",
            ", gates: { l3: 2 }",
            ", gates: { unknown_gate: true }",
        ] {
            assert!(config(refused).unwrap().validate().is_err(), "{refused}");
        }
        assert!(config(", categories: [not-a-category]").is_err());

        let mut empty = config("").unwrap();
        empty.validate().unwrap();
        empty.gateway.categories.clear();
        assert!(empty.validate().unwrap_err().contains("gateway.categories"));
    }
}

// The shipped Compose service allows 310s for shutdown. Bound parent work to
// 300s plus 5s for draining/persistence, leaving 5s for process termination.
pub const MAX_COORDINATOR_PARENT_DEADLINE_MS: u64 = 300_000;
impl FleetConfig {
    pub fn drain_timeout_ms(&self) -> Option<u64> {
        self.parent_deadline_ms.checked_add(5_000)
    }
}
#[cfg(test)]
mod runtime_limit_tests {
    use super::*;
    #[test]
    fn utf8_minimum_and_parent_deadline_fit_compose_shutdown_grace() {
        let yaml = "server: { bind: '127.0.0.1:0' }\nauth: { keys: [{ key_hash: '0000000000000000000000000000000000000000000000000000000000000000' }] }\ngateway:\n  categories: [injection, dlp]\n  redis_url_file: redis.url\n  cube_token_file: cube.token\n  cubes: [{ name: a, url: 'http://cube.example', max_in_flight: 3 }]\n";
        let mut config: CoordinatorConfig = serde_yaml::from_str(yaml).unwrap();
        for bytes in 0..4 {
            config.gateway.chunk_bytes = bytes;
            assert!(config.validate().is_err());
        }
        config.gateway.chunk_bytes = 4;
        config.gateway.parent_deadline_ms = MAX_COORDINATOR_PARENT_DEADLINE_MS;
        config.validate().unwrap();
        let compose: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../deploy/compose.yaml")).unwrap();
        let grace = compose["services"]["coordinator"]["stop_grace_period"]
            .as_str()
            .unwrap()
            .strip_suffix('s')
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * 1_000;
        assert!(config.gateway.drain_timeout_ms().unwrap() < grace);
        for deadline in [0, MAX_COORDINATOR_PARENT_DEADLINE_MS + 1, u64::MAX] {
            config.gateway.parent_deadline_ms = deadline;
            assert!(config.validate().is_err());
        }
        assert!(config.gateway.drain_timeout_ms().is_none());
    }
}
