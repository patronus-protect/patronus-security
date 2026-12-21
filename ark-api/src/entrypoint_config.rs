//! The entrypoint's (gateway's) config file: its server, its public keys and the workers behind it.
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use patronus_ark_core::secret_file::inline_or_file_secret;
use serde::Deserialize;

/// The most submissions the gateway sends one worker at a time (`gateway.max_inflight_per_worker`,
/// else the worker's `l3_threads`): a worker with several L3 threads runs that many documents
/// at once.
pub const MAX_INFLIGHT_PER_WORKER: usize = 16;

/// The checked config; the Redis URL and the worker token are read by [`WorkerFleetConfig::secrets`].
pub struct EntrypointConfig {
    pub bind: SocketAddr,
    pub max_upload_mb: usize,
    pub key_hashes: Vec<String>,
    pub gateway: WorkerFleetConfig,
}

#[derive(Deserialize)]
struct RawConfig {
    server: ServerConfig,
    auth: AuthConfig,
    gateway: WorkerFleetConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerConfig {
    bind: String,
    /// The largest request body in MiB, as the worker's and the coordinator's key.
    #[serde(default = "default_max_upload_mb")]
    max_upload_mb: usize,
}

/// The gateway's upload limit before `server.max_upload_mb` existed (axum's default body limit).
fn default_max_upload_mb() -> usize {
    2
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthConfig {
    keys: Vec<ApiKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiKey {
    /// A label for the client, as in the worker config; the gateway does not use it.
    #[serde(default, rename = "name")]
    _name: Option<String>,
    /// SHA-256 hex digest of the raw bearer token, bare or with a `sha256:` prefix, as in the
    /// worker config ([`ark_distributed_protocol::parse_key_hash`]).
    key_hash: String,
}

/// The `gateway` section: the workers behind the entrypoint and its Redis queue. The Redis URL
/// and the worker token are each set inline (`redis_url`, `worker_token`) or by a file that holds
/// them (`redis_url_file`, `worker_token_file`), as the coordinator reads its secrets.
#[derive(Clone, Deserialize)]
pub struct WorkerFleetConfig {
    #[serde(default)]
    redis_url: Option<String>,
    #[serde(default)]
    redis_url_file: Option<PathBuf>,
    #[serde(default)]
    worker_token: Option<String>,
    #[serde(default)]
    worker_token_file: Option<PathBuf>,
    pub workers: Vec<WorkerConfig>,
    #[serde(default = "default_retention_secs")]
    pub retention_secs: u64,
    #[serde(default = "default_max_waiting")]
    pub max_waiting_requests: usize,
    // Seconds a request waits for a free worker before a 503; 0 waits without a limit.
    #[serde(default = "default_worker_wait_secs")]
    pub worker_wait_secs: u64,
    // Submissions per worker at a time; unset, each worker's L3 threads (its CPU cores). A
    // multipart submission retains its slot until all jobs finish.
    #[serde(default)]
    pub max_inflight_per_worker: Option<usize>,
}

impl WorkerFleetConfig {
    /// The Redis URL and the worker token, each set inline or by file, not both.
    pub fn secrets(&self) -> Result<(String, String), String> {
        let secret = |inline: &Option<String>, file: &Option<PathBuf>, key: &str| {
            let (inline_key, file_key) = (format!("gateway.{key}"), format!("gateway.{key}_file"));
            inline_or_file_secret(inline.clone(), file.as_deref(), &inline_key, &file_key)?
                .ok_or_else(|| format!("set {inline_key} or {file_key}"))
        };
        Ok((
            secret(&self.redis_url, &self.redis_url_file, "redis_url")?,
            secret(&self.worker_token, &self.worker_token_file, "worker_token")?,
        ))
    }
}

fn default_max_waiting() -> usize {
    64
}

fn default_worker_wait_secs() -> u64 {
    15
}

fn default_retention_secs() -> u64 {
    90
}

#[derive(Clone, Deserialize)]
pub struct WorkerConfig {
    pub name: String,
    pub url: String,
}

/// The digests that authenticate public tokens, each parsed as the worker config parses it.
fn key_hashes(keys: Vec<ApiKey>) -> Result<Vec<String>, &'static str> {
    if keys.is_empty() {
        return Err("auth.keys must contain at least one entry");
    }
    keys.iter()
        .map(|key| ark_distributed_protocol::parse_key_hash(&key.key_hash))
        .collect::<Option<_>>()
        .ok_or("auth.keys[].key_hash must be a 64-char hex sha256 digest")
}

impl EntrypointConfig {
    /// Reads the config file and refuses one the gateway cannot run with.
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let config: RawConfig = serde_yaml::from_reader(std::fs::File::open(path)?)?;
        let gateway = config.gateway;
        if gateway.workers.is_empty() {
            return Err("gateway.workers must not be empty".into());
        }
        let mut names = std::collections::HashSet::new();
        let mut urls = std::collections::HashSet::new();
        for worker in &gateway.workers {
            if worker.name.is_empty()
                || !names.insert(&worker.name)
                || !urls.insert(worker.url.trim_end_matches('/'))
            {
                return Err("gateway.workers must have distinct names and URLs".into());
            }
        }
        if gateway.max_waiting_requests > 1024 {
            return Err("gateway.max_waiting_requests must not exceed 1024".into());
        }
        if gateway
            .max_inflight_per_worker
            .is_some_and(|inflight| !(1..=MAX_INFLIGHT_PER_WORKER).contains(&inflight))
        {
            return Err(format!(
                "gateway.max_inflight_per_worker must be between 1 and {MAX_INFLIGHT_PER_WORKER}"
            )
            .into());
        }
        Ok(Self {
            key_hashes: key_hashes(config.auth.keys)?,
            bind: config.server.bind.parse()?,
            max_upload_mb: config.server.max_upload_mb,
            gateway,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn worker_wait_defaults_to_fifteen_seconds_and_accepts_zero() {
        let fleet = |extra: &str| -> WorkerFleetConfig {
            serde_yaml::from_str(&format!(
                "redis_url: redis://r/\nworker_token: t\nworkers: []\n{extra}"
            ))
            .unwrap()
        };
        assert_eq!(fleet("").worker_wait_secs, 15);
        assert_eq!(fleet("worker_wait_secs: 0").worker_wait_secs, 0);
        assert_eq!(fleet("worker_wait_secs: 30").worker_wait_secs, 30);
    }

    #[test]
    fn redis_url_and_worker_token_are_set_inline_or_by_file() {
        let dir = std::env::temp_dir().join(format!("ark-gateway-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("redis.url"), "redis://file/\n").unwrap();
        std::fs::write(dir.join("worker.token"), "file-token\n").unwrap();
        let secrets = |keys: &str| {
            serde_yaml::from_str::<WorkerFleetConfig>(&format!("{keys}\nworkers: []\n"))
                .unwrap()
                .secrets()
        };
        assert_eq!(
            secrets("redis_url: redis://r/\nworker_token: t"),
            Ok((String::from("redis://r/"), String::from("t")))
        );
        let files = format!(
            "redis_url_file: {}\nworker_token_file: {}",
            dir.join("redis.url").display(),
            dir.join("worker.token").display()
        );
        assert_eq!(
            secrets(&files),
            Ok((String::from("redis://file/"), String::from("file-token")))
        );
        assert_eq!(
            secrets(&format!("{files}\nredis_url: redis://r/")).unwrap_err(),
            "set gateway.redis_url or gateway.redis_url_file, not both"
        );
        assert_eq!(
            secrets("redis_url: redis://r/").unwrap_err(),
            "set gateway.worker_token or gateway.worker_token_file"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_keys_under_server_auth_and_api_keys_are_refused() {
        let config = |server: &str, auth: &str, key: &str| {
            serde_yaml::from_str::<RawConfig>(&format!(
                "server: {{bind: '0.0.0.0:8080'{server}}}\n\
                 auth: {{keys: [{{name: client, key_hash: '{}'{key}}}]{auth}}}\n\
                 gateway: {{redis_url: 'redis://r/', worker_token: t, workers: []}}\n",
                "0".repeat(64)
            ))
            .map(|_| ())
            .map_err(|error| error.to_string())
        };
        // `name` is the key's label, as in the worker config.
        assert_eq!(config("", "", ""), Ok(()));
        // A key limit copied from the worker config used to be dropped without a word.
        for (server, auth, key, typo) in [
            (", max_upload_mb: 25, max_upload: 25", "", "", "max_upload"),
            ("", ", admin: true", "", "admin"),
            ("", "", ", categories: [pii]", "categories"),
        ] {
            let error = config(server, auth, key).unwrap_err();
            assert!(
                error.contains(&format!("unknown field `{typo}`")),
                "{error}"
            );
        }
    }

    /// The gateway keeps its 2 MiB body limit unless `server.max_upload_mb` sets another one.
    #[test]
    fn the_upload_limit_defaults_to_two_mib_and_is_configurable() {
        let server = |yaml: &str| {
            serde_yaml::from_str::<ServerConfig>(yaml)
                .unwrap()
                .max_upload_mb
        };
        assert_eq!(server("bind: '0.0.0.0:8080'"), 2);
        assert_eq!(server("bind: '0.0.0.0:8080'\nmax_upload_mb: 25"), 25);
    }
    #[test]
    fn key_hashes_accept_the_worker_formats_and_reject_the_rest() {
        let digest = format!("{:x}", Sha256::digest(b"public-token"));
        let key = |key_hash: String| ApiKey {
            _name: None,
            key_hash,
        };
        assert_eq!(
            key_hashes(vec![
                key(digest.clone()),
                key(format!("sha256:{digest}")),
                key(digest.to_uppercase()),
            ])
            .unwrap(),
            vec![digest.clone(); 3]
        );
        assert!(key_hashes(Vec::new()).is_err());
        assert!(key_hashes(vec![key(digest[1..].to_string())]).is_err());
        assert!(key_hashes(vec![key(format!("sha512:{digest}"))]).is_err());
    }

    /// `load` takes a runnable file and names the first check another one fails.
    #[test]
    fn load_refuses_a_fleet_the_gateway_cannot_run() {
        let path = std::env::temp_dir().join(format!("ark-entrypoint-{}.yaml", std::process::id()));
        let load = |gateway: &str| {
            std::fs::write(
                &path,
                format!(
                    "server: {{bind: '127.0.0.1:8080'}}\n\
                     auth: {{keys: [{{key_hash: '{}'}}]}}\n\
                     gateway: {{worker_token: t, {gateway}}}\n",
                    "a".repeat(64)
                ),
            )
            .unwrap();
            EntrypointConfig::load(&path).map_err(|error| error.to_string())
        };
        let Ok(config) = load("workers: [{name: a, url: 'http://a'}]") else {
            panic!("a runnable file is refused")
        };
        assert_eq!(config.key_hashes, vec!["a".repeat(64)]);
        assert_eq!(config.bind.port(), 8080);
        for (gateway, error) in [
            ("workers: []", "gateway.workers must not be empty"),
            (
                "workers: [{name: a, url: 'http://a'}, {name: b, url: 'http://a/'}]",
                "gateway.workers must have distinct names and URLs",
            ),
            (
                "workers: [{name: a, url: 'http://a'}], max_waiting_requests: 1025",
                "gateway.max_waiting_requests must not exceed 1024",
            ),
            (
                "workers: [{name: a, url: 'http://a'}], max_inflight_per_worker: 0",
                "gateway.max_inflight_per_worker must be between 1 and 16",
            ),
        ] {
            assert_eq!(load(gateway).err().as_deref(), Some(error));
        }
        std::fs::remove_file(path).unwrap();
    }
}
