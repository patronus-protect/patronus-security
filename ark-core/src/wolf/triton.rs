//! The config of a Triton server that runs a model of Core or Ark ([`TritonConfig`]): its
//! origin and timeout, each a config key that falls back to its process-wide variable.
use crate::ScanError;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// The longest any Triton client of Ark waits for one request: every Triton timeout
/// (`timeout_ms` and its variable) takes 1 to this. Every Triton model of Ark's deployment that
/// queues requests holds one in its queue as long (`default_timeout_microseconds`), so Triton
/// never ends a wait a client may still make; a client with a shorter timeout stops waiting on
/// its own.
pub const TRITON_MAX_TIMEOUT_MS: u64 = 30_000;

/// A Triton server that runs one model: `url`, its HTTP(S) origin, and `timeout_ms`, how long
/// one request may take (1 to [`TRITON_MAX_TIMEOUT_MS`]). A key that is unset falls back to its
/// process-wide variable ([`TritonVars`]), so a config key wins over the variable; an empty
/// `url` runs the model in process even when the variable is set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TritonConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// The config key and process-wide variables of one Triton server, and its default timeout.
#[derive(Debug, Clone, Copy)]
pub struct TritonVars {
    /// The config key of the server, such as `wolf.triton`.
    pub key: &'static str,
    pub url: &'static str,
    pub timeout_ms: &'static str,
    pub default_timeout_ms: u64,
}

/// Wolf's Triton server (`wolf.triton`): a full batch of 2048-token windows on a busy server
/// fits in its default timeout; a scan's own deadline still stops the wait first.
pub const WOLF_TRITON: TritonVars = TritonVars {
    key: "wolf.triton",
    url: "PATRONUS_WOLF_TRITON_URL",
    timeout_ms: "PATRONUS_WOLF_TRITON_TIMEOUT_MS",
    default_timeout_ms: 10_000,
};

/// The origin and request timeout of a Triton server ([`TritonConfig::endpoint`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TritonEndpoint {
    /// The HTTP(S) origin without its trailing slash.
    pub origin: String,
    pub timeout: Duration,
}

impl TritonConfig {
    /// Whether the model runs on Triton: `url`, else the variable, is set and not empty.
    pub fn enabled(&self, vars: &TritonVars) -> bool {
        self.url(vars).is_ok_and(|url| url.is_some())
    }

    /// The server of this config, `None` when the model runs in process ([`Self::enabled`]).
    /// The URL must be an HTTP(S) origin and the timeout 1 to [`TRITON_MAX_TIMEOUT_MS`]
    /// (unset: `vars.default_timeout_ms`).
    pub fn endpoint(&self, vars: &TritonVars) -> Result<Option<TritonEndpoint>, ScanError> {
        let Some(origin) = self.url(vars)? else {
            return Ok(None);
        };
        let source = if self.url.is_some() {
            format!("{}.url", vars.key)
        } else {
            vars.url.to_string()
        };
        let url = url::Url::parse(&origin)
            .map_err(|error| ScanError::Config(format!("{source}: {error}")))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err(ScanError::Config(format!(
                "{source} must be an HTTP(S) origin"
            )));
        }
        let timeout_ms = match self.timeout_ms {
            Some(timeout_ms) => timeout_ms,
            None => match std::env::var(vars.timeout_ms) {
                Ok(value) => value
                    .parse::<u64>()
                    .map_err(|error| ScanError::Config(format!("{}: {error}", vars.timeout_ms)))?,
                Err(std::env::VarError::NotPresent) => vars.default_timeout_ms,
                Err(error) => {
                    return Err(ScanError::Config(format!("{}: {error}", vars.timeout_ms)))
                }
            },
        };
        if !(1..=TRITON_MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(ScanError::Config(format!(
                "{} timeout must be between 1 and {TRITON_MAX_TIMEOUT_MS} ms",
                vars.key
            )));
        }
        Ok(Some(TritonEndpoint {
            origin: origin.trim_end_matches('/').to_string(),
            timeout: Duration::from_millis(timeout_ms),
        }))
    }

    /// The configured URL, else the variable's; `None` when that is empty or unset.
    fn url(&self, vars: &TritonVars) -> Result<Option<String>, ScanError> {
        let url = match &self.url {
            Some(url) => url.clone(),
            None => match std::env::var(vars.url) {
                Ok(url) => url,
                Err(std::env::VarError::NotPresent) => return Ok(None),
                Err(error) => return Err(ScanError::Config(format!("{}: {error}", vars.url))),
            },
        };
        Ok(Some(url).filter(|url| !url.is_empty()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Variables no test or process sets, so each case reads only its keys.
    const UNSET: TritonVars = TritonVars {
        key: "test.triton",
        url: "PATRONUS_TEST_TRITON_CONFIG_URL_UNSET",
        timeout_ms: "PATRONUS_TEST_TRITON_CONFIG_TIMEOUT_UNSET",
        default_timeout_ms: 1_000,
    };

    fn config(url: Option<&str>, timeout_ms: Option<u64>) -> TritonConfig {
        TritonConfig {
            url: url.map(str::to_string),
            timeout_ms,
        }
    }

    #[test]
    fn the_config_keys_set_the_endpoint() {
        assert_eq!(config(None, None).endpoint(&UNSET).unwrap(), None);
        assert!(!config(None, None).enabled(&UNSET));
        assert_eq!(config(Some(""), Some(5)).endpoint(&UNSET).unwrap(), None);
        let endpoint = config(Some("http://triton.test:8000/"), None)
            .endpoint(&UNSET)
            .unwrap()
            .unwrap();
        assert_eq!(endpoint.origin, "http://triton.test:8000");
        assert_eq!(endpoint.timeout, Duration::from_millis(1_000));
        let endpoint = config(Some("https://triton.test"), Some(TRITON_MAX_TIMEOUT_MS))
            .endpoint(&UNSET)
            .unwrap()
            .unwrap();
        assert_eq!(
            endpoint.timeout,
            Duration::from_millis(TRITON_MAX_TIMEOUT_MS)
        );
        assert!(config(Some("https://triton.test"), None).enabled(&UNSET));
    }

    #[test]
    fn a_url_that_is_not_an_origin_or_a_timeout_out_of_range_is_refused() {
        for url in [
            "triton.test",
            "ftp://triton.test",
            "http://user@triton.test",
            "http://triton.test/v2",
            "http://triton.test/?a=1",
        ] {
            let error = config(Some(url), None).endpoint(&UNSET).unwrap_err();
            assert!(
                error.to_string().contains("test.triton.url"),
                "{url}: {error}"
            );
        }
        for timeout_ms in [0, TRITON_MAX_TIMEOUT_MS + 1] {
            let error = config(Some("http://triton.test"), Some(timeout_ms))
                .endpoint(&UNSET)
                .unwrap_err();
            assert!(
                error.to_string().contains("timeout"),
                "{timeout_ms}: {error}"
            );
        }
    }

    /// The keys win over the variables, and each unset key reads its variable; in a child
    /// process, as the test changes the environment.
    #[test]
    fn an_unset_key_reads_its_variable_and_a_set_key_wins() {
        const VARS: TritonVars = TritonVars {
            key: "test.triton",
            url: "PATRONUS_TEST_TRITON_CONFIG_URL",
            timeout_ms: "PATRONUS_TEST_TRITON_CONFIG_TIMEOUT_MS",
            default_timeout_ms: 1_000,
        };
        if std::env::var_os(VARS.url).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wolf::triton::tests::an_unset_key_reads_its_variable_and_a_set_key_wins",
                    "--nocapture",
                ])
                .env(VARS.url, "http://variable.test")
                .env(VARS.timeout_ms, "2000")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let endpoint = config(None, None).endpoint(&VARS).unwrap().unwrap();
        assert_eq!(endpoint.origin, "http://variable.test");
        assert_eq!(endpoint.timeout, Duration::from_millis(2_000));
        let endpoint = config(Some("http://key.test"), Some(3_000))
            .endpoint(&VARS)
            .unwrap()
            .unwrap();
        assert_eq!(endpoint.origin, "http://key.test");
        assert_eq!(endpoint.timeout, Duration::from_millis(3_000));
        // An empty key runs in process although the variable names a server.
        assert_eq!(config(Some(""), None).endpoint(&VARS).unwrap(), None);
        assert!(!config(Some(""), None).enabled(&VARS));
    }

    #[test]
    fn wolf_reads_its_triton_key_and_writes_it_only_when_set() {
        use crate::wolf::WolfConfig;
        let wolf: WolfConfig = serde_json::from_value(serde_json::json!({
            "triton": {"url": "http://triton.test", "timeout_ms": 5}
        }))
        .unwrap();
        assert_eq!(wolf.triton, config(Some("http://triton.test"), Some(5)));
        assert_eq!(
            serde_json::to_value(&wolf).unwrap()["triton"]["timeout_ms"],
            5
        );
        assert!(serde_json::to_value(WolfConfig::default())
            .unwrap()
            .get("triton")
            .is_none());
        assert!(serde_json::from_value::<WolfConfig>(serde_json::json!({
            "triton": {"host": "triton.test"}
        }))
        .is_err());
        // A build without Triton support refuses the key instead of running Wolf in process.
        #[cfg(not(feature = "wolf-triton"))]
        assert!(wolf
            .validate()
            .unwrap_err()
            .to_string()
            .contains("wolf.triton"));
    }
}
