// SPDX-License-Identifier: AGPL-3.0-only
//! What a gateway's config sets for Ark's own L3 models: the idle TTL of their sessions
//! (`l3_ttl_secs`), the graph they load (`l3_precision`) and the Triton servers of mGLiNERx and
//! Lion Warden (`triton`). Each unset key reads its process-wide variable, so the
//! variables keep working and two gateways in one process can differ.
use std::time::Duration;

use patronus_ark_core::wolf::TritonVars;

use crate::{L3Precision, L3TritonConfig};

/// mGLiNERx's Triton server (`triton.mglinerx`), which serves its shared graph and the two
/// graphs of each expert.
pub(crate) const MGLINERX_TRITON: TritonVars = TritonVars {
    key: "triton.mglinerx",
    url: "PATRONUS_MGLINERX_TRITON_URL",
    timeout_ms: "PATRONUS_MGLINERX_TRITON_TIMEOUT_MS",
    default_timeout_ms: 3_000,
};

/// Lion Warden's Triton server (`triton.unified`).
pub(crate) const UNIFIED_TRITON: TritonVars = TritonVars {
    key: "triton.unified",
    url: "PATRONUS_UNIFIED_TRITON_URL",
    timeout_ms: "PATRONUS_UNIFIED_TRITON_TIMEOUT_MS",
    default_timeout_ms: 1_000,
};

/// A gateway's `l3_ttl_secs`, `l3_precision` and `triton`; the default sets none of them, so
/// each reads its variable.
#[derive(Debug, Clone, Default)]
pub(crate) struct L3ModelSettings {
    pub(crate) ttl_secs: Option<i64>,
    pub(crate) precision: Option<L3Precision>,
    pub(crate) triton: L3TritonConfig,
}

impl L3ModelSettings {
    /// The idle TTL of a session: `l3_ttl_secs`, else `PATRONUS_L3_TTL_SECS`, else 300 s.
    pub(crate) fn ttl(&self) -> Result<Duration, String> {
        self.ttl_secs
            .map_or_else(super::onnx::l3_ttl, super::onnx::l3_ttl_from_key)
    }

    /// Whether the models load their fp16 graph: `l3_precision`, else
    /// `PATRONUS_L3_PRECISION=fp16`.
    pub(crate) fn fp16(&self) -> bool {
        self.precision
            .map_or_else(crate::assets::prefer_fp16_l3, |precision| {
                precision == L3Precision::Fp16
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_set_the_ttl_and_the_graph() {
        let settings = L3ModelSettings {
            ttl_secs: Some(-1),
            precision: Some(L3Precision::Fp16),
            ..Default::default()
        };
        assert_eq!(settings.ttl(), Ok(Duration::MAX));
        assert!(settings.fp16());
        let settings = L3ModelSettings {
            ttl_secs: Some(30),
            precision: Some(L3Precision::Quantized),
            ..Default::default()
        };
        assert_eq!(settings.ttl(), Ok(Duration::from_secs(30)));
        assert!(!settings.fp16());
    }

    /// Unset keys read the variables, and a set key wins over them; in a child process, as the
    /// test sets the environment.
    #[test]
    fn unset_keys_read_the_variables_and_set_keys_win() {
        if std::env::var_os("PATRONUS_TEST_L3_SETTINGS").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ml::l3_settings::tests::unset_keys_read_the_variables_and_set_keys_win",
                ])
                .env("PATRONUS_TEST_L3_SETTINGS", "1")
                .env("PATRONUS_L3_TTL_SECS", "45")
                .env("PATRONUS_L3_PRECISION", "fp16")
                .env("PATRONUS_UNIFIED_TRITON_URL", "http://unified.test")
                .env("PATRONUS_MGLINERX_TRITON_URL", "http://mglinerx.test")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let unset = L3ModelSettings::default();
        assert_eq!(unset.ttl(), Ok(Duration::from_secs(45)));
        assert!(unset.fp16());
        assert!(unset.triton.unified.enabled(&UNIFIED_TRITON));
        assert!(unset.triton.mglinerx.enabled(&MGLINERX_TRITON));

        let mut set = L3ModelSettings {
            ttl_secs: Some(10),
            precision: Some(L3Precision::Quantized),
            ..Default::default()
        };
        set.triton.unified.url = Some(String::new());
        set.triton.mglinerx.url = Some(String::new());
        assert_eq!(set.ttl(), Ok(Duration::from_secs(10)));
        assert!(!set.fp16());
        assert!(!set.triton.unified.enabled(&UNIFIED_TRITON));
        assert!(!set.triton.mglinerx.enabled(&MGLINERX_TRITON));
    }
}
