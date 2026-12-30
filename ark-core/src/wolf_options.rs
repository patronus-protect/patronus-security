use crate::ScanError;
use serde::{Deserialize, Serialize};

use std::num::NonZeroUsize;

/// The pool settings of one L3 model, the same for each: the `execution` key of `dynamic_pii`
/// (mGLiNERx), and part of `wolf.execution` and `tiger_guard.execution` ([`L3WindowOptions`]).
/// Unset, a model loads as many sessions as the process's L3 pool has places and runs the
/// windows of one text one after another.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct L3PoolOptions {
    /// Most in-process sessions of the model's graphs, each holding the model's memory again;
    /// unset reads [`MAX_SESSIONS_ENV`], else as many as the L3 pool has places.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<NonZeroUsize>,
    /// Run the windows of one text on several sessions at once (up to the sessions the model
    /// may load). Off by default, so one text uses one session and the memory of one model;
    /// the HTTP API worker turns it on for every L3 model. The results are the same.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub parallel_windows: bool,
}

/// Caps the sessions of every L3 model whose `execution.max_sessions` is unset, a positive
/// integer.
pub const MAX_SESSIONS_ENV: &str = "PATRONUS_L3_MAX_SESSIONS";
/// The former name of [`MAX_SESSIONS_ENV`], read when it is unset; removed in 0.3.0 at the
/// earliest.
pub(crate) const FORMER_MAX_SESSIONS_ENV: &str = "PATRONUS_WOLF_MAX_SESSIONS";

impl L3PoolOptions {
    /// The model's session cap: `max_sessions` when set, else [`MAX_SESSIONS_ENV`] (or its
    /// former name `PATRONUS_WOLF_MAX_SESSIONS`); `None` leaves it to the pool's places.
    pub fn session_cap(self) -> Result<Option<NonZeroUsize>, ScanError> {
        let env = std::env::var(MAX_SESSIONS_ENV)
            .or_else(|_| std::env::var(FORMER_MAX_SESSIONS_ENV))
            .ok();
        self.session_cap_with(env.as_deref())
    }

    /// [`Self::session_cap`] with the variable's value `env`.
    pub(crate) fn session_cap_with(
        self,
        env: Option<&str>,
    ) -> Result<Option<NonZeroUsize>, ScanError> {
        if self.max_sessions.is_some() {
            return Ok(self.max_sessions);
        }
        env.map(|value| {
            value.trim().parse::<NonZeroUsize>().map_err(|_| {
                ScanError::Config(format!(
                    "{MAX_SESSIONS_ENV} must be a positive integer, not {value:?}"
                ))
            })
        })
        .transpose()
    }

    /// How many windows of one text run at once on a model whose sessions run `limit` at once:
    /// one unless `parallel_windows` is on.
    #[cfg(any(feature = "wolf", test))]
    pub(crate) fn parallel(self, limit: usize) -> usize {
        if self.parallel_windows {
            limit
        } else {
            1
        }
    }
}

/// The document windows of a windowed L3 model (Wolf's and Tiger Guard's
/// `execution` key) and its pool settings. Sizes count tokens, batches count document windows.
/// Unset sizes follow the bundle's published settings (`POOLING.json`; Wolf
/// Defender publishes 2048-token windows with 64 overlap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct L3WindowOptions {
    /// Maximum sequence length, including BOS and EOS; unset takes the bundle's window.
    pub window_tokens: Option<usize>,
    /// Content tokens retained between adjacent windows; unset takes the bundle's overlap.
    pub overlap_tokens: Option<usize>,
    /// Maximum windows in a single ONNX call (not concurrent requests).
    pub batch_size: usize,
    /// `max_sessions` and `parallel_windows`, the same as for every L3 model.
    #[serde(flatten)]
    pub pool: L3PoolOptions,
}

/// The former name of [`L3WindowOptions`], kept until 0.3.0 at the earliest.
pub type WolfExecutionOptions = L3WindowOptions;

impl Default for L3WindowOptions {
    fn default() -> Self {
        Self {
            window_tokens: None,
            overlap_tokens: None,
            batch_size: 1,
            pool: L3PoolOptions::default(),
        }
    }
}

impl L3WindowOptions {
    /// Check the sizes that are set; unset sizes are checked once the bundle is read.
    pub fn validate(self) -> Result<(), ScanError> {
        let overlap = self.overlap_tokens.unwrap_or(0);
        self.resolve(overlap.saturating_add(3), overlap).map(drop)
    }

    /// The effective windows: set sizes win over the given (published) ones.
    pub(crate) fn resolve(
        self,
        window_tokens: usize,
        overlap_tokens: usize,
    ) -> Result<WolfWindows, ScanError> {
        let windows = WolfWindows {
            window_tokens: self.window_tokens.unwrap_or(window_tokens),
            overlap_tokens: self.overlap_tokens.unwrap_or(overlap_tokens),
            batch_size: self.batch_size,
        };
        windows.validate()?;
        Ok(windows)
    }
}

/// Resolved Wolf windowing of one runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WolfWindows {
    pub(crate) window_tokens: usize,
    pub(crate) overlap_tokens: usize,
    pub(crate) batch_size: usize,
}

impl WolfWindows {
    pub(crate) fn validate(self) -> Result<(), ScanError> {
        if self.window_tokens < 3 || self.overlap_tokens >= self.window_tokens - 2 {
            return Err(ScanError::Config("Wolf needs at least one content token and overlap smaller than its content capacity".into()));
        }
        if self.batch_size == 0
            || self
                .window_tokens
                .checked_mul(self.batch_size)
                .and_then(|n| n.checked_mul(std::mem::size_of::<i64>()))
                .is_none_or(|n| n > isize::MAX as usize)
        {
            return Err(ScanError::Config(
                "invalid Wolf batch size or tensor size overflow".into(),
            ));
        }
        Ok(())
    }

    #[cfg(any(feature = "wolf", test))]
    pub(crate) fn content_tokens(self) -> usize {
        self.window_tokens - 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_and_partial_configuration() {
        assert_eq!(
            serde_json::from_str::<L3WindowOptions>("{}").unwrap(),
            L3WindowOptions::default()
        );
        let options: L3WindowOptions =
            serde_json::from_str(r#"{"window_tokens":2048,"overlap_tokens":256,"batch_size":4}"#)
                .unwrap();
        options.validate().unwrap();
        assert_eq!(options.resolve(256, 0).unwrap().content_tokens(), 2046);
        // Unset sizes take the published ones; set sizes win.
        let partial: L3WindowOptions = serde_json::from_str(r#"{"batch_size":4}"#).unwrap();
        partial.validate().unwrap();
        assert_eq!(
            partial.resolve(2048, 64).unwrap(),
            WolfWindows {
                window_tokens: 2048,
                overlap_tokens: 64,
                batch_size: 4
            }
        );
        let window_only = L3WindowOptions {
            window_tokens: Some(32),
            ..Default::default()
        };
        window_only.validate().unwrap();
        assert!(window_only.resolve(2048, 64).is_err());
        assert_eq!(window_only.resolve(2048, 4).unwrap().window_tokens, 32);
    }
    #[test]
    fn max_sessions_is_a_positive_count_left_out_when_unset() {
        let options: L3WindowOptions =
            serde_json::from_str(r#"{"max_sessions":2,"parallel_windows":true}"#).unwrap();
        assert_eq!(options.pool.max_sessions, NonZeroUsize::new(2));
        assert!(options.pool.parallel_windows);
        assert!(serde_json::from_str::<L3WindowOptions>(r#"{"max_sessions":0}"#).is_err());
        assert!(serde_json::from_str::<L3WindowOptions>(r#"{"batch_size":1,"bogus":1}"#).is_err());
        assert_eq!(
            serde_json::to_value(L3WindowOptions::default()).unwrap(),
            serde_json::json!({"window_tokens": null, "overlap_tokens": null, "batch_size": 1})
        );
        // The pool part alone is what `dynamic_pii.execution` takes, and nothing else.
        let pool: L3PoolOptions = serde_json::from_str(r#"{"max_sessions":3}"#).unwrap();
        assert_eq!(pool.max_sessions, NonZeroUsize::new(3));
        assert!(serde_json::from_str::<L3PoolOptions>(r#"{"window_tokens":3}"#).is_err());
        assert_eq!(
            serde_json::to_value(pool).unwrap(),
            serde_json::json!({"max_sessions": 3})
        );
    }
    /// The one way every L3 model gets its session cap: `max_sessions` wins over the
    /// environment, which is read only when it is unset and must hold a positive integer.
    #[test]
    fn configured_max_sessions_wins_over_the_environment() {
        let two = L3PoolOptions {
            max_sessions: NonZeroUsize::new(2),
            ..Default::default()
        };
        let unset = L3PoolOptions::default();
        assert_eq!(
            two.session_cap_with(Some("5")).unwrap(),
            NonZeroUsize::new(2)
        );
        assert_eq!(
            two.session_cap_with(Some("many")).unwrap(),
            NonZeroUsize::new(2)
        );
        assert_eq!(
            unset.session_cap_with(Some(" 2 ")).unwrap(),
            NonZeroUsize::new(2)
        );
        assert_eq!(unset.session_cap_with(None).unwrap(), None);
        for wrong in ["0", "-1", "many", ""] {
            assert!(matches!(
                unset.session_cap_with(Some(wrong)),
                Err(ScanError::Config(message)) if message.contains(MAX_SESSIONS_ENV)
            ));
        }
        assert_eq!(unset.parallel(8), 1);
        let parallel = L3PoolOptions {
            parallel_windows: true,
            ..Default::default()
        };
        assert_eq!(parallel.parallel(8), 8);
    }
    #[test]
    fn invalid_profiles_are_rejected() {
        for options in [
            L3WindowOptions {
                window_tokens: Some(2),
                ..Default::default()
            },
            L3WindowOptions {
                window_tokens: Some(256),
                overlap_tokens: Some(254),
                ..Default::default()
            },
            L3WindowOptions {
                batch_size: 0,
                ..Default::default()
            },
            L3WindowOptions {
                window_tokens: Some(usize::MAX),
                batch_size: 2,
                ..Default::default()
            },
        ] {
            assert!(options.validate().is_err());
        }
    }
}
