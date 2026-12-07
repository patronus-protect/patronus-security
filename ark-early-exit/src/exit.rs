//! Exit heads: a logistic classifier over the pooled state after one layer.

use crate::config::Config;
use crate::Error;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Binary exit head after `layer` (1-based). It scores `p = σ(w · pooled + b)` and stops the
/// text when `p >= threshold` (positive) or `p <= 1 - threshold` (negative); in between the
/// text continues to the next layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExitHead {
    pub layer: usize,
    pub weight: Vec<f32>,
    pub bias: f32,
    pub threshold: f32,
}

/// What an exit head decided.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExitDecision {
    pub positive: bool,
    /// Positive-class probability of the head.
    pub score: f32,
}

impl ExitHead {
    /// Loads a JSON list of heads.
    pub fn load_all(path: &Path) -> Result<Vec<Self>, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::new(format!("{}: {e}", path.display())))?;
        serde_json::from_str(&text).map_err(|e| Error::new(format!("{}: {e}", path.display())))
    }

    pub(crate) fn check(&self, config: &Config) -> Result<(), Error> {
        if self.layer == 0 || self.layer > config.num_layers {
            return Err(Error::new(format!(
                "exit layer {} out of range",
                self.layer
            )));
        }
        if self.weight.len() != config.hidden_size {
            return Err(Error::new(format!(
                "exit head at layer {}: weight size",
                self.layer
            )));
        }
        if !(0.5..=1.0).contains(&self.threshold) {
            return Err(Error::new("exit threshold must lie in [0.5, 1]"));
        }
        Ok(())
    }

    /// Positive-class probability for a pooled state.
    pub fn score(&self, pooled: &[f32]) -> f32 {
        let z: f64 = self
            .weight
            .iter()
            .zip(pooled)
            .map(|(w, x)| f64::from(*w) * f64::from(*x))
            .sum::<f64>()
            + f64::from(self.bias);
        (1.0 / (1.0 + (-z).exp())) as f32
    }

    /// The decision if the head is confident enough to stop, else `None`.
    pub fn decide(&self, pooled: &[f32]) -> Option<ExitDecision> {
        let score = self.score(pooled);
        if score >= self.threshold {
            Some(ExitDecision {
                positive: true,
                score,
            })
        } else if score <= 1.0 - self.threshold {
            Some(ExitDecision {
                positive: false,
                score,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(threshold: f32) -> ExitHead {
        ExitHead {
            layer: 1,
            weight: vec![1.0, -1.0],
            bias: 0.0,
            threshold,
        }
    }

    #[test]
    fn decides_only_outside_the_threshold_band() {
        let h = head(0.9);
        assert_eq!(h.decide(&[3.0, 0.0]).map(|d| d.positive), Some(true));
        assert_eq!(h.decide(&[0.0, 3.0]).map(|d| d.positive), Some(false));
        assert_eq!(h.decide(&[0.5, 0.0]), None);
    }

    #[test]
    fn threshold_one_never_exits() {
        let h = head(1.0);
        assert_eq!(h.decide(&[5.0, 0.0]), None);
        assert_eq!(h.decide(&[0.0, 5.0]), None);
    }
}
