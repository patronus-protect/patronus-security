//! `config.json` of a ModernBERT / mmBERT checkpoint and the layer layout derived from it.

use crate::Error;
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct RawConfig {
    hidden_size: usize,
    intermediate_size: usize,
    num_attention_heads: usize,
    num_hidden_layers: usize,
    #[serde(default = "default_global_every")]
    global_attn_every_n_layers: usize,
    #[serde(default = "default_local_attention")]
    local_attention: usize,
    #[serde(default = "default_eps")]
    norm_eps: f32,
    global_rope_theta: Option<f32>,
    local_rope_theta: Option<f32>,
    rope_parameters: Option<RopeParameters>,
    layer_types: Option<Vec<String>>,
    #[serde(default = "default_pooling")]
    classifier_pooling: String,
    #[serde(default = "default_gelu")]
    hidden_activation: String,
    #[serde(default = "default_gelu")]
    classifier_activation: String,
    #[serde(default)]
    norm_bias: bool,
    #[serde(default)]
    attention_bias: bool,
    #[serde(default)]
    mlp_bias: bool,
    #[serde(default)]
    classifier_bias: bool,
}

#[derive(Debug, Deserialize)]
struct RopeParameters {
    full_attention: Option<RopeTheta>,
    sliding_attention: Option<RopeTheta>,
}

#[derive(Debug, Deserialize)]
struct RopeTheta {
    rope_theta: f32,
}

fn default_global_every() -> usize {
    3
}
fn default_local_attention() -> usize {
    128
}
fn default_eps() -> f32 {
    1e-5
}
fn default_pooling() -> String {
    "cls".to_owned()
}
fn default_gelu() -> String {
    "gelu".to_owned()
}

/// How the classifier pools the token states into one vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pooling {
    Cls,
    Mean,
}

/// Encoder shape and attention layout of one checkpoint.
#[derive(Debug, Clone)]
pub struct Config {
    pub hidden_size: usize,
    pub intermediate_size: usize,
    pub num_heads: usize,
    pub num_layers: usize,
    /// `true` for a global-attention layer, `false` for a sliding-window layer (0-based index).
    pub global_layers: Vec<bool>,
    /// Full sliding window; a token attends to neighbours at distance `<= local_attention / 2`.
    pub local_attention: usize,
    pub norm_eps: f32,
    pub global_rope_theta: f32,
    pub local_rope_theta: f32,
    pub pooling: Pooling,
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::new(format!("{}: {e}", path.display())))?;
        Self::from_json(&text)
    }

    pub fn from_json(text: &str) -> Result<Self, Error> {
        let raw: RawConfig =
            serde_json::from_str(text).map_err(|e| Error::new(format!("config.json: {e}")))?;
        if raw.norm_bias || raw.attention_bias || raw.mlp_bias || raw.classifier_bias {
            return Err(Error::new(
                "bias terms in norms or linears are not supported",
            ));
        }
        if raw.hidden_activation != "gelu" || raw.classifier_activation != "gelu" {
            return Err(Error::new("only the exact GELU activation is supported"));
        }
        if raw.num_attention_heads == 0
            || !raw.hidden_size.is_multiple_of(raw.num_attention_heads)
            || !(raw.hidden_size / raw.num_attention_heads).is_multiple_of(2)
        {
            return Err(Error::new("hidden_size must split into heads of even size"));
        }
        if raw.global_attn_every_n_layers == 0 {
            return Err(Error::new("global_attn_every_n_layers must be positive"));
        }
        let every = raw.global_attn_every_n_layers;
        let global_layers: Vec<bool> = (0..raw.num_hidden_layers).map(|i| i % every == 0).collect();
        if let Some(types) = &raw.layer_types {
            let declared: Vec<bool> = types.iter().map(|t| t == "full_attention").collect();
            if declared != global_layers {
                return Err(Error::new(
                    "layer_types disagree with global_attn_every_n_layers",
                ));
            }
        }
        let rope = raw.rope_parameters.as_ref();
        let global_rope_theta = rope
            .and_then(|r| r.full_attention.as_ref())
            .map(|t| t.rope_theta)
            .or(raw.global_rope_theta)
            .unwrap_or(160_000.0);
        let local_rope_theta = rope
            .and_then(|r| r.sliding_attention.as_ref())
            .map(|t| t.rope_theta)
            .or(raw.local_rope_theta)
            .unwrap_or(10_000.0);
        let pooling = match raw.classifier_pooling.as_str() {
            "mean" => Pooling::Mean,
            "cls" => Pooling::Cls,
            other => return Err(Error::new(format!("unknown classifier_pooling {other}"))),
        };
        Ok(Self {
            hidden_size: raw.hidden_size,
            intermediate_size: raw.intermediate_size,
            num_heads: raw.num_attention_heads,
            num_layers: raw.num_hidden_layers,
            global_layers,
            local_attention: raw.local_attention,
            norm_eps: raw.norm_eps,
            global_rope_theta,
            local_rope_theta,
            pooling,
        })
    }

    pub fn head_dim(&self) -> usize {
        self.hidden_size / self.num_heads
    }

    /// Default exit points, 1-based: right after every global-attention layer except the
    /// first and the last one (the last layer is the full model), e.g. 4, 7, 10, … for a
    /// layout with global attention at 0-based layers 0, 3, 6, ….
    pub fn default_exit_layers(&self) -> Vec<usize> {
        self.global_layers
            .iter()
            .enumerate()
            .filter(|&(i, &global)| global && i > 0 && i + 1 < self.num_layers)
            .map(|(i, _)| i + 1)
            .collect()
    }
}
