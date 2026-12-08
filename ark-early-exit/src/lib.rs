//! Early-exit CPU engine for ModernBERT / mmBERT encoders.
//!
//! The engine loads a checkpoint (`config.json` + `model.safetensors`; an ONNX export converts
//! with [`onnx_to_safetensors`]), runs it layer by layer
//! and, after the layers that carry an [`ExitHead`], lets a small pooled-state classifier stop
//! the text early. Without an exit it returns the logits of the full sequence classifier.
//! Input is a sequence of token ids including the special tokens.

mod config;
mod exit;
mod model;
mod onnx;
mod weights;

pub use config::{Config, Pooling};
pub use exit::{ExitDecision, ExitHead};
pub use model::{Model, Outcome};
pub use onnx::onnx_to_safetensors;
pub use weights::{write_safetensors, SafeTensors};

/// Error of the engine (loading or input validation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
