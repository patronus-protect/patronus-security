// SPDX-License-Identifier: MIT OR Apache-2.0
//! mGLiNERx, the L3 model of dynamic PII: one multilingual GLiNER span head on the mmBERT
//! encoder and ten BIO experts that share its encoder ([`routing::EXPERT_IDS`]). A requested
//! label whose name is a BIO tag of a loaded expert is scored by that expert together with the
//! span head; every other label by the span head alone. The decoding ports the published
//! reference loader (`patronus_mglinerx.py`, `OrtRecognizer`) of the pinned revision; the
//! decision threshold is the published 0.5.
//!
//! The model-free parts (words, routing, prompt, windows and decoding) build without the
//! `wolf` feature; the ONNX engine ([`Mglinerx`]) and its pin ([`MGLINERX`]) need it.
pub mod decode;
pub mod routing;
pub mod windows;
pub mod words;

#[cfg(feature = "wolf")]
mod engine;
#[cfg(feature = "wolf")]
pub use engine::{Mglinerx, FILES, MGLINERX};

pub use decode::{flat, Entity};
pub use routing::EXPERT_IDS;
