// SPDX-License-Identifier: MIT OR Apache-2.0
//! mGLiNERx, the L3 model of dynamic PII: one multilingual GLiNER span head on the mmBERT
//! encoder and ten BIO experts that share its encoder ([`routing::EXPERT_IDS`]). Only the
//! experts a config switches on are loaded (none by default). A requested label whose name is a
//! BIO tag of a running expert (or that an assignment gives one) is scored by that expert
//! together with the span head; every other label by the span head alone. The words are
//! tokenized once with the shared mmBERT tokenizer, and the graphs run in process or through
//! a caller's [`Graphs`], such as a Triton client. The labels of one group are prepared once
//! for all its windows ([`Query`]). [`Runtime`] runs the groups of a dynamic PII config
//! ([`crate::DynamicPiiConfig`]) on it, for Ark's gateway and Ark Core's scanner. The decoding ports the published reference loader
//! (`patronus_mglinerx.py`, `OrtRecognizer`) of the pinned revision. It decodes at each label's
//! cut, 0 to 1; at the reference's 0.5 it matches the reference loader.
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
pub use engine::{
    bio_input, bio_outputs, files_for, Document, Graph, Graphs, Mglinerx, Query, SharedInputs,
    SharedOutputs, FILES, FUSION_OUTPUT, MGLINERX,
};
#[cfg(feature = "wolf")]
mod runtime;
#[cfg(feature = "wolf")]
pub use runtime::{Inference, Opener, Runtime, WindowCache, WindowKey};

pub use decode::{flat, Entity};
pub use routing::{expert_gate, Assignment, Assignments, EXPERT_IDS};
