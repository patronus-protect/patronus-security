// SPDX-License-Identifier: MIT OR Apache-2.0
//! The contracts every facts document shares: shell commands
//! (`patronus.facts/1`, [`super::shell`]) and texts (`patronus.text_facts/1`,
//! [`super::text`]).
//!
//! - [`pyjson`]: the canonical JSON form, byte for byte as the Python
//!   reference writes it.
//! - [`fields`]: strict reading of a facts document back from JSON.
//! - [`tokens`]: facts flattened into model tokens (`F:<key>=<value>`) and the
//!   token list of an analyzer.
//! - [`model`]: the K26 model form (char_wb TF-IDF + analyzer tokens -> LR)
//!   shared by the shell-risk model and the text category models.
//! - [`fasttext`]: the fastText-type form (hashed word, bigram and char
//!   n-gram embeddings, averaged, linear softmax), the second candidate form
//!   of the text category models.
//! - [`thresholds`]: the detect and clear cuts of an L1 model's score.
//! - [`block`]: a `patronus.block/1` safetensors file, the one-file release
//!   that also runs without ARK through its `block.py`.
//! - [`bundle`]: a sha256-pinned model release directory, verified file by file.
//! - [`cedar`]: loading the Cedar schema a facts document is checked against.
//! - [`policies`]: the policy layer of the facts detectors: core rules from a
//!   block, bundle-default rules, user policies and allowlist.

pub mod block;
pub(crate) mod bundle;
pub mod cedar;
pub mod fasttext;
pub(crate) mod fields;
pub mod model;
pub mod policies;
pub mod pyjson;
pub mod thresholds;
pub mod tokens;
