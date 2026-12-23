// SPDX-License-Identifier: MIT OR Apache-2.0
//! Orca Sonar Commander (`orca-sonar-commander`), the routing L1 model: what
//! kind of text a scan reads. It labels every text with `topics`, `form`,
//! `contains_document`, `format`, `surface` and `markers`, from one pinned
//! `orca-sonar` block (`patronus.block/1`).
//!
//! The runtime is a port of the block's `block.py`, the reference in one
//! file: Python's `str` and `re` semantics (code-point slices, Python's
//! whitespace and word characters) are kept. `\b` keeps the
//! `regex` crate's Unicode word boundary, which differs from Python's only
//! next to combining marks, connector punctuation and `No` digits.
//!
//! The `routing` config key ([`RoutingConfig`]) switches it on; off (the
//! default) the block is neither downloaded nor loaded and a scan report has
//! no `routing`. On, it runs on L1 after the rules and before the L1 models
//! and changes no rule result.

mod markers;
mod model;
mod py;
mod segments;
mod structure;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::detectors::facts_common::block::BlockFile;
pub use markers::markers;
pub use model::{OrcaBlock, OrcaProbabilities};
pub use segments::{cues, split, CUES};
pub use structure::{struct_features, STRUCT_FEATURES};

/// The `routing` key of a [`ScannerConfig`](crate::ScannerConfig): Orca Sonar
/// Commander on or off, and its block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    /// Run Orca on every scanned text. Default: off.
    #[serde(default)]
    pub enabled: bool,
    /// The `orca-sonar` block file (`block.safetensors`); unset takes Orca's
    /// block below the model cache root ([`crate::warmup::orca_block_path`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_path: Option<PathBuf>,
    /// sha256 of the block file. Default: the pinned release,
    /// [`ORCA_BLOCK_SHA256`](crate::warmup::ORCA_BLOCK_SHA256).
    #[serde(default = "pinned_block")]
    pub block_sha256: String,
}

fn pinned_block() -> String {
    crate::warmup::ORCA_BLOCK_SHA256.to_string()
}

impl Default for RoutingConfig {
    /// Off, the pinned release below the model cache root.
    fn default() -> Self {
        Self {
            enabled: false,
            block_path: None,
            block_sha256: pinned_block(),
        }
    }
}

impl RoutingConfig {
    /// Whether this is the default config (written out only when not).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The block file: `block_path`, else Orca's block below the model cache
    /// root `root` (unset: the default cache root).
    pub fn path(&self, root: Option<&Path>) -> Result<PathBuf, String> {
        crate::warmup::bundle_dir_or_default(
            self.block_path.as_deref(),
            root,
            crate::warmup::orca_block_path,
        )
        .map_err(|error| error.to_string())
    }

    /// The block this config names, read and checked against its pin once
    /// per process ([`crate::shared_models::shared`]).
    pub fn load(&self) -> Result<Arc<OrcaBlock>, String> {
        let path = self.path(None)?;
        crate::shared_models::shared(&format!("{}|{}", path.display(), self.block_sha256), || {
            OrcaBlock::read(&BlockFile::open(&path, Some(&self.block_sha256))?)
        })
    }
}

/// Orca's answer for one text: the scan report's `routing`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Routing {
    pub labels: RoutingLabels,
    /// Probabilities, rounded to 4 decimals.
    pub p: RoutingProbabilities,
}

/// What kind of text it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingLabels {
    /// One to three topics in class order, at least the most likely one.
    pub topics: Vec<String>,
    /// The document type (`user_request`, `message`, `contract_policy`, ...).
    pub form: String,
    /// Whether a request carries a pasted document.
    pub contains_document: bool,
    /// The layout (`tool_json`, `email`, `code`, `prose`, `chat_web`).
    pub format: String,
    /// How it looks to a machine (`code`, `terminal`, `html`, `other`).
    pub surface: String,
    /// Formats with a fixed look that make up most of the text: `diff`,
    /// `skill_file`, `tool_description`, `json`, `xml`, `csv`; often empty.
    pub markers: Vec<String>,
}

/// The probabilities behind [`RoutingLabels`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoutingProbabilities {
    /// Per topic.
    pub topics: BTreeMap<String, f64>,
    /// Of the chosen form.
    pub form: f64,
    pub contains_document: f64,
    /// Per layout.
    pub format: BTreeMap<String, f64>,
    /// Per surface.
    pub surface: BTreeMap<String, f64>,
}

/// A tiny synthetic `orca-sonar` block for tests: one topic, the three
/// forms that open the document look, one format and surface; zero weights,
/// so every text gets the same answer (`contains_document` from a one-leaf
/// forest of value 2).
#[cfg(test)]
pub(crate) fn synthetic_block() -> Vec<u8> {
    use crate::detectors::facts_common::block::test_block;
    let f32s = |values: &[f32]| {
        values
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let f64s = |values: &[f64]| {
        values
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let leaf = |value: f64| f64s(&[-1.0, 0.0, 0.0, 0.0, value]);
    let config = serde_json::json!({
        "vocab": {"word": ["hello"], "char": [" h"]},
        "word_ngram": [1, 2], "char_ngram": [2, 3],
        "topics": ["a"], "forms": ["user_request", "message", "structured_data"],
        "kinds": ["prose"], "surfaces": ["other"],
        "heads": [
            {"name": "topics", "offset": 0, "kind": "sigmoid", "classes": [0]},
            {"name": "contains_document", "offset": 1, "kind": "sigmoid"},
            {"name": "form", "offset": 2, "kind": "softmax", "classes": [0, 1, 2]},
            {"name": "format", "offset": 5, "kind": "softmax", "classes": [0]},
            {"name": "surface", "offset": 6, "kind": "softmax", "classes": [0]},
            {"name": "document", "offset": 7, "kind": "sigmoid"},
        ],
        "maxc": 7000, "len_cap": 7000, "topic_thr": [0.5], "doc_thr": 0.5, "doc_gate": 0.0,
        "forests": {
            "topic0": {"roots": [0], "num_class": 1},
            "format": {"roots": [0], "num_class": 1, "classes": [0]},
            "document": {"roots": [0], "num_class": 1},
        },
        "n_struct": STRUCT_FEATURES,
    })
    .to_string();
    let rows = 2 + STRUCT_FEATURES;
    test_block(
        &[("block", "orca-sonar"), ("config", &config)],
        &[
            ("word_idf", "F32", vec![1], f32s(&[1.0])),
            ("char_idf", "F32", vec![1], f32s(&[1.0])),
            ("weights", "F32", vec![rows, 8], f32s(&vec![0.0; rows * 8])),
            ("intercepts", "F32", vec![8], f32s(&[0.0; 8])),
            (
                "struct_mean",
                "F64",
                vec![STRUCT_FEATURES],
                f64s(&[0.0; STRUCT_FEATURES]),
            ),
            (
                "struct_scale",
                "F64",
                vec![STRUCT_FEATURES],
                f64s(&[1.0; STRUCT_FEATURES]),
            ),
            ("forest_topic0", "F64", vec![1, 5], leaf(0.0)),
            ("forest_format", "F64", vec![1, 5], leaf(0.0)),
            ("forest_document", "F64", vec![1, 5], leaf(2.0)),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_is_off_by_default_and_reads_back() {
        let config: RoutingConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(!config.enabled && config.is_default());
        assert_eq!(config.block_sha256, crate::warmup::ORCA_BLOCK_SHA256);
        let on: RoutingConfig =
            serde_json::from_value(serde_json::json!({"enabled": true})).unwrap();
        assert!(on.enabled && !on.is_default());
        assert_eq!(
            serde_json::from_value::<RoutingConfig>(serde_json::to_value(&on).unwrap()).unwrap(),
            on
        );
        assert!(
            serde_json::from_value::<RoutingConfig>(serde_json::json!({"enable": true})).is_err()
        );
    }

    /// The reference's features of edge texts and of the release goldens
    /// texts: `testdata/reference.jsonl` holds `struct_features.feats`,
    /// `doc_segments.split` and `cues` and `text_patterns.markers` of the
    /// pinned block's `block.py` for each text.
    #[test]
    fn featurizers_match_the_reference() {
        let close = |actual: &[f64], expected: &serde_json::Value, what: &str, text: &str| {
            let expected = expected.as_array().unwrap();
            assert_eq!(actual.len(), expected.len(), "{what} of {text:?}");
            for (index, (a, e)) in actual.iter().zip(expected).enumerate() {
                let e = e.as_f64().unwrap();
                assert!(
                    (a - e).abs() <= 1e-12 * e.abs().max(1.0),
                    "{what}[{index}] of {text:?}: {a} != {e}"
                );
            }
        };
        let mut rows = 0;
        for line in include_str!("testdata/reference.jsonl").lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let text = row["text"].as_str().unwrap();
            close(&struct_features(text), &row["feats"], "feats", text);
            close(&cues(text), &row["cues"], "cues", text);
            let parts: Vec<&str> = row["split"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap())
                .collect();
            assert_eq!(split(text).to_vec(), parts, "split of {text:?}");
            let want: Vec<&str> = row["markers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m.as_str().unwrap())
                .collect();
            assert_eq!(markers(text), want, "markers of {text:?}");
            rows += 1;
        }
        assert_eq!(rows, 64);
    }

    #[test]
    fn synthetic_block_runs_every_head() {
        let block = BlockFile::from_bytes(&synthetic_block(), "orca").unwrap();
        let orca = OrcaBlock::read(&block).unwrap();
        let routing = orca.assess("hello world");
        assert_eq!(routing.labels.topics, ["a"]);
        assert_eq!(routing.labels.form, "user_request");
        assert!(routing.labels.contains_document);
        assert_eq!(
            (
                routing.labels.format.as_str(),
                routing.labels.surface.as_str()
            ),
            ("prose", "other")
        );
        assert!(routing.labels.markers.is_empty());
        assert_eq!(routing.p.contains_document, 0.8808);
        assert_eq!(routing.p.form, 0.3333);
        assert_eq!(routing.p.topics["a"], 0.5);
        // Another block type is refused.
        let mut other = synthetic_block();
        let at = other.windows(10).position(|w| w == b"orca-sonar").unwrap();
        other[at..at + 4].copy_from_slice(b"orcX");
        assert!(OrcaBlock::read(&BlockFile::from_bytes(&other, "x").unwrap()).is_err());
    }

    #[test]
    fn a_missing_block_is_a_load_error() {
        let config = RoutingConfig {
            enabled: true,
            block_path: Some(std::env::temp_dir().join("no-such-orca-block.safetensors")),
            ..RoutingConfig::default()
        };
        assert!(config.load().is_err());
    }
}
