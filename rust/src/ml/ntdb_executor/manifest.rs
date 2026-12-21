// SPDX-License-Identifier: AGPL-3.0-only
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::{ntdb_error, NtdbResult};

use crate::ml::tokenizer::CONTENT_TOKENS;

pub fn parse_package_manifest(json: &str) -> serde_json::Result<PackageManifest> {
    serde_json::from_str(&finite_json(json))
}

/// `json` with the non-finite numbers older NTDB manifests write
/// (`Infinity`, `-Infinity`, `NaN`) as `null`, which plain JSON accepts: each
/// bare token outside a string, in any position; strings stay as they are.
pub(crate) fn finite_json(json: &str) -> String {
    const NON_FINITE: [&str; 3] = ["-Infinity", "Infinity", "NaN"];
    let mut out = String::with_capacity(json.len());
    let (mut in_string, mut escaped) = (false, false);
    let mut at = 0;
    while let Some(c) = json[at..].chars().next() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
        } else if let Some(token) = NON_FINITE
            .iter()
            .find(|token| json[at..].starts_with(**token))
        {
            out.push_str("null");
            at += token.len();
            continue;
        }
        out.push(c);
        at += c.len_utf8();
    }
    out
}

#[derive(Debug, Deserialize)]
pub struct PackageManifest {
    pub format: String,
    pub version: u32,
    pub runtime_contract: String,
    pub name: Option<String>,
    pub task: TaskManifest,
    pub chunk_size: usize,
    pub tokenizer_dir: String,
    pub minilm: MiniLmManifest,
    pub runtime: RuntimeContract,
    #[serde(default)]
    pub joint_v3: Option<JointV3Manifest>,
}

impl PackageManifest {
    pub fn normalize_runtime_defaults(&mut self) {
        self.chunk_size = CONTENT_TOKENS;
        self.minilm.content_tokens_per_chunk = CONTENT_TOKENS;
    }

    pub fn validate(&self) -> NtdbResult<()> {
        if self.format != "ntdb_model_package" || self.version != 4 {
            return Err(ntdb_error(format!(
                "only NTDB package v4 is supported, got {} v{}",
                self.format, self.version
            )));
        }
        if !self.minilm.is_l3_tokenizer_compatible() {
            return Err(ntdb_error("NTDB v4 requires the compact mmBERT tokenizer"));
        }
        // Existing v4 exports describe 256 content tokens. Runtime preparation
        // consistently reserves the two model positions for BOS/EOS.
        if ![CONTENT_TOKENS, 256].contains(&self.chunk_size) {
            return Err(ntdb_error("unsupported NTDB v4 chunk size"));
        }
        self.validate_joint_v3()
    }

    fn validate_joint_v3(&self) -> NtdbResult<()> {
        let joint = self
            .joint_v3
            .as_ref()
            .ok_or_else(|| ntdb_error("NTDB package v4 is missing joint_v3"))?;
        // The runtime contract of v4 packages (layered-exit packages are v6, see
        // `crate::ml::layered::manifest`); deprecated for injection, where the layered-exit
        // package replaces it ([`deprecated_contract_notice`]). Every v4 release is exported with the same recipe and must keep it: the `document_decision` block
        // (union_l2_l3 thresholds, checked below) and the per-chunk promoter
        // operating points `utility_promote` / `best_promote`, each naming its
        // gate: `direct_actionable` (`direct_actionable_gate`) or
        // `factorized_actionable` (`disagreement_gate` × `pre_l3_benefit_gate`),
        // all LightGBM on the one shared L2's features. A package that declares
        // another contract or lacks these fields is a broken export, not a new
        // runtime to port: fix the export (as for the v2.2 small package, 2026-11-24).
        if self.runtime_contract != JOINT_V3_CONTRACT {
            return Err(ntdb_error(format!(
                "unsupported NTDB package v4 runtime contract: {}",
                self.runtime_contract
            )));
        }
        if self.task.labels.is_empty() {
            return Err(ntdb_error("NTDB package task labels must not be empty"));
        }
        if self.chunk_size != self.minilm.content_tokens_per_chunk {
            return Err(ntdb_error(format!(
                "NTDB chunk_size mismatch: manifest {} vs encoder {}",
                self.chunk_size, self.minilm.content_tokens_per_chunk
            )));
        }
        if !self
            .runtime
            .shared_preprocessing
            .iter()
            .any(|stage| stage == "tokenization")
        {
            return Err(ntdb_error("NTDB package must declare shared tokenization"));
        }
        if joint.heads.is_empty()
            || joint.neural_stack.head_order.len() != joint.heads.len()
            || joint.neural_stack.head_order.len() != joint.neural_stack.head_class_counts.len()
        {
            return Err(ntdb_error(
                "NTDB package v4 neural head order does not match its heads",
            ));
        }
        if joint.neural_stack.promoter_feature_dim != joint.promoter.feature_dim {
            return Err(ntdb_error(
                "NTDB package v4 promoter feature dimensions are inconsistent",
            ));
        }
        if joint.document_decision.score != "best_non_default_class_score_minus_default_class_score"
            || joint.document_decision.comparison != ">= threshold means non-default risk class"
            || joint.document_decision.default_mode != "union_l2_l3"
        {
            return Err(ntdb_error(
                "NTDB package v4 document decision contract is unsupported",
            ));
        }
        for mode in ["l2_only", "l3_only", "union_l2_l3"] {
            if !joint.document_decision.modes.contains_key(mode) {
                return Err(ntdb_error(format!(
                    "NTDB package v4 is missing document mode {mode}"
                )));
            }
        }
        for head_id in &joint.neural_stack.head_order {
            if !joint.heads.iter().any(|head| &head.id == head_id) {
                return Err(ntdb_error(format!(
                    "NTDB package v4 neural stack references missing head {head_id}"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
pub struct MiniLmManifest {
    pub embedding_matrix_file: String,
    pub vocab_size: usize,
    pub embedding_dim: usize,
    pub content_tokens_per_chunk: usize,
    pub source_model_path: Option<String>,
    pub model: Option<String>,
    pub tokenizer_family: Option<String>,
}

impl MiniLmManifest {
    pub fn is_l3_tokenizer_compatible(&self) -> bool {
        self.tokenizer_family
            .as_deref()
            .is_some_and(|family| family.eq_ignore_ascii_case("mmbert"))
    }

    pub fn shared_embedder_identity(&self) -> Option<&str> {
        self.model
            .as_deref()
            .or(self.source_model_path.as_deref())
            .filter(|identity| !identity.trim().is_empty())
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TaskManifest {
    #[serde(rename = "type")]
    pub kind: String,
    pub labels: Vec<String>,
    #[serde(default)]
    pub no_risk_class: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct JointV3Manifest {
    pub neural_stack: JointV3NeuralStackManifest,
    pub heads: Vec<JointV3HeadManifest>,
    pub promoter: JointV3PromoterManifest,
    pub document_decision: JointV3DocumentDecisionManifest,
}

#[derive(Debug, Deserialize)]
pub struct JointV3NeuralStackManifest {
    pub onnx: String,
    pub input_names: Vec<String>,
    pub head_order: Vec<String>,
    pub head_class_counts: Vec<usize>,
    pub promoter_feature_dim: usize,
}

#[derive(Debug, Deserialize)]
pub struct JointV3HeadManifest {
    pub id: String,
    pub frozen_lightgbm: String,
}

#[derive(Debug, Deserialize)]
pub struct JointV3PromoterManifest {
    pub scope: String,
    pub implementation: String,
    pub feature_dim: usize,
    pub models: HashMap<String, serde_json::Value>,
    pub operating_points: HashMap<String, JointV3PromoterOperatingPoint>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JointV3PromoterOperatingPoint {
    pub gate: String,
    #[serde(alias = "promoter_threshold")]
    pub promote_threshold: f32,
    pub aggregation: String,
    pub document_risk_margin_threshold: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JointV3DocumentDecisionManifest {
    pub score: String,
    pub comparison: String,
    pub default_mode: String,
    pub default_operating_point: String,
    pub modes: HashMap<String, JointV3DocumentModeManifest>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JointV3DocumentModeManifest {
    pub aggregation: String,
    pub operating_points: HashMap<String, JointV3DocumentOperatingPointManifest>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JointV3DocumentOperatingPointManifest {
    #[serde(alias = "document_risk_margin_threshold")]
    pub threshold: f32,
}

#[derive(Debug, Deserialize)]
pub struct JointV3GateManifest {
    pub lightgbm_model: Option<String>,
    pub metadata: String,
    pub n_features: usize,
}

#[derive(Debug, Deserialize)]
pub struct RuntimeContract {
    #[serde(default)]
    pub shared_preprocessing: Vec<String>,
    #[serde(default)]
    pub parallel_stages: Vec<String>,
    #[serde(default)]
    pub ordering: String,
}

/// The runtime contract of NTDB package v4 (joint v3 heads, chunk promoter, Union arbitration).
pub const JOINT_V3_CONTRACT: &str = "raw_text_to_joint_v3_chunk_promoter_union_v1";

/// The start-up notice for a package of `category` on a deprecated runtime contract: the v4
/// contract is deprecated for injection, whose layered-exit package (`layered_exit_v2`)
/// replaces it. It still loads and runs unchanged.
pub fn deprecated_contract_notice(category: &str, contract: &str) -> Option<String> {
    (category == "injection" && contract == JOINT_V3_CONTRACT).then(|| {
        format!(
            "the {category} NTDB package uses the deprecated runtime contract {contract}; \
             a layered-exit package (layered_exit_v2) replaces it"
        )
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_injection_v4_contract_is_deprecated() {
        assert!(
            super::deprecated_contract_notice("injection", super::JOINT_V3_CONTRACT)
                .unwrap()
                .contains("deprecated runtime contract")
        );
        assert!(super::deprecated_contract_notice("threat", super::JOINT_V3_CONTRACT).is_none());
        assert!(super::deprecated_contract_notice("injection", "layered_exit_v2").is_none());
    }

    use super::*;

    #[test]
    fn non_finite_numbers_become_null_outside_strings_only() {
        assert_eq!(
            finite_json(r#"{"a":Infinity,"b":-Infinity,"c":NaN}"#),
            r#"{"a":null,"b":null,"c":null}"#
        );
        assert_eq!(
            finite_json("[1, Infinity,-Infinity ,NaN]"),
            "[1, null,null ,null]"
        );
        assert_eq!(finite_json(r#"{"a": Infinity}"#), r#"{"a": null}"#);
        let strings = r#"{"note": "Infinity and -Infinity, NaN", "quoted": "a\"NaN", "é": "NaN"}"#;
        assert_eq!(finite_json(strings), strings);
        let parsed: serde_json::Value =
            serde_json::from_str(&finite_json(r#"{"x":[NaN,{"y":-Infinity}]}"#)).unwrap();
        assert_eq!(parsed, serde_json::json!({"x": [null, {"y": null}]}));
    }

    #[test]
    fn v4_exports_use_one_runtime_budget_and_v2_is_rejected() {
        let fixture = include_str!("../../../tests/fixtures/ntdb_v4.json");
        for exported in [254, 256] {
            let mut manifest = parse_package_manifest(fixture).unwrap();
            manifest.chunk_size = exported;
            manifest.minilm.content_tokens_per_chunk = exported;
            manifest.validate().unwrap();
            manifest.normalize_runtime_defaults();
            assert_eq!(manifest.chunk_size, CONTENT_TOKENS);
            assert_eq!(manifest.minilm.content_tokens_per_chunk, CONTENT_TOKENS);
            manifest.validate().unwrap();
        }
        let mut manifest = parse_package_manifest(fixture).unwrap();
        manifest.version = 2;
        assert!(manifest
            .validate()
            .unwrap_err()
            .to_string()
            .contains("only NTDB package v4"));
        manifest.version = 4;
        manifest.minilm.tokenizer_family = Some("ModernBERT".to_string());
        assert!(manifest.validate().is_err());
        manifest.minilm.tokenizer_family = Some("mmbert".to_string());
        manifest.chunk_size = 255;
        manifest.minilm.content_tokens_per_chunk = 255;
        assert!(manifest.validate().is_err());
        manifest.chunk_size = 254;
        manifest.minilm.content_tokens_per_chunk = 256;
        assert!(manifest.validate().is_err());
    }
}
