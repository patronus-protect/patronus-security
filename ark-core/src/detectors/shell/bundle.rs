// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cat's release: one `cat-shell` block file (`block.safetensors`,
//! `patronus.block/1`), read only after its sha256 matches the pin the
//! runtime embeds next to the release revision. The block holds the model
//! JSON without its weights, the gated policy levels and the policies (the
//! core tier `core.cedar`, the translated DefenseClaw rules `dc_rules.json`)
//! as metadata, the weights as an `F64` tensor. The rules must match the
//! `dc_rules_sha256` the same block records, and the shell vocabulary its
//! `block.py` embeds must equal the copy compiled into this runtime: the
//! parser reads it.

use std::collections::HashMap;
use std::path::Path;

use super::model::SHELL_MODEL;
use super::vocab::VOCAB_CSV;
use crate::detectors::facts_common::block::BlockFile;
use crate::detectors::facts_common::model::TfidfLrModel;

/// Block type of Cat's release.
pub(crate) const SHELL_BLOCK_KIND: &str = "cat-shell";

/// The verified contents of a block.
pub(crate) struct Bundle {
    pub model: TfidfLrModel,
    /// Policy id -> `block` | `ask` | `rejected`, from the release's gate.
    pub levels: HashMap<String, String>,
    /// The core-tier policies (`core.cedar`).
    pub core: String,
    /// The translated DefenseClaw rules (`dc_rules.json`).
    pub dc_rules: String,
}

/// Load the `cat-shell` block file `path`; `sha256` pins the file.
pub(crate) fn load(path: &Path, sha256: Option<&str>) -> Result<Bundle, String> {
    load_block(&BlockFile::open(path, sha256)?)
}

fn load_block(block: &BlockFile) -> Result<Bundle, String> {
    block.require_kind(SHELL_BLOCK_KIND)?;
    let dc_rules = block.meta("dc_rules.json")?;
    block.require_embedded("dc_rules_sha256", dc_rules)?;
    block.require_embedded("shell_vocab_sha256", VOCAB_CSV)?;
    let mut model: serde_json::Value = serde_json::from_str(block.meta("model")?)
        .map_err(|error| format!("block model: {error}"))?;
    let (weights, _) = block.f64s("weights")?;
    model["weights"] = serde_json::Value::from(weights);
    let bytes = serde_json::to_vec(&model).map_err(|error| error.to_string())?;
    let levels = serde_json::from_str(block.meta("policy_levels")?)
        .map_err(|error| format!("block policy levels: {error}"))?;
    Ok(Bundle {
        model: TfidfLrModel::from_json_slice(&bytes, SHELL_MODEL)?,
        levels,
        core: block.meta("core.cedar")?.to_string(),
        dc_rules: dc_rules.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::facts_common::block::test_block;
    use crate::detectors::shell::testing::write_synthetic_block;

    #[test]
    fn loads_only_the_pinned_cat_block() {
        let dir = std::env::temp_dir().join(format!("patronus_cat_block_{}", std::process::id()));
        let path = dir.join("block.safetensors");
        let pin = write_synthetic_block(&path).unwrap();
        let bundle = load(&path, Some(&pin)).unwrap();
        assert!(!bundle.levels.is_empty());
        assert_eq!(bundle.core, crate::detectors::shell::testing::CORE_POLICIES);
        assert!(load(&path, Some(&"0".repeat(64)))
            .err()
            .unwrap()
            .contains("is not the pinned block"));
        // A directory is not a block: the release-directory format is gone.
        assert!(load(&dir, None).is_err());
        let tool = test_block(&[("block", "tool-call")], &[]);
        std::fs::write(&path, tool).unwrap();
        assert!(load(&path, None)
            .err()
            .unwrap()
            .contains("not \"cat-shell\""));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
