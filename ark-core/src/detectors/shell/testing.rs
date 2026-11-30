// SPDX-License-Identifier: MIT OR Apache-2.0
//! A synthetic `cat-shell` block for tests: a tiny model, the release's gated
//! policy levels and its policies (the fixtures `testdata/core.cedar` and
//! `testdata/dc_rules.json`, copies of the published block's metadata), in
//! the block format of the published release.

use std::path::Path;

use super::bundle::SHELL_BLOCK_KIND;
use super::vocab::VOCAB_CSV;
use crate::detectors::facts_common::block::test_block;
use crate::detectors::facts_common::bundle::sha256_hex;

/// Gated policy levels of the K26 release (`policy_levels`).
pub const POLICY_LEVELS_JSON: &str = include_str!("testdata/policy_levels.json");
/// Cat's core policies as the published block carries them (`core.cedar`).
pub const CORE_POLICIES: &str = include_str!("testdata/core.cedar");
/// The translated DefenseClaw rules as the published block carries them
/// (`dc_rules.json`).
pub const DC_RULES_JSON: &str = include_str!("testdata/dc_rules.json");
const SYNTHETIC_MODEL_JSON: &str = include_str!("testdata/synthetic_model.json");

/// The bytes of the synthetic block.
pub fn synthetic_block() -> Vec<u8> {
    let mut model: serde_json::Value =
        serde_json::from_str(SYNTHETIC_MODEL_JSON).expect("synthetic model JSON");
    let weights: Vec<u8> = model["weights"]
        .as_array()
        .expect("synthetic model weights")
        .iter()
        .flat_map(|w| w.as_f64().expect("weight").to_le_bytes())
        .collect();
    let count = weights.len() / 8;
    model
        .as_object_mut()
        .expect("synthetic model object")
        .remove("weights");
    test_block(
        &[
            ("block", SHELL_BLOCK_KIND),
            ("model", &model.to_string()),
            ("policy_levels", POLICY_LEVELS_JSON),
            ("core.cedar", CORE_POLICIES),
            ("dc_rules.json", DC_RULES_JSON),
            ("dc_rules_sha256", &sha256_hex(DC_RULES_JSON.as_bytes())),
            ("shell_vocab_sha256", &sha256_hex(VOCAB_CSV.as_bytes())),
        ],
        &[("weights", "F64", vec![count], weights)],
    )
}

/// Write the synthetic block to `path` (creating its directory) and return
/// its sha256, the pin to load it with.
pub fn write_synthetic_block(path: &Path) -> std::io::Result<String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let bytes = synthetic_block();
    std::fs::write(path, &bytes)?;
    Ok(sha256_hex(&bytes))
}
