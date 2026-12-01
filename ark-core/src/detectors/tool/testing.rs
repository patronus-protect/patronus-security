// SPDX-License-Identifier: MIT OR Apache-2.0
//! A synthetic `tool-call` block for tests: a tiny model (one token and one
//! `char_wb` feature; `paw` read/send and the `sinks:message` head) with the
//! compiled-in Cedar schema and the core policies of the fixture
//! `testdata/core.cedar` (a copy of the published block's), in the block
//! format of the published release.

use std::path::Path;

use super::policies::SCHEMA;
use crate::detectors::facts_common::block::test_block;
use crate::detectors::facts_common::bundle::sha256_hex;

/// Husky's core policies as the published block carries them (`core.cedar`).
pub const CORE_POLICIES: &str = include_str!("testdata/core.cedar");

fn f32_bytes(values: &[f32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// The bytes of the synthetic block. A tool named `send` gets `paw` send
/// and the `message` sink.
pub fn synthetic_block() -> Vec<u8> {
    let config = serde_json::json!({
        "tok_vocab": ["N:send"], "char_vocab": [" se"], "char_ngram": [3, 3], "n_outputs": 3,
        "features": {"facts": false, "verbs": false},
        "heads": [
            {"name": "paw", "kind": "softmax", "offset": 0, "classes": ["read", "send"]},
            {"name": "sinks:message", "kind": "sigmoid", "offset": 2, "threshold": 0.5}
        ]
    });
    test_block(
        &[
            ("block", "tool-call"),
            ("facts", super::BLOCK_FACTS),
            ("config", &config.to_string()),
            ("schema.cedarschema", SCHEMA),
            ("core.cedar", CORE_POLICIES),
            (
                "shell_vocab_sha256",
                &sha256_hex(crate::detectors::shell::vocab::VOCAB_CSV.as_bytes()),
            ),
        ],
        &[
            ("intercepts", "F32", vec![3], f32_bytes(&[0.0, 0.0, -1.0])),
            ("tok_idf", "F32", vec![1], f32_bytes(&[1.0])),
            ("char_idf", "F32", vec![1], f32_bytes(&[1.0])),
            (
                "weights",
                "F32",
                vec![2, 3],
                f32_bytes(&[0.0, 4.0, 3.0, 0.0, 0.0, 0.0]),
            ),
        ],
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
