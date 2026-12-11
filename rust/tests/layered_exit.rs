// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit engine on two tiny encoders of different width, depth and exits
//! (`scripts/l3_early_exit/tiny_encoder.py`) with their small packages
//! (`scripts/ntdb_layered/tiny_package.py`, whose operating points force every chunk through
//! the engine: `continue`, or `exit_at_<layer>`).
#![cfg(feature = "l3-early-exit")]

use std::path::{Path, PathBuf};

use ort::value::Tensor;
use patronus_ark::ml::l3_early_exit::{load_session, TokenBatch};
use patronus_ark::ml::layered_exit::{ChunkLogits, LayeredExitEngine};
use patronus_ark_core::aggregation::ClassPool;

/// The two encoders: fixture directory, exits after layer 0, layer count.
const ENCODERS: [(&str, &[usize], usize); 2] = [
    ("l3_early_exit", &[2, 4], 6),
    ("l3_early_exit_wide", &[3, 5, 7], 9),
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn engine(name: &str, with_l3: bool) -> LayeredExitEngine {
    let model = fixture(name).join("model.onnx");
    LayeredExitEngine::load(
        &fixture(name).join("package"),
        with_l3.then_some(model.as_path()),
        1,
    )
    .unwrap()
}

/// Five chunks of up to 7 tokens, two of them padded.
fn batch() -> TokenBatch {
    let lengths = [7, 3, 7, 5, 1];
    let sequence = 7;
    let mut input_ids = Vec::new();
    let mut attention_mask = Vec::new();
    for (row, length) in lengths.iter().enumerate() {
        for token in 0..sequence {
            let real = token < *length;
            input_ids.push(if real {
                (row * 13 + token * 5) as i64 % 63 + 1
            } else {
                0
            });
            attention_mask.push(i64::from(real));
        }
    }
    TokenBatch {
        input_ids,
        attention_mask,
        rows: lengths.len(),
        sequence,
    }
}

/// The whole model's logits per chunk.
fn model_logits(name: &str, batch: &TokenBatch) -> Vec<[f64; 2]> {
    let mut session = load_session(&fixture(name).join("model.onnx"), 1).unwrap();
    let shape = [batch.rows, batch.sequence];
    let outputs = session
        .run(ort::inputs![
            "input_ids" => Tensor::from_array((shape, batch.input_ids.clone())).unwrap(),
            "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone())).unwrap(),
        ])
        .unwrap();
    let (_shape, values) = outputs["logits"].try_extract_tensor::<f32>().unwrap();
    values
        .chunks(2)
        .map(|row| [f64::from(row[0]), f64::from(row[1])])
        .collect()
}

fn assert_close(actual: [f64; 2], expected: [f64; 2]) {
    for (actual, expected) in actual.iter().zip(expected) {
        assert!(
            (actual - expected).abs() <= 1e-5 * expected.abs().max(1.0),
            "{actual} != {expected}"
        );
    }
}

/// With every promoter letting the chunks go on, each chunk runs the whole model and the
/// document is the model's own answer: its logits pooled class-wise with its smoothmax.
#[test]
fn without_an_exit_the_document_is_the_models_own_answer() {
    for (name, _, layers) in ENCODERS {
        let batch = batch();
        let mut engine = engine(name, true);
        let chunks = engine.chunks(&batch, "continue").unwrap();
        let expected = model_logits(name, &batch);
        let mut pool = ClassPool::new(0.1);
        for (chunk, logits) in chunks.iter().zip(&expected) {
            assert_eq!(chunk.layer, layers, "{name}");
            assert_close(chunk.logits, *logits);
            pool.push(*logits).unwrap();
        }
        let document = engine.document(&chunks, 0.1, "continue").unwrap();
        assert!((document.logit - pool.logit().unwrap()).abs() < 1e-5);
        assert!((document.probability - pool.probability().unwrap()).abs() < 1e-6);
        assert_eq!(document.threshold, 0.5);
        assert_eq!(document.matched, document.probability > 0.5);
    }
}

/// Every chunk leaves at the exit its operating point forces, with its heads' log odds.
#[test]
fn chunks_leave_at_each_exit_of_each_model() {
    for (name, exits, _) in ENCODERS {
        let batch = batch();
        let mut engine = engine(name, true);
        for layer in std::iter::once(0).chain(exits.iter().copied()) {
            let chunks = engine.chunks(&batch, &format!("exit_at_{layer}")).unwrap();
            assert_eq!(chunks.len(), batch.rows);
            assert!(
                chunks
                    .iter()
                    .all(|chunk| chunk.layer == layer && chunk.logits.iter().all(|v| v.is_finite())),
                "{name} at {layer}: {chunks:?}"
            );
        }
    }
}

/// L2 without L3: every chunk leaves at layer 0, whatever the promoter says, with the same
/// values as a chunk that leaves there with the encoder loaded.
#[test]
fn without_l3_every_chunk_leaves_at_layer_zero() {
    for (name, _, _) in ENCODERS {
        let batch = batch();
        let mut l2_only = engine(name, false);
        assert!(!l2_only.has_encoder());
        let alone: Vec<ChunkLogits> = l2_only.chunks(&batch, "continue").unwrap();
        let with_l3 = engine(name, true).chunks(&batch, "exit_at_0").unwrap();
        assert_eq!(alone.len(), batch.rows);
        for (alone, with_l3) in alone.iter().zip(&with_l3) {
            assert_eq!(alone.layer, 0);
            assert_close(alone.logits, with_l3.logits);
        }
        assert!(l2_only.document(&alone, 0.1, "continue").is_ok());
        assert!(l2_only.document(&alone, 0.1, "unknown").is_err());
        assert!(l2_only.document(&[], 0.1, "continue").is_err());
    }
}
