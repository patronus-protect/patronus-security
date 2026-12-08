// SPDX-License-Identifier: GPL-3.0-only
//! Early exits inside the L3 encoder on the tiny segmented fixture
//! (`scripts/l3_early_exit/tiny_encoder.py`; exits after layers 2 and 4 of 6).
#![cfg(feature = "l3-early-exit")]

use std::path::{Path, PathBuf};

use ort::value::Tensor;
use patronus_ark::ml::l3_early_exit::{
    load_session, ExitDecider, ExitOutcome, SegmentedEncoder, TokenBatch,
};
use patronus_ark::ml::ntdb_executor::NtdbResult;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l3_early_exit")
}

/// Five texts of up to 7 tokens, two of them padded.
fn batch() -> TokenBatch {
    let lengths = [7, 3, 7, 5, 1];
    let sequence = 7;
    let mut input_ids = Vec::new();
    let mut attention_mask = Vec::new();
    for (row, length) in lengths.iter().enumerate() {
        for token in 0..sequence {
            let real = token < *length;
            input_ids.push(if real {
                (row * 11 + token * 7) as i64 % 63 + 1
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

fn monolithic_logits(batch: &TokenBatch) -> Vec<Vec<f32>> {
    let mut session = load_session(&fixture().join("model.onnx"), 1).unwrap();
    let shape = [batch.rows, batch.sequence];
    let outputs = session
        .run(ort::inputs![
            "input_ids" => Tensor::from_array((shape, batch.input_ids.clone())).unwrap(),
            "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone())).unwrap(),
        ])
        .unwrap();
    let (_shape, values) = outputs["logits"].try_extract_tensor::<f32>().unwrap();
    values
        .chunks(values.len() / batch.rows)
        .map(<[f32]>::to_vec)
        .collect()
}

fn full_logits(outcome: &ExitOutcome) -> &[f32] {
    match outcome {
        ExitOutcome::Full { logits } => logits,
        other => panic!("expected the full model, got {other:?}"),
    }
}

fn assert_close(left: &[f32], right: &[f32]) {
    assert_eq!(left.len(), right.len());
    for (a, b) in left.iter().zip(right) {
        assert!((a - b).abs() <= 1e-5, "{left:?} != {right:?}");
    }
}

#[test]
fn exit_layers_come_from_the_segment_manifest() {
    let encoder = SegmentedEncoder::load(&fixture().join("segments"), 1).unwrap();
    assert_eq!(encoder.exit_layers(), &[2, 4]);
    assert_eq!(encoder.hidden_size(), 8);
}

#[test]
fn without_an_exit_the_logits_equal_the_monolithic_model() {
    let batch = batch();
    let mut encoder = SegmentedEncoder::load(&fixture().join("segments"), 1).unwrap();
    let mut layers = Vec::new();
    let mut never = |layer: usize, _pooled: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        layers.push((layer, rows));
        Ok(vec![false; rows])
    };
    let outcomes = encoder.run(&batch, &[false; 5], &mut never).unwrap();
    assert_eq!(layers, vec![(2, 5), (4, 5)]);
    for (outcome, expected) in outcomes.iter().zip(monolithic_logits(&batch)) {
        assert_close(full_logits(outcome), &expected);
    }
}

#[test]
fn decided_rows_leave_the_batch_and_the_rest_continue_from_the_same_state() {
    let batch = batch();
    let mut encoder = SegmentedEncoder::load(&fixture().join("segments"), 1).unwrap();
    let mut calls = Vec::new();
    // Layer 2 decides the first and third remaining rows, layer 4 the first remaining one.
    let mut decider = |layer: usize, pooled: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        assert_eq!(pooled.len(), rows * 8);
        calls.push((layer, rows));
        Ok((0..rows)
            .map(|row| match layer {
                2 => row == 0 || row == 2,
                _ => row == 0,
            })
            .collect())
    };
    // Row 1 is decided by the L2 and never enters the encoder.
    let outcomes = encoder
        .run(&batch, &[false, true, false, false, false], &mut decider)
        .unwrap();
    assert_eq!(calls, vec![(2, 4), (4, 2)]);
    assert_eq!(outcomes[0], ExitOutcome::Exited { layer: 2 });
    assert_eq!(outcomes[1], ExitOutcome::Exited { layer: 0 });
    assert_eq!(outcomes[3], ExitOutcome::Exited { layer: 2 });
    assert_eq!(outcomes[2], ExitOutcome::Exited { layer: 4 });
    let expected = monolithic_logits(&batch);
    assert_close(full_logits(&outcomes[4]), &expected[4]);
}

#[test]
fn rows_decided_by_the_l2_skip_the_encoder() {
    let batch = batch();
    let mut encoder = SegmentedEncoder::load(&fixture().join("segments"), 1).unwrap();
    let mut unused = |_: usize, _: Vec<f32>, _: usize| -> NtdbResult<Vec<bool>> {
        panic!("no row reaches an exit")
    };
    let outcomes = encoder.run(&batch, &[true; 5], &mut unused).unwrap();
    assert!(outcomes
        .iter()
        .all(|outcome| *outcome == ExitOutcome::Exited { layer: 0 }));
}

#[test]
fn a_head_with_the_wrong_number_of_decisions_is_an_error() {
    let batch = batch();
    let mut encoder = SegmentedEncoder::load(&fixture().join("segments"), 1).unwrap();
    let mut short = |_: usize, _: Vec<f32>, _: usize| -> NtdbResult<Vec<bool>> { Ok(vec![true]) };
    assert!(encoder.run(&batch, &[false; 5], &mut short).is_err());
}

/// Decides every row at the exits it has enabled.
struct OnlyAt {
    layer: usize,
    calls: Vec<usize>,
}

impl ExitDecider for OnlyAt {
    fn decide(&mut self, layer: usize, _pooled: Vec<f32>, rows: usize) -> NtdbResult<Vec<bool>> {
        self.calls.push(layer);
        Ok(vec![true; rows])
    }

    fn enabled(&self, layer: usize) -> bool {
        layer == self.layer
    }
}

#[test]
fn a_disabled_exit_is_not_scored() {
    let batch = batch();
    let mut encoder = SegmentedEncoder::load(&fixture().join("segments"), 1).unwrap();
    let mut head = OnlyAt {
        layer: 4,
        calls: Vec::new(),
    };
    let outcomes = encoder.run(&batch, &[false; 5], &mut head).unwrap();
    assert_eq!(head.calls, vec![4]);
    assert!(outcomes
        .iter()
        .all(|outcome| *outcome == ExitOutcome::Exited { layer: 4 }));
}
