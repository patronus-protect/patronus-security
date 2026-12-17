// SPDX-License-Identifier: AGPL-3.0-only
//! Early exits inside the L3 encoder on the tiny fixture model
//! (`scripts/l3_early_exit/tiny_encoder.py`, 6 layers), cut at the token embeddings (exit 0)
//! and after layers 2 and 4.
#![cfg(feature = "l3-early-exit")]

use std::path::{Path, PathBuf};

use ort::value::Tensor;
use patronus_ark::ml::layered::encoder::{
    load_session, ExitDecider, ExitDecision, ExitOutcome, SegmentDevice, SegmentedEncoder,
    TokenBatch,
};
use patronus_ark::ml::ntdb_executor::NtdbResult;
use patronus_ark_core::{OnnxRuntimeOptions, ScanControl, ScanError};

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

/// The fixture's exits.
const EXITS: [usize; 3] = [0, 2, 4];

/// ONNX Runtime options with `intra_threads` threads per segment session.
fn threads(intra_threads: usize) -> OnnxRuntimeOptions {
    OnnxRuntimeOptions {
        intra_threads: Some(intra_threads),
        ..OnnxRuntimeOptions::default()
    }
}

/// The fixture encoder on the host.
fn fixture_encoder() -> SegmentedEncoder {
    SegmentedEncoder::load(
        &fixture().join("model.onnx"),
        &EXITS,
        threads(1),
        None,
        None,
    )
    .unwrap()
}

/// The logits of the whole fixture model in one session, the reference of the segments.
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

fn exited(layer: usize, result: Vec<f32>) -> ExitOutcome {
    ExitOutcome::Exited { layer, result }
}

fn full_logits(outcome: &ExitOutcome) -> &[f32] {
    match outcome {
        ExitOutcome::Full { logits } => logits,
        other => panic!("expected the full model, got {other:?}"),
    }
}

fn assert_close(left: &[f32], right: &[f32]) {
    assert_close_within(left, right, 0.0);
}

/// `left` within 1e-5 plus `relative` x |`right`| of `right`, value by value.
fn assert_close_within(left: &[f32], right: &[f32], relative: f32) {
    assert_eq!(left.len(), right.len());
    for (a, b) in left.iter().zip(right) {
        assert!(
            (a - b).abs() <= 1e-5 + relative * b.abs(),
            "{left:?} != {right:?}"
        );
    }
}

/// Relative tolerance of `device` against the CPU path: none on the CPU provider, 1e-2 on a GPU
/// (its kernels sum in another order, and CUDA computes the fp32 matrix products in TF32, with
/// a 10-bit mantissa).
fn relative_tolerance(device: SegmentDevice) -> f32 {
    if device == SegmentDevice::Cpu {
        0.0
    } else {
        1e-2
    }
}

#[test]
fn the_relative_tolerance_applies_to_gpus_only() {
    assert_close_within(&[1000.0], &[1000.0 + 9.0], 1e-2);
    assert_close_within(&[0.0], &[1e-5], 0.0);
    assert_eq!(relative_tolerance(SegmentDevice::Cpu), 0.0);
    assert_eq!(relative_tolerance(SegmentDevice::Cuda), 1e-2);
    let result = std::panic::catch_unwind(|| assert_close_within(&[1000.0], &[1000.01], 0.0));
    assert!(result.is_err());
}

#[test]
fn the_encoder_is_cut_at_the_given_exits() {
    let encoder = fixture_encoder();
    assert_eq!(encoder.exit_layers(), &EXITS);
    assert_eq!(encoder.hidden_size(), 8);
    // Exits must increase and lie below the model's 6 layers.
    for exits in [&[2, 0][..], &[0, 6], &[]] {
        assert!(SegmentedEncoder::load(
            &fixture().join("model.onnx"),
            exits,
            threads(1),
            None,
            None
        )
        .is_err());
    }
}

/// Exit 0 pools the token embeddings: the same rows of the embedding table give the same
/// pooled row, whatever follows them under the mask.
#[test]
fn exit_zero_is_the_masked_mean_of_the_token_embeddings() {
    let mut batch = batch();
    // Row 1 keeps three tokens; row 4 gets the same three and row 1's padding.
    let sequence = batch.sequence;
    let ids = batch.input_ids[sequence..2 * sequence].to_vec();
    let mask = batch.attention_mask[sequence..2 * sequence].to_vec();
    batch.input_ids[4 * sequence..].copy_from_slice(&ids);
    batch.attention_mask[4 * sequence..].copy_from_slice(&mask);
    // A padded token of row 4 differs from row 1's; the mask hides it.
    batch.input_ids[4 * sequence + 5] = 9;
    let mut encoder = fixture_encoder();
    let mut pooled_at_zero = vec![0.0; 5 * 8];
    let mut record =
        |layer: usize, pooled: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
            if layer == 0 {
                assert_eq!(pooled.len(), rows.len() * 8);
                for (position, row) in rows.iter().enumerate() {
                    pooled_at_zero[row * 8..(row + 1) * 8]
                        .copy_from_slice(&pooled[position * 8..(position + 1) * 8]);
                }
            }
            Ok(vec![Some(Vec::new()); rows.len()])
        };
    encoder
        .run(&batch, &mut record, &ScanControl::default())
        .unwrap();
    assert_close(&pooled_at_zero[8..16], &pooled_at_zero[32..40]);
    assert_ne!(pooled_at_zero[0..8], pooled_at_zero[8..16]);
}

#[test]
fn without_an_exit_the_logits_equal_the_monolithic_model() {
    let batch = batch();
    let mut encoder = fixture_encoder();
    let mut layers = Vec::new();
    let mut never =
        |layer: usize, _pooled: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
            layers.push((layer, rows.len()));
            Ok(vec![None; rows.len()])
        };
    let outcomes = encoder
        .run(&batch, &mut never, &ScanControl::default())
        .unwrap();
    // On the host each window runs on its own.
    assert_eq!(layers, [(0, 1), (2, 1), (4, 1)].repeat(batch.rows));
    let expected = monolithic_logits(&batch);
    for (outcome, expected) in outcomes.iter().zip(&expected) {
        assert_close(full_logits(outcome), expected);
    }
    // Without a decider the encoder gives the model's logits.
    for (logits, expected) in encoder
        .logits(&batch, &ScanControl::default())
        .unwrap()
        .iter()
        .zip(&expected)
    {
        assert_close(logits, expected);
    }
}

#[test]
fn decided_rows_leave_the_batch_and_the_rest_continue_from_the_same_state() {
    let batch = batch();
    let mut encoder = fixture_encoder();
    let mut calls = Vec::new();
    // Layer 0 decides row 1, layer 2 rows 0 and 3, layer 4 row 2.
    let mut decider =
        |layer: usize, pooled: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
            assert_eq!(pooled.len(), rows.len() * 8);
            calls.push((layer, rows.to_vec()));
            Ok(rows
                .iter()
                .map(|&row| {
                    let decided = match layer {
                        0 => row == 1,
                        2 => row == 0 || row == 3,
                        _ => row == 2,
                    };
                    decided.then(|| vec![layer as f32])
                })
                .collect())
        };
    let outcomes = encoder
        .run(&batch, &mut decider, &ScanControl::default())
        .unwrap();
    // On the host each window runs on its own, up to its exit.
    let expected_calls: Vec<(usize, Vec<usize>)> = [
        (0, 0),
        (2, 0),
        (0, 1),
        (0, 2),
        (2, 2),
        (4, 2),
        (0, 3),
        (2, 3),
        (0, 4),
        (2, 4),
        (4, 4),
    ]
    .into_iter()
    .map(|(layer, row)| (layer, vec![row]))
    .collect();
    assert_eq!(calls, expected_calls);
    // Each row leaves with its head's result.
    assert_eq!(outcomes[0], exited(2, vec![2.0]));
    assert_eq!(outcomes[1], exited(0, vec![0.0]));
    assert_eq!(outcomes[3], exited(2, vec![2.0]));
    assert_eq!(outcomes[2], exited(4, vec![4.0]));
    let expected = monolithic_logits(&batch);
    assert_close(full_logits(&outcomes[4]), &expected[4]);
}

#[test]
fn a_head_with_the_wrong_number_of_decisions_is_an_error() {
    let batch = batch();
    let mut encoder = fixture_encoder();
    let mut short = |_: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
        Ok(vec![Some(Vec::new()); rows.len() + 1])
    };
    assert!(encoder
        .run(&batch, &mut short, &ScanControl::default())
        .is_err());
}

#[test]
fn the_exit_head_scores_off_the_calling_thread() {
    let batch = batch();
    let mut encoder = fixture_encoder();
    let caller = std::thread::current().id();
    let mut threads = Vec::new();
    let mut decider = |_: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
        threads.push(std::thread::current().id());
        Ok(vec![None; rows.len()])
    };
    encoder
        .run(&batch, &mut decider, &ScanControl::default())
        .unwrap();
    assert_eq!(threads.len(), 3 * batch.rows);
    assert!(threads.iter().all(|thread| *thread != caller));
}

/// On a device the head decides on the calling thread before the next segment runs: no
/// segment runs speculatively there.
#[test]
fn on_a_device_the_exit_head_decides_before_the_next_segment() {
    let batch = batch();
    let mut encoder = device_encoder(SegmentDevice::Cpu);
    let caller = std::thread::current().id();
    let mut threads = Vec::new();
    let mut decider = |_: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
        threads.push(std::thread::current().id());
        Ok(vec![None; rows.len()])
    };
    encoder
        .run(&batch, &mut decider, &ScanControl::default())
        .unwrap();
    assert_eq!(threads, vec![caller; 3]);
}

#[test]
fn a_head_that_decides_every_row_stops_the_encoder() {
    let batch = batch();
    let mut encoder = fixture_encoder();
    let mut layers = Vec::new();
    let mut all = |layer: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
        layers.push(layer);
        Ok(vec![Some(Vec::new()); rows.len()])
    };
    let outcomes = encoder
        .run(&batch, &mut all, &ScanControl::default())
        .unwrap();
    assert_eq!(layers, vec![0; batch.rows]);
    assert!(outcomes
        .iter()
        .all(|outcome| *outcome == exited(0, Vec::new())));
    // The terminated speculative run leaves the encoder usable.
    let mut never = |_: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
        Ok(vec![None; rows.len()])
    };
    let outcomes = encoder
        .run(&batch, &mut never, &ScanControl::default())
        .unwrap();
    for (outcome, expected) in outcomes.iter().zip(monolithic_logits(&batch)) {
        assert_close(full_logits(outcome), &expected);
    }
}

#[test]
fn rows_decided_at_the_last_exit_discard_their_speculative_logits() {
    let batch = batch();
    let mut encoder = fixture_encoder();
    let mut at_four =
        |layer: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
            Ok(rows
                .iter()
                .map(|row| (layer == 4 && row % 2 == 0).then(Vec::new))
                .collect())
        };
    let outcomes = encoder
        .run(&batch, &mut at_four, &ScanControl::default())
        .unwrap();
    let expected = monolithic_logits(&batch);
    for (row, outcome) in outcomes.iter().enumerate() {
        if row % 2 == 0 {
            assert_eq!(*outcome, exited(4, Vec::new()));
        } else {
            assert_close(full_logits(outcome), &expected[row]);
        }
    }
}

/// Decides every row at the exits it has enabled.
struct OnlyAt {
    layer: usize,
    calls: Vec<usize>,
}

impl ExitDecider for OnlyAt {
    fn decide(
        &mut self,
        layer: usize,
        _pooled: Vec<f32>,
        rows: &[usize],
    ) -> NtdbResult<Vec<ExitDecision>> {
        self.calls.push(layer);
        Ok(vec![Some(Vec::new()); rows.len()])
    }

    fn enabled(&self, layer: usize) -> bool {
        layer == self.layer
    }
}

#[test]
fn a_disabled_exit_is_not_scored() {
    let batch = batch();
    let mut encoder = fixture_encoder();
    let mut head = OnlyAt {
        layer: 4,
        calls: Vec::new(),
    };
    let outcomes = encoder
        .run(&batch, &mut head, &ScanControl::default())
        .unwrap();
    assert_eq!(head.calls, vec![4; batch.rows]);
    assert!(outcomes
        .iter()
        .all(|outcome| *outcome == exited(4, Vec::new())));
}

/// A request cancelled while a segment runs stops the run with its cancellation: on the host
/// the exit head cancels while the next segment already runs, on the device path before it
/// runs. No exit decides after that, and a run on a cancelled request stops at once.
#[test]
fn a_cancelled_request_stops_the_running_segment() {
    fn cancelled(error: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
        matches!(
            error.downcast_ref::<ScanError>(),
            Some(ScanError::Cancelled)
        )
    }
    for device in [None, Some(SegmentDevice::Cpu)] {
        let mut encoder = SegmentedEncoder::load(
            &fixture().join("model.onnx"),
            &EXITS,
            threads(1),
            device,
            None,
        )
        .unwrap();
        let control = ScanControl::default();
        let mut layers = Vec::new();
        let mut cancel =
            |layer: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
                layers.push(layer);
                control.cancel();
                Ok(vec![None; rows.len()])
            };
        let error = encoder
            .run(&batch(), &mut cancel, &control)
            .expect_err("a cancelled run stops");
        assert!(cancelled(&*error), "{device:?}: {error}");
        assert_eq!(
            layers,
            [0],
            "{device:?}: an exit decided after the cancellation"
        );
        let error = encoder
            .logits(&batch(), &control)
            .expect_err("a run on a cancelled request stops");
        assert!(cancelled(&*error), "{device:?}: {error}");
    }
}

/// The fixture encoder on the device path of `device`.
fn device_encoder(device: SegmentDevice) -> SegmentedEncoder {
    SegmentedEncoder::load(
        &fixture().join("model.onnx"),
        &EXITS,
        threads(1),
        Some(device),
        None,
    )
    .unwrap()
}

/// The GPU provider of the device parity tests: `ARK_L3_EARLY_EXIT_DEVICE` (`cuda`, `rocm`,
/// `directml`, `coreml`), in a build with its `onnx-*` feature; `None` skips them.
fn gpu_device() -> Option<SegmentDevice> {
    let name = std::env::var("ARK_L3_EARLY_EXIT_DEVICE").ok()?;
    Some(SegmentDevice::parse(&name).unwrap_or_else(|| panic!("unknown device {name}")))
}

/// Decides a row of the batch (`layer`, `row`) in the device parity runs.
type Head = fn(usize, usize) -> bool;
/// Outcomes of one run and the pooled state its head saw, by layer and row: the host scores
/// window by window, a device the batch at once.
type Observed = (
    Vec<ExitOutcome>,
    std::collections::BTreeMap<(usize, usize), Vec<f32>>,
);

/// Runs `decide` on both encoders and returns their outcomes and the pooled rows each head saw.
fn run_both(
    host: &mut SegmentedEncoder,
    device: &mut SegmentedEncoder,
    decide: Head,
) -> [Observed; 2] {
    [host, device].map(|encoder| {
        let mut seen = std::collections::BTreeMap::new();
        let mut decider =
            |layer: usize, pooled: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
                let width = pooled.len() / rows.len();
                for (position, &row) in rows.iter().enumerate() {
                    let state = pooled[position * width..(position + 1) * width].to_vec();
                    assert!(seen.insert((layer, row), state).is_none());
                }
                Ok(rows
                    .iter()
                    .map(|&row| decide(layer, row).then(Vec::new))
                    .collect())
            };
        let outcomes = encoder
            .run(&batch(), &mut decider, &ScanControl::default())
            .unwrap();
        (outcomes, seen)
    })
}

/// The device path of `device` against the host path: no exit, rows leaving at exit 0,
/// compaction after each exit, rows leaving at the last exit, and every row leaving (on the
/// host a terminated speculative segment, then the encoder reused).
fn assert_device_matches_host(device: SegmentDevice) {
    let relative = relative_tolerance(device);
    let heads: [Head; 5] = [
        |_, _| false,
        |layer, row| layer == 0 && (row == 1 || row == 4),
        |layer, row| match layer {
            0 => row == 3,
            2 => row % 2 == 0,
            _ => row == 1,
        },
        |layer, row| layer == 4 && row != 1,
        |_, _| true,
    ];
    let mut host = fixture_encoder();
    let mut on_device = device_encoder(device);
    for head in heads.into_iter().chain([heads[0]]) {
        let [(expected, expected_pooled), (outcomes, pooled)] =
            run_both(&mut host, &mut on_device, head);
        assert_eq!(
            pooled.keys().collect::<Vec<_>>(),
            expected_pooled.keys().collect::<Vec<_>>()
        );
        for (key, expected) in &expected_pooled {
            assert_close_within(&pooled[key], expected, relative);
        }
        assert_outcomes_match(&outcomes, &expected, relative);
    }
}

/// Same exits as `expected`, and full logits within the tolerance.
fn assert_outcomes_match(outcomes: &[ExitOutcome], expected: &[ExitOutcome], relative: f32) {
    assert_eq!(outcomes.len(), expected.len());
    for (outcome, expected) in outcomes.iter().zip(expected) {
        match (outcome, expected) {
            (ExitOutcome::Full { logits }, ExitOutcome::Full { logits: reference }) => {
                assert_close_within(logits, reference, relative)
            }
            _ => assert_eq!(outcome, expected),
        }
    }
}

#[test]
fn the_cpu_device_path_with_io_binding_matches_the_host_path() {
    assert_device_matches_host(SegmentDevice::Cpu);
}

/// Parity of a GPU provider against the CPU path; skipped without `ARK_L3_EARLY_EXIT_DEVICE`.
#[test]
fn a_gpu_device_path_matches_the_cpu_path() {
    let Some(device) = gpu_device() else {
        eprintln!("skipped: ARK_L3_EARLY_EXIT_DEVICE is not set");
        return;
    };
    assert_device_matches_host(device);
}

/// A batch over the device's attention budget runs in parts with the outcomes of one run.
#[test]
fn a_batch_over_the_device_budget_runs_in_parts_like_one_run() {
    let batch = batch();
    let cells = batch.sequence * batch.sequence;
    {
        let mut host = fixture_encoder();
        let mut on_device = device_encoder(SegmentDevice::Cpu);
        // Two rows of seven tokens per run: the five rows run as 2 + 2 + 1.
        on_device.set_device_attention_cells(2 * cells + cells / 2);
        let mut parts =
            |layer: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
                assert!(
                    rows.len() <= 2,
                    "a run holds at most two rows, got {rows:?}"
                );
                Ok(rows
                    .iter()
                    .map(|row| (layer == 2 && row % 2 == 0).then(Vec::new))
                    .collect())
            };
        let mut whole =
            |layer: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
                Ok(rows
                    .iter()
                    .map(|row| (layer == 2 && row % 2 == 0).then(Vec::new))
                    .collect())
            };
        let expected = host
            .run(&batch, &mut whole, &ScanControl::default())
            .unwrap();
        let outcomes = on_device
            .run(&batch, &mut parts, &ScanControl::default())
            .unwrap();
        assert_outcomes_match(&outcomes, &expected, 0.0);
        let logits = on_device.logits(&batch, &ScanControl::default()).unwrap();
        for (row, expected) in logits.iter().zip(monolithic_logits(&batch)) {
            assert_close(row, &expected);
        }
    }
}

#[test]
fn a_window_too_long_for_the_device_budget_is_refused_before_the_run() {
    let batch = batch();
    let mut on_device = device_encoder(SegmentDevice::Cpu);
    on_device.set_device_attention_cells(batch.sequence * batch.sequence - 1);
    let mut unused = |_: usize, _: Vec<f32>, _: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
        panic!("a refused batch reaches no exit")
    };
    let error = on_device
        .run(&batch, &mut unused, &ScanControl::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("7 tokens needs 49 attention cells"),
        "{error}"
    );
    let error = on_device
        .logits(&batch, &ScanControl::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("set_device_attention_cells"), "{error}");
    // The budget only binds the device path.
    let mut host = fixture_encoder();
    host.set_device_attention_cells(0);
    let mut never = |_: usize, _: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
        Ok(vec![None; rows.len()])
    };
    host.run(&batch, &mut never, &ScanControl::default())
        .unwrap();
}

#[test]
fn device_names_round_trip_and_a_provider_not_compiled_in_is_an_error() {
    for device in SegmentDevice::ALL {
        assert_eq!(SegmentDevice::parse(device.as_str()), Some(device));
    }
    assert_eq!(SegmentDevice::parse("tpu"), None);
    // The encoder of a layered package runs where Wolf runs.
    assert_eq!(
        SegmentDevice::for_provider("cuda", 2048),
        Some(SegmentDevice::Cuda)
    );
    // TensorRT builds its engines for the runner's windows.
    assert_eq!(
        SegmentDevice::for_provider("tensorrt", 512),
        Some(SegmentDevice::TensorRt { max_tokens: 512 })
    );
    assert_eq!(
        SegmentDevice::for_provider("coreml", 2048),
        Some(SegmentDevice::CoreMl)
    );
    assert_eq!(SegmentDevice::for_provider("cpu", 2048), None);
    assert_eq!(SegmentDevice::for_provider("remote", 2048), None);
    #[cfg(not(feature = "onnx-rocm"))]
    {
        let error = SegmentedEncoder::load(
            &fixture().join("model.onnx"),
            &EXITS,
            threads(1),
            Some(SegmentDevice::Rocm),
            None,
        )
        .err()
        .expect("ROCm is not compiled in");
        assert!(error.to_string().contains("not compiled in"), "{error}");
    }
}

/// Three windows of 9, 130 and 512 tokens for the real-model tests.
fn real_batch() -> TokenBatch {
    let lengths = [9_usize, 130, 512];
    let sequence = 512;
    let mut input_ids = Vec::new();
    let mut attention_mask = Vec::new();
    for (row, length) in lengths.iter().enumerate() {
        for token in 0..sequence {
            let real = token < *length;
            let id = if token == 0 || token + 1 == *length {
                1
            } else {
                // Inside the vocabulary of Wolf small (256k) and Wolf edge (128k).
                5 + ((row * 7919 + token * 104_729) % 120_000) as i64
            };
            input_ids.push(if real { id } else { 0 });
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

/// The real model of the env-gated tests: `ARK_L3_EARLY_EXIT_MODEL` (Wolf's ONNX file).
fn real_model() -> Option<PathBuf> {
    std::env::var("ARK_L3_EARLY_EXIT_MODEL")
        .ok()
        .map(PathBuf::from)
}

/// The exits of the real-model tests: the layered package's.
const REAL_EXITS: [usize; 4] = [0, 4, 10, 16];

/// Parity on a real model (see [`real_model`]), on the host and on `ARK_L3_EARLY_EXIT_DEVICE`;
/// skipped when unset.
#[test]
fn real_model_without_an_exit_equals_the_whole_model() {
    let Some(model) = real_model() else {
        return;
    };
    let batch = real_batch();
    let mut session = load_session(&model, 4).unwrap();
    let shape = [batch.rows, batch.sequence];
    let outputs = session
        .run(ort::inputs![
            "input_ids" => Tensor::from_array((shape, batch.input_ids.clone())).unwrap(),
            "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone())).unwrap(),
        ])
        .unwrap();
    // fp16 exports return fp16 logits; cut at the exits, ONNX Runtime fuses the fp16 kernels
    // around each cut otherwise, so the logits differ in their last bits (1e-2 relative).
    let (expected, cpu_relative): (Vec<f32>, f32) =
        match outputs["logits"].try_extract_tensor::<f32>() {
            Ok((_shape, values)) => (values.to_vec(), 0.0),
            Err(_) => {
                let (_shape, values) = outputs["logits"].try_extract_tensor::<half::f16>().unwrap();
                (values.iter().map(|value| value.to_f32()).collect(), 1e-2)
            }
        };
    let mut encoders = vec![(
        SegmentedEncoder::load(&model, &REAL_EXITS, threads(4), None, None).unwrap(),
        cpu_relative,
    )];
    if let Some(device) = gpu_device() {
        encoders.push((
            SegmentedEncoder::load(&model, &REAL_EXITS, threads(4), Some(device), None).unwrap(),
            relative_tolerance(device).max(cpu_relative),
        ));
    }
    let classes = expected.len() / batch.rows;
    for (encoder, relative) in &mut encoders {
        assert_eq!(encoder.exit_layers(), &REAL_EXITS);
        for (row, logits) in encoder
            .logits(&batch, &ScanControl::default())
            .unwrap()
            .iter()
            .enumerate()
        {
            assert_close_within(
                logits,
                &expected[row * classes..(row + 1) * classes],
                *relative,
            );
        }
    }
}
