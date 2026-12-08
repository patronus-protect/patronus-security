// SPDX-License-Identifier: GPL-3.0-only
//! Early exits inside the L3 encoder on the tiny segmented fixture
//! (`scripts/l3_early_exit/tiny_encoder.py`; exits after layers 2 and 4 of 6). The fixture's
//! windows are short, so the tests load the encoder with a segmented-path threshold of 0 unless
//! they test the monolithic path of short windows.
#![cfg(feature = "l3-early-exit")]

use std::path::{Path, PathBuf};

use ort::value::Tensor;
use patronus_ark::ml::l3_early_exit::{
    load_session, ExitDecider, ExitOutcome, NtdbExitHead, SegmentDevice, SegmentedEncoder,
    TokenBatch,
};
use patronus_ark::ml::ntdb_executor::{NtdbExecutor, NtdbResult};
use patronus_ark_core::NtdbOperatingPoint;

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

/// The fixture encoder; windows of at least `segmented_from_tokens` tokens run the segments.
fn fixture_encoder(segmented_from_tokens: usize) -> SegmentedEncoder {
    SegmentedEncoder::load(
        &fixture().join("model.onnx"),
        &fixture().join("segments"),
        1,
        segmented_from_tokens,
    )
    .unwrap()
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
    let encoder = fixture_encoder(0);
    assert_eq!(encoder.exit_layers(), &[2, 4]);
    assert_eq!(encoder.hidden_size(), 8);
}

#[test]
fn without_an_exit_the_logits_equal_the_monolithic_model() {
    let batch = batch();
    let mut encoder = fixture_encoder(0);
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
    let mut encoder = fixture_encoder(0);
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
    let mut encoder = fixture_encoder(0);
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
    let mut encoder = fixture_encoder(0);
    let mut short = |_: usize, _: Vec<f32>, _: usize| -> NtdbResult<Vec<bool>> { Ok(vec![true]) };
    assert!(encoder.run(&batch, &[false; 5], &mut short).is_err());
}

#[test]
fn windows_below_the_threshold_run_the_monolithic_session_without_exits() {
    let batch = batch();
    let mut encoder = fixture_encoder(batch.sequence + 1);
    let mut unused = |_: usize, _: Vec<f32>, _: usize| -> NtdbResult<Vec<bool>> {
        panic!("short windows reach no exit")
    };
    let outcomes = encoder
        .run(&batch, &[false, true, false, false, false], &mut unused)
        .unwrap();
    assert_eq!(outcomes[1], ExitOutcome::Exited { layer: 0 });
    let expected = monolithic_logits(&batch);
    for row in [0, 2, 3, 4] {
        assert_close(full_logits(&outcomes[row]), &expected[row]);
    }
    // At the threshold itself the window runs the segments.
    let mut encoder = fixture_encoder(batch.sequence);
    let mut layers = Vec::new();
    let mut never = |layer: usize, _: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        layers.push(layer);
        Ok(vec![false; rows])
    };
    encoder.run(&batch, &[false; 5], &mut never).unwrap();
    assert_eq!(layers, vec![2, 4]);
}

#[test]
fn the_exit_head_scores_off_the_calling_thread() {
    let batch = batch();
    let mut encoder = fixture_encoder(0);
    let caller = std::thread::current().id();
    let mut threads = Vec::new();
    let mut decider = |_: usize, _: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        threads.push(std::thread::current().id());
        Ok(vec![false; rows])
    };
    encoder.run(&batch, &[false; 5], &mut decider).unwrap();
    assert_eq!(threads.len(), 2);
    assert!(threads.iter().all(|thread| *thread != caller));
}

#[test]
fn a_head_that_decides_every_row_stops_the_encoder() {
    let batch = batch();
    let mut encoder = fixture_encoder(0);
    let mut layers = Vec::new();
    let mut all = |layer: usize, _: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        layers.push(layer);
        Ok(vec![true; rows])
    };
    let outcomes = encoder.run(&batch, &[false; 5], &mut all).unwrap();
    assert_eq!(layers, vec![2]);
    assert!(outcomes
        .iter()
        .all(|outcome| *outcome == ExitOutcome::Exited { layer: 2 }));
    // The terminated speculative run leaves the encoder usable.
    let mut never =
        |_: usize, _: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> { Ok(vec![false; rows]) };
    let outcomes = encoder.run(&batch, &[false; 5], &mut never).unwrap();
    for (outcome, expected) in outcomes.iter().zip(monolithic_logits(&batch)) {
        assert_close(full_logits(outcome), &expected);
    }
}

#[test]
fn rows_decided_at_the_last_exit_discard_their_speculative_logits() {
    let batch = batch();
    let mut encoder = fixture_encoder(0);
    let mut at_four = |layer: usize, _: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        Ok((0..rows).map(|row| layer == 4 && row % 2 == 0).collect())
    };
    let outcomes = encoder.run(&batch, &[false; 5], &mut at_four).unwrap();
    let expected = monolithic_logits(&batch);
    for (row, outcome) in outcomes.iter().enumerate() {
        if row % 2 == 0 {
            assert_eq!(*outcome, ExitOutcome::Exited { layer: 4 });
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
    let mut encoder = fixture_encoder(0);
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

/// The fixture encoder on the device path of `device`.
fn device_encoder(device: SegmentDevice, segmented_from_tokens: usize) -> SegmentedEncoder {
    SegmentedEncoder::load_on_device(
        &fixture().join("model.onnx"),
        &fixture().join("segments"),
        1,
        segmented_from_tokens,
        device,
    )
    .unwrap()
}

/// The GPU provider of the device parity tests: `ARK_L3_EARLY_EXIT_DEVICE` (`cuda`, `rocm`,
/// `directml`, `coreml`), in a build with its `onnx-*` feature; `None` skips them.
fn gpu_device() -> Option<SegmentDevice> {
    let name = std::env::var("ARK_L3_EARLY_EXIT_DEVICE").ok()?;
    Some(SegmentDevice::parse(&name).unwrap_or_else(|| panic!("unknown device {name}")))
}

/// Decides a row (`layer`, `row`) in the device parity runs.
type Head = fn(usize, usize) -> bool;
/// Outcomes of one run and the `(layer, pooled rows)` its head saw.
type Observed = (Vec<ExitOutcome>, Vec<(usize, Vec<f32>)>);

/// Runs `decide` on both encoders and returns their outcomes and the pooled rows each head saw.
fn run_both(
    host: &mut SegmentedEncoder,
    device: &mut SegmentedEncoder,
    l2_decided: &[bool],
    decide: Head,
) -> [Observed; 2] {
    [host, device].map(|encoder| {
        let mut seen = Vec::new();
        let mut decider = |layer: usize, pooled: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
            seen.push((layer, pooled));
            Ok((0..rows).map(|row| decide(layer, row)).collect())
        };
        let outcomes = encoder.run(&batch(), l2_decided, &mut decider).unwrap();
        (outcomes, seen)
    })
}

/// The device path of `device` against the host path: no exit, compaction after each exit, rows
/// leaving at the last exit, every row leaving (terminated speculative segment, then the
/// encoder reused), L2-decided rows, and a short window on the monolithic session.
fn assert_device_matches_host(device: SegmentDevice) {
    let heads: [Head; 4] = [
        |_, _| false,
        |layer, row| if layer == 2 { row % 2 == 0 } else { row == 0 },
        |layer, row| layer == 4 && row != 1,
        |_, _| true,
    ];
    for (threshold, l2_decided) in [
        (0, [false; 5]),
        (0, [false, true, false, false, true]),
        (8, [false, true, false, false, false]),
    ] {
        let mut host = fixture_encoder(threshold);
        let mut on_device = device_encoder(device, threshold);
        for head in heads.into_iter().chain([heads[0]]) {
            let [(expected, expected_pooled), (outcomes, pooled)] =
                run_both(&mut host, &mut on_device, &l2_decided, head);
            assert_eq!(pooled.len(), expected_pooled.len());
            for ((layer, pooled), (expected_layer, expected)) in pooled.iter().zip(&expected_pooled)
            {
                assert_eq!(layer, expected_layer);
                assert_close(pooled, expected);
            }
            for (outcome, expected) in outcomes.iter().zip(&expected) {
                match (outcome, expected) {
                    (ExitOutcome::Full { logits }, ExitOutcome::Full { logits: reference }) => {
                        assert_close(logits, reference)
                    }
                    _ => assert_eq!(outcome, expected),
                }
            }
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

/// Decides on the fixture's device exit head (row mean of the pooled state below the
/// threshold) at its own threshold or at an override; never on the host.
struct OnDeviceHead(Option<f32>);

impl ExitDecider for OnDeviceHead {
    fn decide(&mut self, _: usize, _: Vec<f32>, _: usize) -> NtdbResult<Vec<bool>> {
        panic!("the device exit head decides; no pooled rows come to the host")
    }

    fn device_threshold(&self, _layer: usize, own: f32) -> Option<f32> {
        Some(self.0.unwrap_or(own))
    }
}

fn row_means(pooled: &[f32]) -> Vec<f32> {
    pooled
        .chunks(8)
        .map(|row| row.iter().sum::<f32>() / 8.0)
        .collect()
}

/// The exit head on the device of `device` against the same rule scored on the host: no row,
/// some rows, every row decided, and the head's own compiled threshold.
fn assert_device_exit_head_matches_host(device: SegmentDevice) {
    let mut host = fixture_encoder(0);
    let mut means = Vec::new();
    let mut record = |_: usize, pooled: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        means.extend(row_means(&pooled));
        Ok(vec![false; rows])
    };
    host.run(&batch(), &[false; 5], &mut record).unwrap();
    means.sort_by(f32::total_cmp);
    let median = (means[means.len() / 2 - 1] + means[means.len() / 2]) / 2.0;
    let mut on_device = device_encoder(device, 0);
    let mut exits = 0;
    for threshold in [
        None,
        Some(means[0] - 1.0),
        Some(median),
        Some(means[9] + 1.0),
    ] {
        let rule = threshold.unwrap_or(0.0);
        let mut decide = |_: usize, pooled: Vec<f32>, _: usize| -> NtdbResult<Vec<bool>> {
            Ok(row_means(&pooled)
                .into_iter()
                .map(|mean| mean < rule)
                .collect())
        };
        let expected = host.run(&batch(), &[false; 5], &mut decide).unwrap();
        let outcomes = on_device
            .run(&batch(), &[false; 5], &mut OnDeviceHead(threshold))
            .unwrap();
        for (outcome, expected) in outcomes.iter().zip(&expected) {
            match (outcome, expected) {
                (ExitOutcome::Full { logits }, ExitOutcome::Full { logits: reference }) => {
                    assert_close(logits, reference)
                }
                _ => assert_eq!(outcome, expected),
            }
        }
        exits += outcomes
            .iter()
            .filter(|outcome| matches!(outcome, ExitOutcome::Exited { .. }))
            .count();
    }
    assert!(exits > 5, "the thresholds let rows exit: {exits}");
}

#[test]
fn the_exit_head_decides_on_the_cpu_device_like_on_the_host() {
    assert_device_exit_head_matches_host(SegmentDevice::Cpu);
}

/// The device exit head on a GPU provider; skipped without `ARK_L3_EARLY_EXIT_DEVICE`.
#[test]
fn the_exit_head_decides_on_a_gpu_device_like_on_the_host() {
    let Some(device) = gpu_device() else {
        eprintln!("skipped: ARK_L3_EARLY_EXIT_DEVICE is not set");
        return;
    };
    assert_device_exit_head_matches_host(device);
}

#[test]
fn device_names_round_trip_and_a_provider_not_compiled_in_is_an_error() {
    for device in SegmentDevice::ALL {
        assert_eq!(SegmentDevice::parse(device.as_str()), Some(device));
    }
    assert_eq!(SegmentDevice::parse("tpu"), None);
    #[cfg(not(feature = "onnx-rocm"))]
    {
        let error = SegmentedEncoder::load_on_device(
            &fixture().join("model.onnx"),
            &fixture().join("segments"),
            1,
            0,
            SegmentDevice::Rocm,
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

/// The real model of the env-gated tests: `ARK_L3_EARLY_EXIT_MODEL` (monolithic ONNX) and
/// `ARK_L3_EARLY_EXIT_SEGMENTS` (its segments).
fn real_model() -> Option<(String, String)> {
    Some((
        std::env::var("ARK_L3_EARLY_EXIT_MODEL").ok()?,
        std::env::var("ARK_L3_EARLY_EXIT_SEGMENTS").ok()?,
    ))
}

/// Parity on a real model (see [`real_model`]); skipped when unset.
#[test]
fn real_model_without_an_exit_equals_the_monolithic_session() {
    let Some((model, segments)) = real_model() else {
        return;
    };
    let batch = real_batch();
    let mut session = load_session(Path::new(&model), 4).unwrap();
    let shape = [batch.rows, batch.sequence];
    let outputs = session
        .run(ort::inputs![
            "input_ids" => Tensor::from_array((shape, batch.input_ids.clone())).unwrap(),
            "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone())).unwrap(),
        ])
        .unwrap();
    let (_shape, expected) = outputs["logits"].try_extract_tensor::<f32>().unwrap();
    let expected = expected.to_vec();
    let encoder = SegmentedEncoder::load(Path::new(&model), Path::new(&segments), 4, 0).unwrap();
    assert_eq!(encoder.exit_layers(), &[4, 7, 10, 13]);
    let mut never =
        |_: usize, _: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> { Ok(vec![false; rows]) };
    let mut encoders = vec![encoder];
    // `ARK_L3_EARLY_EXIT_DEVICE` adds that provider's device path.
    if let Some(device) = gpu_device() {
        encoders.push(
            SegmentedEncoder::load_on_device(Path::new(&model), Path::new(&segments), 4, 0, device)
                .unwrap(),
        );
    }
    let classes = expected.len() / batch.rows;
    for encoder in &mut encoders {
        let outcomes = encoder.run(&batch, &[false; 3], &mut never).unwrap();
        for (row, outcome) in outcomes.iter().enumerate() {
            assert_close(
                full_logits(outcome),
                &expected[row * classes..(row + 1) * classes],
            );
        }
    }
}

/// The NTDB head compiled into the real model's segments (`exit_head_onnx.py`, package
/// `ARK_L3_EARLY_EXIT_NTDB`, operating point best_promote) decides on the device
/// (`ARK_L3_EARLY_EXIT_DEVICE`, else the CPU provider) like the NTDB head on the host, at its
/// own thresholds and at the median score of every exit; skipped without the model or package.
#[test]
fn real_model_exit_head_decides_on_the_device_like_the_ntdb_head_on_the_host() {
    let (Some((model, segments)), Ok(package)) =
        (real_model(), std::env::var("ARK_L3_EARLY_EXIT_NTDB"))
    else {
        return;
    };
    let batch = real_batch();
    let mut executor = NtdbExecutor::load([("injection".to_string(), package)]).unwrap();
    let mut host = SegmentedEncoder::load(Path::new(&model), Path::new(&segments), 4, 0).unwrap();
    let device = gpu_device().unwrap_or(SegmentDevice::Cpu);
    let mut on_device =
        SegmentedEncoder::load_on_device(Path::new(&model), Path::new(&segments), 4, 0, device)
            .unwrap();
    let mut medians = Vec::new();
    let mut record = |layer: usize, pooled: Vec<f32>, rows: usize| -> NtdbResult<Vec<bool>> {
        let mut scores = executor
            .promote_scores("injection", pooled, rows, NtdbOperatingPoint::BestPromote)?
            .into_iter()
            .map(|(score, _)| score)
            .collect::<Vec<_>>();
        scores.sort_by(f32::total_cmp);
        medians.push((
            layer,
            (scores[rows / 2] + scores[(rows - 1) / 2]) / 2.0 + 1e-6,
        ));
        Ok(vec![false; rows])
    };
    host.run(&batch, &[false; 3], &mut record).unwrap();
    for thresholds in [Vec::new(), medians] {
        let mut outcomes = Vec::new();
        for (encoder, host_head) in [(&mut host, true), (&mut on_device, false)] {
            let mut head = NtdbExitHead {
                executor: &mut executor,
                model_id: "injection".to_string(),
                operating_point: NtdbOperatingPoint::BestPromote,
                thresholds: thresholds.clone(),
            };
            let run = if host_head {
                // The host encoder has no device graphs: the head scores the pooled rows.
                encoder.run(&batch, &[false; 3], &mut head)
            } else {
                let mut never_on_host = DeviceOnly(head);
                encoder.run(&batch, &[false; 3], &mut never_on_host)
            };
            outcomes.push(run.unwrap());
        }
        for (outcome, expected) in outcomes[1].iter().zip(&outcomes[0]) {
            match (outcome, expected) {
                (ExitOutcome::Full { logits }, ExitOutcome::Full { logits: reference }) => {
                    assert_close(logits, reference)
                }
                _ => assert_eq!(outcome, expected),
            }
        }
        eprintln!("thresholds {thresholds:?}: {:?}", outcomes[1]);
    }
}

/// An exit head that must decide on the device: scoring pooled rows on the host fails the test.
struct DeviceOnly<H>(H);

impl<H: ExitDecider> ExitDecider for DeviceOnly<H> {
    fn decide(&mut self, _: usize, _: Vec<f32>, _: usize) -> NtdbResult<Vec<bool>> {
        panic!("the exit head decides on the device; no pooled rows come to the host")
    }

    fn enabled(&self, layer: usize) -> bool {
        self.0.enabled(layer)
    }

    fn device_threshold(&self, layer: usize, own: f32) -> Option<f32> {
        self.0.device_threshold(layer, own)
    }
}
