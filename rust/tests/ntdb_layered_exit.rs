// SPDX-License-Identifier: AGPL-3.0-only
//! Parity of the layered-exit heads and Benefit/Harm promoter with
//! Patronus-Datasets `adaptive_depth_v3_20261211` (multiclass): the fixture
//! packages and their reference outputs come from
//! `scripts/ntdb_layered/make_reference_fixture.py`, which runs the Datasets
//! feature, probe and score code on random models, for two and three labels.
use std::path::{Path, PathBuf};

use patronus_ark::ml::ntdb_executor::layered::LayeredExitManifest;
use patronus_ark::ml::ntdb_executor::layered_promoter::{ChunkHistory, LayeredExitModels};
use serde_json::Value;

const TOLERANCE: f32 = 1e-4;

fn package(labels: usize) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ntdb_layered_exit_parity")
        .join(format!("labels_{labels}"))
}

fn rows(value: &Value) -> Vec<Vec<f32>> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|row| match row {
            Value::Array(values) => values.iter().map(|v| v.as_f64().unwrap() as f32).collect(),
            scalar => vec![scalar.as_f64().unwrap() as f32],
        })
        .collect()
}

fn assert_close(actual: &[f32], expected: &[f32], what: &str) {
    assert_eq!(actual.len(), expected.len(), "{what}: length");
    for (index, (a, e)) in actual.iter().zip(expected).enumerate() {
        assert!((a - e).abs() <= TOLERANCE, "{what}[{index}]: {a} vs {e}");
    }
}

#[test]
fn heads_and_promoter_match_patronus_datasets() {
    for labels in [2, 3] {
        let dir = package(labels);
        let manifest = LayeredExitManifest::parse(
            &std::fs::read_to_string(dir.join("manifest.json")).unwrap(),
        )
        .unwrap();
        manifest.validate().unwrap();
        let reference: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("reference.json")).unwrap())
                .unwrap();
        let chunks = reference["chunks"].as_u64().unwrap() as usize;
        let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
        let layers: Vec<usize> = models.exit_layers().collect();

        // Every chunk runs every exit, so each exit's reference is checked for all chunks.
        let mut histories = vec![ChunkHistory::default(); chunks];
        let mut exit_layer: Vec<Option<usize>> = vec![None; chunks];
        for (exit, layer) in layers.iter().enumerate() {
            let key = layer.to_string();
            let pooled: Vec<f32> = rows(&reference["raw"][&key]).concat();
            let width = pooled.len() / chunks;
            let readouts = models
                .exit_step(exit, &pooled, width, &mut histories, "reference")
                .unwrap();
            let features = rows(&reference["features"][&key]);
            let logits = rows(&reference["promoter_logits"][&key]);
            let scores = rows(&reference["scores"][&key]).concat();
            for (row, readout) in readouts.iter().enumerate() {
                let what = format!("labels {labels}, layer {layer}, chunk {row}");
                assert_close(
                    &readout.features,
                    &features[row],
                    &format!("{what}: features"),
                );
                assert_close(
                    &readout.promoter_logits,
                    &logits[row],
                    &format!("{what}: logits"),
                );
                assert_close(&[readout.score], &[scores[row]], &format!("{what}: score"));
                if readout.exits && exit_layer[row].is_none() {
                    exit_layer[row] = Some(*layer);
                }
            }
        }
        let expected: Vec<Option<usize>> = reference["exit_layer"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().map(|layer| layer as usize))
            .collect();
        assert_eq!(exit_layer, expected, "labels {labels}: exit layers");
    }
}

/// The exit head the encoder runs: rows that left at one exit are not passed to the next, and
/// each row keeps its own history, so every chunk leaves where the reference says, with its
/// heads' logits as its result.
#[cfg(feature = "l3-early-exit")]
#[test]
fn the_layered_exit_decider_follows_rows_across_exits() {
    use patronus_ark::ml::l3_early_exit::{ExitDecider, LayeredExitDecider};

    for labels in [2, 3] {
        let dir = package(labels);
        let manifest = LayeredExitManifest::parse(
            &std::fs::read_to_string(dir.join("manifest.json")).unwrap(),
        )
        .unwrap();
        let reference: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("reference.json")).unwrap())
                .unwrap();
        let chunks = reference["chunks"].as_u64().unwrap() as usize;
        let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
        let width = rows(&reference["raw"]["0"])[0].len();
        // An encoder without an exit at 10 cannot run this package.
        assert!(
            LayeredExitDecider::new(&mut models, Some(&[4, 16]), width, chunks, "reference")
                .is_err()
        );
        let mut decider =
            LayeredExitDecider::new(&mut models, Some(&[4, 10, 16]), width, chunks, "reference")
                .unwrap();
        let mut active: Vec<usize> = (0..chunks).collect();
        let mut exit_layer = vec![None; chunks];
        for layer in [0, 4, 10, 16] {
            assert!(decider.enabled(layer));
            let raw = rows(&reference["raw"][layer.to_string()]);
            let pooled: Vec<f32> = active.iter().flat_map(|row| raw[*row].clone()).collect();
            let decisions = decider.decide(layer, pooled, &active).unwrap();
            assert_eq!(decisions.len(), active.len());
            let mut keep = Vec::new();
            for (row, decision) in active.iter().zip(decisions) {
                match decision {
                    Some(result) => {
                        assert_eq!(result.len(), 2 * labels);
                        exit_layer[*row] = Some(layer);
                    }
                    None => keep.push(*row),
                }
            }
            active = keep;
        }
        assert!(!decider.enabled(2));
        let expected: Vec<Option<usize>> = reference["exit_layer"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().map(|layer| layer as usize))
            .collect();
        assert_eq!(exit_layer, expected, "labels {labels}: exit layers");
    }
}

/// Without an encoder (L2 without L3) every chunk leaves at layer 0 with its heads' logits,
/// whatever its promoter says.
#[cfg(feature = "l3-early-exit")]
#[test]
fn without_an_encoder_every_chunk_leaves_at_layer_zero() {
    use patronus_ark::ml::l3_early_exit::{ExitDecider, LayeredExitDecider};

    let dir = package(2);
    let manifest =
        LayeredExitManifest::parse(&std::fs::read_to_string(dir.join("manifest.json")).unwrap())
            .unwrap();
    let reference: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("reference.json")).unwrap())
            .unwrap();
    let chunks = reference["chunks"].as_u64().unwrap() as usize;
    let raw = rows(&reference["raw"]["0"]);
    let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
    let mut decider =
        LayeredExitDecider::new(&mut models, None, raw[0].len(), chunks, "reference").unwrap();
    assert!(decider.enabled(0));
    assert!(!decider.enabled(4));
    let all: Vec<usize> = (0..chunks).collect();
    let decisions = decider.decide(0, raw.concat(), &all).unwrap();
    assert!(decisions
        .iter()
        .all(|decision| decision.as_ref().is_some_and(|result| result.len() == 4)));
}
