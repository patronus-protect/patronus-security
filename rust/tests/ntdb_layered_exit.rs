// SPDX-License-Identifier: AGPL-3.0-only
//! Parity of the layered-exit heads and Benefit/Harm promoter with the
//! reference: the fixture packages hold random models for two and three
//! labels, and `reference.json` the features, promoter logits, scores and exit
//! layers the reference implementation gives on them.
use std::path::{Path, PathBuf};

use patronus_ark::ml::layered::manifest::LayeredExitManifest;
use patronus_ark::ml::layered::promoter::{ChunkHistory, LayeredExitModels};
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
fn heads_and_promoter_match_the_reference() {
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
                    &readout.promoter.features,
                    &features[row],
                    &format!("{what}: features"),
                );
                assert_close(
                    &readout.promoter.logits,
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

/// The exit head the encoder runs (L3): rows that left at one exit are not passed to the next,
/// and each row keeps its own history, so every chunk leaves where the reference says, with its
/// heads' logits as its result. At exit 0 no row leaves there (Ark's L2 answered those): the
/// heads give each row its history, and the rows exit 0 lets go (as L2 reads them) are dropped
/// before the next exit.
#[cfg(feature = "l3-early-exit")]
#[test]
fn the_layered_exit_decider_follows_rows_across_exits() {
    use patronus_ark::ml::layered::encoder::{ExitDecider, LayeredExitDecider};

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
        // An encoder without an exit at 10 cannot run this package; exit 0 is a segment too.
        // What L2 reads at exit 0: each chunk on its own history.
        let l2_exits: Vec<bool> = {
            let mut models = LayeredExitModels::load_exit_0(&dir, &manifest).unwrap();
            let raw = rows(&reference["raw"]["0"]).concat();
            models
                .exit_step(
                    0,
                    &raw,
                    width,
                    &mut vec![ChunkHistory::default(); chunks],
                    "reference",
                )
                .unwrap()
                .iter()
                .map(|readout| readout.exits)
                .collect()
        };
        assert!(
            LayeredExitDecider::new(&mut models, &[0, 4, 16], width, chunks, "reference").is_err()
        );
        let mut decider =
            LayeredExitDecider::new(&mut models, &[0, 4, 10, 16], width, chunks, "reference")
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
                        assert_ne!(layer, 0, "a row left L3 at exit 0");
                        assert_eq!(result.len(), 2 * labels);
                        exit_layer[*row] = Some(layer);
                    }
                    None if layer == 0 && l2_exits[*row] => exit_layer[*row] = Some(0),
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

/// Regression: L3 ran exit 0 again (pooling and its heads) only to give each chunk its
/// history, although exit 0 is Ark's L2 and had decided it already. A decider started after
/// exit 0 with the decisions L2 took there leaves every chunk L2 kept at the reference's exit
/// layer, exactly as the decider that runs exit 0 itself; exit 0 is neither pooled nor scored,
/// and a wrong number of decisions is refused.
#[cfg(feature = "l3-early-exit")]
#[test]
fn a_decider_started_after_exit_0_with_l2_s_decisions_exits_like_the_reference() {
    use patronus_ark::ml::layered::encoder::{ExitDecider, LayeredExitDecider};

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
        let width = rows(&reference["raw"]["0"])[0].len();
        // L2: exit 0 on its own models, each chunk's decision and whether it leaves there.
        let mut l2_histories = vec![ChunkHistory::default(); chunks];
        let l2_exits: Vec<bool> = LayeredExitModels::load_exit_0(&dir, &manifest)
            .unwrap()
            .exit_step(
                0,
                &rows(&reference["raw"]["0"]).concat(),
                width,
                &mut l2_histories,
                "reference",
            )
            .unwrap()
            .iter()
            .map(|readout| readout.exits)
            .collect();
        // L3 gets the chunks L2 kept, in order, with L2's decisions.
        let kept: Vec<usize> = (0..chunks).filter(|row| !l2_exits[*row]).collect();
        assert!(
            !kept.is_empty(),
            "labels {labels}: the reference keeps no chunk"
        );
        let decisions: Vec<usize> = kept
            .iter()
            .map(|row| l2_histories[*row].first_decision().unwrap())
            .collect();
        let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
        let mut decider =
            LayeredExitDecider::new(&mut models, &[0, 4, 10, 16], width, kept.len(), "reference")
                .unwrap();
        assert!(decider.start_after_first_exit(&decisions[1..]).is_err());
        decider.start_after_first_exit(&decisions).unwrap();
        assert!(!decider.enabled(0), "L3 scores exit 0 again");
        let mut active: Vec<usize> = (0..kept.len()).collect();
        let mut exit_layer = vec![None; kept.len()];
        for layer in [4, 10, 16] {
            assert!(decider.enabled(layer));
            let raw = rows(&reference["raw"][layer.to_string()]);
            let pooled: Vec<f32> = active
                .iter()
                .flat_map(|position| raw[kept[*position]].clone())
                .collect();
            let decided = decider.decide(layer, pooled, &active).unwrap();
            let mut keep = Vec::new();
            for (position, decision) in active.iter().zip(decided) {
                match decision {
                    Some(_) => exit_layer[*position] = Some(layer),
                    None => keep.push(*position),
                }
            }
            active = keep;
        }
        let expected: Vec<Option<usize>> = reference["exit_layer"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().map(|layer| layer as usize))
            .collect();
        let expected: Vec<Option<usize>> = kept.iter().map(|row| expected[*row]).collect();
        assert_eq!(
            exit_layer, expected,
            "labels {labels}: exit layers after L2"
        );
    }
}
