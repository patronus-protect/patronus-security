// SPDX-License-Identifier: AGPL-3.0-only
//! Parity of the layered-exit exit graphs and Benefit/Harm promoter with the reference: the
//! fixture package holds random exit graphs (exported by the reference's own code), probes and
//! promoters, and `reference.json` random token states of each chunk at each exit with the `z`,
//! promoter features, promoter logits, scores and exit layers the reference gives on them, each
//! chunk on its own. Ark runs the chunks as one batch, padded to the longest.
use std::borrow::Cow;
use std::path::{Path, PathBuf};

use patronus_ark::ml::layered::manifest::LayeredExitManifest;
use patronus_ark::ml::layered::promoter::{ChunkHistory, ExitStates, LayeredExitModels};
use serde_json::Value;

const TOLERANCE: f32 = 1e-4;
/// What the padded positions of a batch hold: the attention mask must hide it.
const PADDING: f32 = 7.0;

fn package() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntdb_layered_exit_parity")
}

fn manifest() -> LayeredExitManifest {
    let manifest = LayeredExitManifest::parse(
        &std::fs::read_to_string(package().join("manifest.json")).unwrap(),
    )
    .unwrap();
    manifest.validate().unwrap();
    manifest
}

fn reference() -> Value {
    serde_json::from_str(&std::fs::read_to_string(package().join("reference.json")).unwrap())
        .unwrap()
}

fn floats(value: &Value) -> Vec<f32> {
    match value {
        Value::Array(values) => values.iter().flat_map(floats).collect(),
        scalar => vec![scalar.as_f64().unwrap() as f32],
    }
}

fn rows(value: &Value) -> Vec<Vec<f32>> {
    value.as_array().unwrap().iter().map(floats).collect()
}

/// The token states of `chunks` at exit `layer`, as Ark batches them: padded to the longest
/// chunk with [`PADDING`], with their attention mask.
fn batch(reference: &Value, layer: usize, chunks: &[usize]) -> (Vec<f32>, Vec<i64>, usize, usize) {
    let states: Vec<Vec<Vec<f32>>> = chunks
        .iter()
        .map(|chunk| rows(&reference["states"][layer.to_string()][*chunk]))
        .collect();
    let width = states[0][0].len();
    let sequence = states.iter().map(Vec::len).max().unwrap();
    let (mut values, mut mask) = (Vec::new(), Vec::new());
    for chunk in &states {
        for position in 0..sequence {
            match chunk.get(position) {
                Some(token) => {
                    values.extend(token);
                    mask.push(1);
                }
                None => {
                    values.extend(std::iter::repeat_n(PADDING, width));
                    mask.push(0);
                }
            }
        }
    }
    (values, mask, sequence, width)
}

/// [`batch`] as the exit reads it.
fn exit_states(values: Vec<f32>, mask: &[i64], sequence: usize, width: usize) -> ExitStates<'_> {
    let rows = mask.len() / sequence;
    ExitStates::new(Cow::Owned(values), mask, rows, sequence, width).unwrap()
}

fn expected_exit_layers(reference: &Value) -> Vec<Option<usize>> {
    reference["exit_layer"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().map(|layer| layer as usize))
        .collect()
}

fn assert_close(actual: &[f32], expected: &[f32], what: &str) {
    assert_eq!(actual.len(), expected.len(), "{what}: length");
    for (index, (a, e)) in actual.iter().zip(expected).enumerate() {
        assert!((a - e).abs() <= TOLERANCE, "{what}[{index}]: {a} vs {e}");
    }
}

#[test]
fn exit_graphs_and_promoter_match_the_reference() {
    let (dir, manifest, reference) = (package(), manifest(), reference());
    let chunks = reference["chunks"].as_u64().unwrap() as usize;
    let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
    let layers: Vec<usize> = models.exit_layers().collect();
    let all: Vec<usize> = (0..chunks).collect();

    // Every chunk runs every exit, so each exit's reference is checked for all chunks.
    let mut histories = vec![ChunkHistory::default(); chunks];
    let mut exit_layer: Vec<Option<usize>> = vec![None; chunks];
    for (exit, layer) in layers.iter().enumerate() {
        let key = layer.to_string();
        let (values, mask, sequence, width) = batch(&reference, *layer, &all);
        let states = exit_states(values, &mask, sequence, width);
        let readouts = models
            .exit_step(exit, &states, &mut histories, "reference")
            .unwrap();
        let z = floats(&reference["z"][&key]);
        let features = rows(&reference["features"][&key]);
        let logits = rows(&reference["promoter_logits"][&key]);
        let scores = floats(&reference["scores"][&key]);
        for (row, readout) in readouts.iter().enumerate() {
            let what = format!("layer {layer}, chunk {row}");
            assert_close(
                &readout.result(),
                &[0.0, -z[row], 0.0, z[row]],
                &format!("{what}: logits"),
            );
            assert_close(
                &readout.promoter.features,
                &features[row],
                &format!("{what}: features"),
            );
            assert_close(
                &readout.promoter.logits,
                &logits[row],
                &format!("{what}: promoter logits"),
            );
            assert_close(&[readout.score], &[scores[row]], &format!("{what}: score"));
            if readout.exits && exit_layer[row].is_none() {
                exit_layer[row] = Some(*layer);
            }
        }
    }
    assert_eq!(exit_layer, expected_exit_layers(&reference), "exit layers");
}

/// The width the exit graphs and probes read is the package's; a batch of states that does not
/// match its chunks is refused.
#[test]
fn the_package_reads_its_width_and_refuses_a_batch_of_other_rows() {
    let (dir, manifest, reference) = (package(), manifest(), reference());
    let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
    assert_eq!(models.input_width().unwrap(), 16);
    let (values, mask, sequence, width) = batch(&reference, 0, &[0, 1]);
    let states = exit_states(values, &mask, sequence, width);
    let mut three = vec![ChunkHistory::default(); 3];
    assert!(models
        .exit_step(0, &states, &mut three, "reference")
        .is_err());
    let mut two = vec![ChunkHistory::default(); 2];
    assert!(models.exit_step(0, &states, &mut two, "other").is_err());
}

/// The exit head the encoder runs (L3): rows that left at one exit are not passed to the next,
/// and each row keeps its own history, so every chunk leaves where the reference says, with its
/// exit's logits as its result. At exit 0 no row leaves there (Ark's L2 answered those): the
/// exit gives each row its history, and the rows exit 0 lets go (as L2 reads them) are dropped
/// before the next exit.
#[cfg(feature = "l3-early-exit")]
#[test]
fn the_layered_exit_decider_follows_rows_across_exits() {
    use patronus_ark::ml::layered::encoder::{ExitDecider, LayeredExitDecider};

    let (dir, manifest, reference) = (package(), manifest(), reference());
    let chunks = reference["chunks"].as_u64().unwrap() as usize;
    let all: Vec<usize> = (0..chunks).collect();
    let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
    // An encoder without an exit at 10 cannot run this package; exit 0 is a segment too.
    // What L2 reads at exit 0: each chunk on its own history.
    let l2_exits: Vec<bool> = {
        let mut models = LayeredExitModels::load_exit_0(&dir, &manifest).unwrap();
        let (values, mask, sequence, width) = batch(&reference, 0, &all);
        models
            .exit_step(
                0,
                &exit_states(values, &mask, sequence, width),
                &mut vec![ChunkHistory::default(); chunks],
                "reference",
            )
            .unwrap()
            .iter()
            .map(|readout| readout.exits)
            .collect()
    };
    assert!(LayeredExitDecider::new(&mut models, &[0, 4, 16], chunks, "reference").is_err());
    let mut decider =
        LayeredExitDecider::new(&mut models, &[0, 4, 10, 16], chunks, "reference").unwrap();
    let mut active: Vec<usize> = all;
    let mut exit_layer = vec![None; chunks];
    for layer in [0, 4, 10, 16] {
        assert!(decider.enabled(layer));
        let (values, mask, sequence, width) = batch(&reference, layer, &active);
        let decisions = decider
            .decide(layer, &exit_states(values, &mask, sequence, width), &active)
            .unwrap();
        assert_eq!(decisions.len(), active.len());
        let mut keep = Vec::new();
        for (row, decision) in active.iter().zip(decisions) {
            match decision {
                Some(result) => {
                    assert_ne!(layer, 0, "a row left L3 at exit 0");
                    assert_eq!(result.len(), 4);
                    exit_layer[*row] = Some(layer);
                }
                None if layer == 0 && l2_exits[*row] => exit_layer[*row] = Some(0),
                None => keep.push(*row),
            }
        }
        active = keep;
    }
    assert!(!decider.enabled(2));
    assert_eq!(exit_layer, expected_exit_layers(&reference), "exit layers");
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

    let (dir, manifest, reference) = (package(), manifest(), reference());
    let chunks = reference["chunks"].as_u64().unwrap() as usize;
    let all: Vec<usize> = (0..chunks).collect();
    // L2: exit 0 on its own models, each chunk's decision and whether it leaves there.
    let mut l2_histories = vec![ChunkHistory::default(); chunks];
    let (values, mask, sequence, width) = batch(&reference, 0, &all);
    let l2_exits: Vec<bool> = LayeredExitModels::load_exit_0(&dir, &manifest)
        .unwrap()
        .exit_step(
            0,
            &exit_states(values, &mask, sequence, width),
            &mut l2_histories,
            "reference",
        )
        .unwrap()
        .iter()
        .map(|readout| readout.exits)
        .collect();
    // L3 gets the chunks L2 kept, in order, with L2's decisions.
    let kept: Vec<usize> = (0..chunks).filter(|row| !l2_exits[*row]).collect();
    assert!(!kept.is_empty(), "the reference keeps no chunk");
    let decisions: Vec<usize> = kept
        .iter()
        .map(|row| l2_histories[*row].first_decision().unwrap())
        .collect();
    let mut models = LayeredExitModels::load(&dir, &manifest).unwrap();
    let mut decider =
        LayeredExitDecider::new(&mut models, &[0, 4, 10, 16], kept.len(), "reference").unwrap();
    assert!(decider.start_after_first_exit(&decisions[1..]).is_err());
    decider.start_after_first_exit(&decisions).unwrap();
    assert!(!decider.enabled(0), "L3 scores exit 0 again");
    let mut active: Vec<usize> = (0..kept.len()).collect();
    let mut exit_layer = vec![None; kept.len()];
    for layer in [4, 10, 16] {
        assert!(decider.enabled(layer));
        let chunks: Vec<usize> = active.iter().map(|position| kept[*position]).collect();
        let (values, mask, sequence, width) = batch(&reference, layer, &chunks);
        let decided = decider
            .decide(layer, &exit_states(values, &mask, sequence, width), &active)
            .unwrap();
        let mut keep = Vec::new();
        for (position, decision) in active.iter().zip(decided) {
            match decision {
                Some(_) => exit_layer[*position] = Some(layer),
                None => keep.push(*position),
            }
        }
        active = keep;
    }
    let expected = expected_exit_layers(&reference);
    let expected: Vec<Option<usize>> = kept.iter().map(|row| expected[*row]).collect();
    assert_eq!(exit_layer, expected, "exit layers after L2");
}
