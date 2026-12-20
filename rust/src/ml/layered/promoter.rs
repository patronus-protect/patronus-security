// SPDX-License-Identifier: AGPL-3.0-only
//! The exit graphs and the Benefit/Harm promoter of a layered-exit package
//! ([`super::manifest`]): at each exit they decide per chunk whether it leaves
//! there or goes on to deeper layers. Each chunk is scored on its own (a bag
//! of one chunk):
//!
//! - the exit graph reads the chunk's token states and attention mask at the
//!   exit and gives `z` (attack against benign) and its hidden layer; the
//!   labels' logits (rest, label) are `[0, -z]` for benign and `[0, z]` for
//!   attack, both with that hidden layer;
//! - the promoter's features are, per label, `binary_bag_readout` (hidden,
//!   logits, probabilities, one-hot, margin, entropy, and the mean, max, min
//!   and std of the pooled state, the masked mean of the token states), then
//!   `extra_features` (the one-vs-rest decisions of earlier exits, the probes
//!   on the pooled state and their agreement);
//! - the promoter's score is `σ(benefit) − 0.5·σ(harm)`; the chunk continues
//!   when the score is at least the exit's threshold, else it exits.
//!
//! Normalization is part of the promoter's ONNX graph.
use std::borrow::Cow;
use std::path::Path;

use ort::{session::Session, value::TensorRef};

use super::manifest::{LayeredExitManifest, EXIT_GRAPH_INPUTS};
use crate::ml::ntdb_executor::{load_single_thread_session, ntdb_error, tensor_values, NtdbResult};

/// `np.sqrt(np.float32(1e-6))`: the std of a bag of one chunk.
const SINGLE_CHUNK_STD: f32 = 0.001;

struct ExitModels {
    layer: usize,
    exit: Session,
    probe: Option<Session>,
    promoter: Session,
    thresholds: std::collections::BTreeMap<String, f64>,
}

/// The ONNX models of a layered-exit package.
pub struct LayeredExitModels {
    labels: usize,
    exits: Vec<ExitModels>,
}

/// What an exit reads of the rows still in the batch after one exit layer.
pub struct ExitStates<'a> {
    /// The token states, `rows` x `sequence` x the hidden width, row-major.
    pub token_states: Cow<'a, [f32]>,
    /// The attention mask, `rows` x `sequence`.
    pub attention_mask: &'a [i64],
    pub sequence: usize,
    /// The masked mean of the token states over the tokens the mask keeps, one row of the
    /// hidden width per row (zeros for a row without a kept token).
    pub pooled: Vec<f32>,
}

impl<'a> ExitStates<'a> {
    /// The states of `rows` rows of `sequence` tokens of width `hidden_size`; an error when
    /// `token_states` or `attention_mask` do not hold that many values.
    pub fn new(
        token_states: Cow<'a, [f32]>,
        attention_mask: &'a [i64],
        rows: usize,
        sequence: usize,
        hidden_size: usize,
    ) -> NtdbResult<Self> {
        let pooled = masked_mean(&token_states, attention_mask, rows, sequence, hidden_size)?;
        Ok(Self {
            token_states,
            attention_mask,
            sequence,
            pooled,
        })
    }

    /// The rows the states hold.
    pub fn rows(&self) -> usize {
        self.attention_mask.len() / self.sequence.max(1)
    }

    /// The hidden width of the states.
    pub fn width(&self) -> usize {
        self.pooled.len() / self.rows().max(1)
    }
}

/// What a chunk carries from one exit to the next.
#[derive(Clone, Debug, Default)]
pub struct ChunkHistory {
    /// The one-vs-rest decision at each exit the chunk reached.
    decisions: Vec<usize>,
    /// The probe's probabilities at each exit after the first the chunk reached.
    probes: Vec<Vec<f32>>,
}

impl ChunkHistory {
    /// The history of a chunk that left the package's first exit (which has no probe) with
    /// `decision`, as [`LayeredExitModels::exit_step`] records it there.
    pub fn after_first_exit(decision: usize) -> Self {
        Self {
            decisions: vec![decision],
            probes: Vec::new(),
        }
    }

    /// The decision at the first exit the chunk reached.
    pub fn first_decision(&self) -> Option<usize> {
        self.decisions.first().copied()
    }
}

/// One chunk's result at one exit.
#[derive(Clone, Debug, PartialEq)]
pub struct ExitReadout {
    /// Per label, its two logits (rest, label): `[0, -z]` and `[0, z]`.
    pub head_logits: Vec<[f32; 2]>,
    /// The promoter's score, `σ(benefit) − 0.5·σ(harm)`.
    pub score: f32,
    /// Whether the chunk exits here (score below the exit's threshold).
    pub exits: bool,
    /// The promoter's input and output, for the parity tests.
    #[cfg(feature = "test-util")]
    pub promoter: PromoterReadout,
}

impl ExitReadout {
    /// The logits as one exit result: per label, (rest, label).
    pub fn result(&self) -> Vec<f32> {
        self.head_logits.iter().flatten().copied().collect()
    }
}

/// What the promoter read and gave for one chunk at one exit (tests only).
#[cfg(feature = "test-util")]
#[derive(Clone, Debug, PartialEq)]
pub struct PromoterReadout {
    /// The promoter's input.
    pub features: Vec<f32>,
    /// The promoter's two logits (benefit, harm).
    pub logits: [f32; 2],
}

impl LayeredExitModels {
    /// Load the models of a validated `manifest` from `package_dir`.
    pub fn load(package_dir: &Path, manifest: &LayeredExitManifest) -> NtdbResult<Self> {
        Self::load_exits(package_dir, manifest, manifest.exits.len())
    }

    /// Load only the models of exit 0 (the first exit) of a validated `manifest` from
    /// `package_dir`.
    pub fn load_exit_0(package_dir: &Path, manifest: &LayeredExitManifest) -> NtdbResult<Self> {
        Self::load_exits(package_dir, manifest, 1)
    }

    /// The models of the first `count` exits of `manifest`.
    fn load_exits(
        package_dir: &Path,
        manifest: &LayeredExitManifest,
        count: usize,
    ) -> NtdbResult<Self> {
        let exits = manifest
            .exits
            .iter()
            .take(count)
            .map(|exit| {
                Ok(ExitModels {
                    layer: exit.layer,
                    exit: load_single_thread_session(package_dir.join(&exit.exit))?,
                    probe: exit
                        .probe
                        .as_ref()
                        .map(|probe| load_single_thread_session(package_dir.join(probe)))
                        .transpose()?,
                    promoter: load_single_thread_session(package_dir.join(&exit.promoter))?,
                    thresholds: exit.thresholds.clone(),
                })
            })
            .collect::<NtdbResult<_>>()?;
        Ok(Self {
            labels: manifest.task.labels.len(),
            exits,
        })
    }

    /// The encoder layer of each exit, in order.
    pub fn exit_layers(&self) -> impl Iterator<Item = usize> + '_ {
        self.exits.iter().map(|exit| exit.layer)
    }

    /// The width of the token states the loaded exit graphs and probes read, the same at every
    /// exit: the hidden width of the L3 model the package was made for.
    pub fn input_width(&self) -> NtdbResult<usize> {
        let mut widths = self.exits.iter().flat_map(|exit| {
            std::iter::once(input_width(&exit.exit, EXIT_GRAPH_INPUTS[0]))
                .chain(exit.probe.iter().map(|probe| input_width(probe, "raw")))
        });
        let width = widths
            .next()
            .ok_or_else(|| ntdb_error("layered NTDB package has no exits"))??;
        for other in widths {
            let other = other?;
            if other != width {
                return Err(ntdb_error(format!(
                    "layered NTDB package models read widths {width} and {other}, not one"
                )));
            }
        }
        Ok(width)
    }

    /// Exit `exit` (index into the package's exits) for the chunks whose states at that exit's
    /// layer are `states`, with `histories` their state from the earlier exits (updated here),
    /// at `operating_point`.
    pub fn exit_step(
        &mut self,
        exit: usize,
        states: &ExitStates<'_>,
        histories: &mut [ChunkHistory],
        operating_point: &str,
    ) -> NtdbResult<Vec<ExitReadout>> {
        let labels = self.labels;
        let models = self
            .exits
            .get_mut(exit)
            .ok_or_else(|| ntdb_error(format!("layered NTDB package has no exit {exit}")))?;
        let rows = histories.len();
        let (width, sequence, pooled) = (states.width(), states.sequence, &states.pooled);
        if states.rows() != rows || width == 0 {
            return Err(ntdb_error(format!(
                "layered NTDB exit {exit}: states of {} chunks for {rows}",
                states.rows()
            )));
        }
        let threshold = *models.thresholds.get(operating_point).ok_or_else(|| {
            ntdb_error(format!(
                "layered NTDB package has no operating point {operating_point}"
            ))
        })?;

        let [states_input, mask_input] = EXIT_GRAPH_INPUTS;
        let outputs = models.exit.run(ort::inputs![
            states_input => TensorRef::from_array_view((
                [rows, sequence, width],
                &*states.token_states,
            ))?,
            mask_input => TensorRef::from_array_view(([rows, sequence], states.attention_mask))?,
        ])?;
        let z = tensor_values(&outputs, "z")?.to_vec();
        let hidden = tensor_values(&outputs, "hidden")?.to_vec();
        if z.len() != rows || hidden.is_empty() || hidden.len() % rows != 0 {
            return Err(ntdb_error(format!(
                "layered NTDB exit {exit}: exit graph outputs do not match {rows} chunks"
            )));
        }
        let hidden_width = hidden.len() / rows;
        let probes = match models.probe.as_mut() {
            Some(probe) => {
                let outputs = probe.run(ort::inputs![
                    "raw" => TensorRef::from_array_view(([rows, width], pooled.as_slice()))?
                ])?;
                let values = tensor_values(&outputs, "probabilities")?.to_vec();
                if values.len() != rows * labels {
                    return Err(ntdb_error(format!(
                        "layered NTDB exit {exit}: probe gives {} values for {rows} chunks of {labels} labels",
                        values.len()
                    )));
                }
                Some(values)
            }
            None => None,
        };

        let mut head_logits = Vec::with_capacity(rows);
        // The promoter's input, one row per chunk, written in place.
        let mut features = Vec::new();
        #[cfg(feature = "test-util")]
        let mut feature_rows = Vec::with_capacity(rows);
        for (row, history) in histories.iter_mut().enumerate() {
            let state = &pooled[row * width..(row + 1) * width];
            #[cfg(feature = "test-util")]
            let start = features.len();
            let mut positive = Vec::with_capacity(labels);
            let mut row_logits = Vec::with_capacity(labels);
            let row_hidden = &hidden[row * hidden_width..(row + 1) * hidden_width];
            for pair in [[0.0, -z[row]], [0.0, z[row]]] {
                let p = softmax2(pair);
                positive.push(p[1]);
                row_logits.push(pair);
                single_chunk_readout(row_hidden, pair, p, state, &mut features);
            }
            let decision = first_argmax(&positive);
            history.decisions.push(decision);
            if let Some(values) = &probes {
                history
                    .probes
                    .push(values[row * labels..(row + 1) * labels].to_vec());
            }
            extra_features(history, &mut features);
            #[cfg(feature = "test-util")]
            feature_rows.push(features[start..].to_vec());
            head_logits.push(row_logits);
        }

        let feature_width = features.len() / rows.max(1);
        let outputs = models.promoter.run(ort::inputs![
            "features" => TensorRef::from_array_view(([rows, feature_width], features.as_slice()))?
        ])?;
        let promoter = tensor_values(&outputs, "logits")?;
        if promoter.len() != rows * 2 {
            return Err(ntdb_error(format!(
                "layered NTDB exit {exit}: promoter gives {} logits for {rows} chunks",
                promoter.len()
            )));
        }
        #[cfg(feature = "test-util")]
        let mut feature_rows = feature_rows.into_iter();
        Ok(head_logits
            .into_iter()
            .zip(promoter.as_chunks::<2>().0)
            .map(|(head_logits, pair)| {
                let logits = *pair;
                let score = benefit_harm_score(logits);
                ExitReadout {
                    head_logits,
                    score,
                    exits: f64::from(score) < threshold,
                    #[cfg(feature = "test-util")]
                    promoter: PromoterReadout {
                        features: feature_rows.next().unwrap_or_default(),
                        logits,
                    },
                }
            })
            .collect())
    }
}

/// The fixed last dimension of the input `name` of `session`, an exit graph or probe.
fn input_width(session: &Session, name: &str) -> NtdbResult<usize> {
    input_shape(session, name)
        .and_then(|shape| shape.last().copied())
        .and_then(|width| usize::try_from(width).ok())
        .filter(|width| *width > 0)
        .ok_or_else(|| {
            ntdb_error(format!(
                "a layered NTDB exit graph or probe reads `{name}` of a fixed width"
            ))
        })
}

#[cfg(not(ort_rc_10))]
fn input_shape(session: &Session, name: &str) -> Option<Vec<i64>> {
    let input = session.inputs().iter().find(|input| input.name() == name)?;
    input.dtype().tensor_shape().map(|shape| shape.to_vec())
}

/// ort rc.10 (the macOS Intel wheel) names inputs by field.
#[cfg(ort_rc_10)]
fn input_shape(session: &Session, name: &str) -> Option<Vec<i64>> {
    let input = session.inputs.iter().find(|input| input.name == name)?;
    input.input_type.tensor_shape().map(|shape| shape.to_vec())
}

/// Mean of the hidden states over the tokens the attention mask keeps, one row per text; an
/// error when the hidden states or the mask do not hold `rows` x `sequence` tokens.
fn masked_mean(
    hidden: &[f32],
    attention_mask: &[i64],
    rows: usize,
    sequence: usize,
    hidden_size: usize,
) -> NtdbResult<Vec<f32>> {
    if hidden.len() != rows * sequence * hidden_size || attention_mask.len() != rows * sequence {
        return Err(ntdb_error(
            "segment output does not match the hidden state shape",
        ));
    }
    let mut pooled = vec![0.0_f32; rows * hidden_size];
    for row in 0..rows {
        let target = &mut pooled[row * hidden_size..(row + 1) * hidden_size];
        let mut count = 0_usize;
        for token in 0..sequence {
            if attention_mask[row * sequence + token] == 0 {
                continue;
            }
            count += 1;
            let start = (row * sequence + token) * hidden_size;
            for (sum, value) in target.iter_mut().zip(&hidden[start..start + hidden_size]) {
                *sum += value;
            }
        }
        if count > 0 {
            for value in target.iter_mut() {
                *value /= count as f32;
            }
        }
    }
    Ok(pooled)
}

/// `wolf.score`: `σ(benefit) − 0.5·σ(harm)`, in float32.
fn benefit_harm_score([benefit, harm]: [f32; 2]) -> f32 {
    let sigmoid = |x: f32| 1.0 / (1.0 + (-x).exp());
    sigmoid(benefit) - 0.5 * sigmoid(harm)
}

fn softmax2([a, b]: [f32; 2]) -> [f32; 2] {
    let max = a.max(b);
    let (ea, eb) = ((a - max).exp(), (b - max).exp());
    [ea / (ea + eb), eb / (ea + eb)]
}

/// `np.argmax`: the first of equal maxima.
fn first_argmax(values: &[f32]) -> usize {
    let mut best = 0;
    for (index, &value) in values.iter().enumerate() {
        if value > values[best] {
            best = index;
        }
    }
    best
}

/// `features.probe_decision`: `p[1] >= 0.5` for two labels, else the argmax.
fn probe_decision(probabilities: &[f32]) -> usize {
    if probabilities.len() == 2 {
        usize::from(probabilities[1] >= 0.5)
    } else {
        first_argmax(probabilities)
    }
}

/// `features.binary_bag_readout` for a bag of one chunk: attention 1, so the
/// pooled hidden is the hidden; mean, max and min are the chunk's state.
fn single_chunk_readout(
    hidden: &[f32],
    logits: [f32; 2],
    p: [f32; 2],
    state: &[f32],
    out: &mut Vec<f32>,
) {
    out.extend_from_slice(hidden);
    out.extend_from_slice(&logits);
    out.extend_from_slice(&p);
    let decision = first_argmax(&p);
    out.extend((0..2).map(|index| if index == decision { 1.0 } else { 0.0 }));
    out.push((p[1] - p[0]).abs());
    let entropy: f64 = p
        .iter()
        .map(|&value| {
            let q = f64::from(value.max(1e-12));
            q * q.ln()
        })
        .sum();
    out.push((-entropy / std::f64::consts::LN_2) as f32);
    for _ in 0..3 {
        out.extend_from_slice(state);
    }
    out.extend(std::iter::repeat_n(SINGLE_CHUNK_STD, state.len()));
}

/// `features.extra_features` at the chunk's latest exit: nothing at the first
/// exit; after it the earlier decisions, their agreement with the current one,
/// each probe (probabilities but the first, decision), each probe's agreement
/// with that exit's decision, and the change of the probes between exits.
fn extra_features(history: &ChunkHistory, out: &mut Vec<f32>) {
    let Some((&current, earlier)) = history.decisions.split_last() else {
        return;
    };
    if earlier.is_empty() {
        return;
    }
    out.extend(earlier.iter().map(|&decision| decision as f32));
    out.extend(
        earlier
            .iter()
            .map(|&decision| if decision == current { 1.0 } else { 0.0 }),
    );
    for probe in &history.probes {
        out.extend_from_slice(&probe[1..]);
        out.push(probe_decision(probe) as f32);
    }
    // Probes start at the second exit.
    for (probe, &decision) in history.probes.iter().zip(&history.decisions[1..]) {
        out.push(if probe_decision(probe) == decision {
            1.0
        } else {
            0.0
        });
    }
    for pair in history.probes.windows(2) {
        out.extend(pair[1][1..].iter().zip(&pair[0][1..]).map(|(r, l)| r - l));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn masked_mean_ignores_padding() {
        // Two rows, three tokens, width two; the second row pads its last token.
        let hidden = [
            1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 1.0, 1.0, 3.0, 3.0, 100.0, 100.0,
        ];
        let mask = [1, 1, 1, 1, 1, 0];
        assert_eq!(
            masked_mean(&hidden, &mask, 2, 3, 2).unwrap(),
            vec![3.0, 4.0, 2.0, 2.0]
        );
        // An output shorter than its shape is an error, not a panic.
        assert!(masked_mean(&hidden[..10], &mask, 2, 3, 2).is_err());
        assert!(masked_mean(&hidden, &mask[..5], 2, 3, 2).is_err());
    }

    #[test]
    fn readout_layout_matches_the_bag_of_one() {
        let mut out = Vec::new();
        single_chunk_readout(
            &[0.5, -0.5],
            [0.0, 0.0],
            [0.5, 0.5],
            &[1.0, 2.0, 3.0],
            &mut out,
        );
        assert_eq!(out.len(), 2 + 8 + 4 * 3);
        // Equal probabilities: the first label is the decision, entropy one bit.
        assert_eq!(&out[6..8], &[1.0, 0.0]);
        assert_eq!(out[8], 0.0);
        assert!((out[9] - 1.0).abs() < 1e-6);
        assert_eq!(&out[10..19], &[1.0, 2.0, 3.0, 1.0, 2.0, 3.0, 1.0, 2.0, 3.0]);
        assert_eq!(&out[19..], &[SINGLE_CHUNK_STD; 3]);
    }

    #[test]
    fn extra_features_follow_the_datasets_layout() {
        // Three labels at the third exit: k = 2 earlier exits, m = 2 probes.
        let history = ChunkHistory {
            decisions: vec![1, 2, 2],
            probes: vec![vec![0.2, 0.3, 0.5], vec![0.1, 0.6, 0.3]],
        };
        let mut out = Vec::new();
        extra_features(&history, &mut out);
        let (classes, k, m) = (3, 2, 2);
        assert_eq!(
            out.len(),
            2 * k + (classes + 1) * m + (classes - 1) * (m - 1)
        );
        assert_eq!(&out[..4], &[1.0, 2.0, 0.0, 1.0]);
        assert_eq!(&out[4..10], &[0.3, 0.5, 2.0, 0.6, 0.3, 1.0]);
        assert_eq!(&out[10..12], &[1.0, 0.0]);
        assert!((out[12] - 0.3).abs() < 1e-6 && (out[13] + 0.2).abs() < 1e-6);
        // The first exit has none.
        let mut first = Vec::new();
        extra_features(
            &ChunkHistory {
                decisions: vec![0],
                probes: Vec::new(),
            },
            &mut first,
        );
        assert!(first.is_empty());
    }

    #[test]
    fn two_label_probes_decide_at_one_half_and_scores_weigh_harm_half() {
        assert_eq!(probe_decision(&[0.5, 0.5]), 1);
        assert_eq!(probe_decision(&[0.6, 0.4]), 0);
        assert_eq!(first_argmax(&[0.2, 0.4, 0.4]), 1);
        assert!((benefit_harm_score([0.0, 0.0]) - 0.25).abs() < 1e-7);
    }
}
