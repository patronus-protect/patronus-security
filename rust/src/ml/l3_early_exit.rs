// SPDX-License-Identifier: GPL-3.0-only
//! Early exits inside one L3 encoder pass on ONNX Runtime.
//!
//! `scripts/l3_early_exit/segment_onnx.py` cuts the L3 ONNX at the exit layers of the model's
//! manifest into segment graphs and writes `segments.json`. [`SegmentedEncoder`] runs those
//! segments in order: after each exit layer it pools the hidden state (masked mean over the
//! tokens), asks the exit head which rows are decided, drops those rows from the batch and runs
//! the next segment on the remaining rows only, continuing from the same hidden state. The exit
//! head is the NTDB L2 head ([`NtdbExitHead`]) fed with the layer's pooled representation instead
//! of the static embedding mean. Rows the L2 already decided (exit 0) never enter the encoder.
use std::path::Path;

use ort::{
    session::{builder::GraphOptimizationLevel, Session, SessionInputValue},
    value::Tensor,
};
use serde::Deserialize;

use super::ntdb_executor::{ntdb_error, NtdbExecutor, NtdbResult};
use crate::NtdbOperatingPoint;

#[derive(Debug, Deserialize)]
struct SegmentsManifest {
    hidden_size: usize,
    exit_layers: Vec<usize>,
    segments: Vec<SegmentSpec>,
}

#[derive(Debug, Deserialize)]
struct SegmentSpec {
    file: String,
    end_layer: usize,
    hidden_input: Option<String>,
    graph_inputs: Vec<String>,
    output: String,
}

struct Segment {
    session: Session,
    spec: SegmentSpec,
}

/// Where a row of the batch was decided.
#[derive(Debug, Clone, PartialEq)]
pub enum ExitOutcome {
    /// Decided by the exit after this 1-based encoder layer (0: the L2 before the encoder).
    Exited { layer: usize },
    /// Ran the whole encoder; the model's logits.
    Full { logits: Vec<f32> },
}

/// Decides, per exit, which rows leave the batch.
pub trait ExitDecider {
    /// `pooled` holds `rows` masked-mean hidden states of width `hidden_size` after the 1-based
    /// encoder layer `layer`; returns one flag per row, `true` when the row is decided.
    fn decide(&mut self, layer: usize, pooled: Vec<f32>, rows: usize) -> NtdbResult<Vec<bool>>;
}

/// The NTDB L2 head of one model as exit head: a row leaves when its promote score stays below
/// the threshold (the package's own promote threshold unless overridden for that exit layer).
pub struct NtdbExitHead<'a> {
    pub executor: &'a mut NtdbExecutor,
    pub model_id: String,
    pub operating_point: NtdbOperatingPoint,
    /// `(layer, threshold)` overrides of the promote threshold.
    pub thresholds: Vec<(usize, f32)>,
}

impl ExitDecider for NtdbExitHead<'_> {
    fn decide(&mut self, layer: usize, pooled: Vec<f32>, rows: usize) -> NtdbResult<Vec<bool>> {
        let threshold = self
            .thresholds
            .iter()
            .find(|(exit, _)| *exit == layer)
            .map(|(_, threshold)| *threshold);
        Ok(self
            .executor
            .promote_scores(&self.model_id, pooled, rows, self.operating_point)?
            .into_iter()
            .map(|(score, own)| score < threshold.unwrap_or(own))
            .collect())
    }
}

impl<F> ExitDecider for F
where
    F: FnMut(usize, Vec<f32>, usize) -> NtdbResult<Vec<bool>>,
{
    fn decide(&mut self, layer: usize, pooled: Vec<f32>, rows: usize) -> NtdbResult<Vec<bool>> {
        self(layer, pooled, rows)
    }
}

/// A padded batch of token ids (`rows` x `sequence`, row-major) and its attention mask.
pub struct TokenBatch {
    pub input_ids: Vec<i64>,
    pub attention_mask: Vec<i64>,
    pub rows: usize,
    pub sequence: usize,
}

/// ONNX Runtime CPU session with the settings the segments and the monolithic reference share.
pub fn load_session(path: &Path, intra_threads: usize) -> NtdbResult<Session> {
    let error = |error: String| ntdb_error(format!("failed to configure ORT session: {error}"));
    let builder = Session::builder()
        .map_err(|e| error(e.to_string()))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| error(e.to_string()))?
        .with_intra_threads(intra_threads)
        .map_err(|e| error(e.to_string()))?
        .with_inter_threads(1)
        .map_err(|e| error(e.to_string()))?;
    crate::ml::onnx::commit_session(builder, path)
        .map_err(|error| ntdb_error(format!("failed to load {}: {error}", path.display())))
}

/// The segment graphs of one L3 encoder, run in order with early exits.
pub struct SegmentedEncoder {
    segments: Vec<Segment>,
    hidden_size: usize,
    exit_layers: Vec<usize>,
}

impl SegmentedEncoder {
    /// Load `dir/segments.json` and its segment graphs.
    pub fn load(dir: &Path, intra_threads: usize) -> NtdbResult<Self> {
        let manifest_path = dir.join("segments.json");
        let manifest: SegmentsManifest =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).map_err(|error| {
                ntdb_error(format!(
                    "failed to read {}: {error}",
                    manifest_path.display()
                ))
            })?)
            .map_err(|error| ntdb_error(format!("invalid segments.json: {error}")))?;
        let ends = manifest
            .segments
            .iter()
            .map(|segment| segment.end_layer)
            .collect::<Vec<_>>();
        if ends.len() != manifest.exit_layers.len() + 1
            || ends[..manifest.exit_layers.len()] != manifest.exit_layers[..]
        {
            return Err(ntdb_error(
                "segments.json: segment ends do not match the exit layers",
            ));
        }
        let segments = manifest
            .segments
            .into_iter()
            .map(|spec| {
                Ok(Segment {
                    session: load_session(&dir.join(&spec.file), intra_threads)?,
                    spec,
                })
            })
            .collect::<NtdbResult<Vec<_>>>()?;
        Ok(Self {
            segments,
            hidden_size: manifest.hidden_size,
            exit_layers: manifest.exit_layers,
        })
    }

    /// 1-based encoder layers after which a row may leave.
    pub fn exit_layers(&self) -> &[usize] {
        &self.exit_layers
    }

    pub fn hidden_size(&self) -> usize {
        self.hidden_size
    }

    /// Run the batch. `l2_decided` marks rows the L2 already decided (exit 0); they skip the
    /// encoder. Outcomes come back in the order of the input rows.
    pub fn run(
        &mut self,
        batch: &TokenBatch,
        l2_decided: &[bool],
        decider: &mut impl ExitDecider,
    ) -> NtdbResult<Vec<ExitOutcome>> {
        let TokenBatch { rows, sequence, .. } = *batch;
        if batch.input_ids.len() != rows * sequence
            || batch.attention_mask.len() != rows * sequence
            || l2_decided.len() != rows
        {
            return Err(ntdb_error("token batch shape does not match its rows"));
        }
        let mut outcomes = vec![ExitOutcome::Exited { layer: 0 }; rows];
        let mut active = (0..rows)
            .filter(|row| !l2_decided[*row])
            .collect::<Vec<_>>();
        let mut input_ids = gather_rows(&batch.input_ids, sequence, &active);
        let mut attention_mask = gather_rows(&batch.attention_mask, sequence, &active);
        let mut hidden: Vec<f32> = Vec::new();
        let width = sequence * self.hidden_size;
        let last = self.segments.len() - 1;
        for (index, segment) in self.segments.iter_mut().enumerate() {
            if active.is_empty() {
                break;
            }
            let count = active.len();
            let output = segment.run(
                &input_ids,
                &attention_mask,
                std::mem::take(&mut hidden),
                count,
                sequence,
                self.hidden_size,
            )?;
            if index == last {
                let classes = output.len() / count;
                for (position, row) in active.iter().enumerate() {
                    outcomes[*row] = ExitOutcome::Full {
                        logits: output[position * classes..(position + 1) * classes].to_vec(),
                    };
                }
                break;
            }
            if output.len() != count * width {
                return Err(ntdb_error(
                    "segment output does not match the hidden state shape",
                ));
            }
            let layer = segment.spec.end_layer;
            let pooled = masked_mean(&output, &attention_mask, count, sequence, self.hidden_size);
            let decided = decider.decide(layer, pooled, count)?;
            if decided.len() != count {
                return Err(ntdb_error("exit head returned a wrong number of decisions"));
            }
            let keep = (0..count)
                .filter(|position| !decided[*position])
                .collect::<Vec<_>>();
            for (position, row) in active.iter().enumerate() {
                if decided[position] {
                    outcomes[*row] = ExitOutcome::Exited { layer };
                }
            }
            if keep.len() == count {
                hidden = output;
                continue;
            }
            hidden = gather_rows(&output, width, &keep);
            input_ids = gather_rows(&input_ids, sequence, &keep);
            attention_mask = gather_rows(&attention_mask, sequence, &keep);
            active = keep.into_iter().map(|position| active[position]).collect();
        }
        Ok(outcomes)
    }
}

impl Segment {
    fn run(
        &mut self,
        input_ids: &[i64],
        attention_mask: &[i64],
        hidden: Vec<f32>,
        rows: usize,
        sequence: usize,
        hidden_size: usize,
    ) -> NtdbResult<Vec<f32>> {
        let mut inputs = Vec::<(String, SessionInputValue<'_>)>::with_capacity(3);
        if let Some(name) = &self.spec.hidden_input {
            inputs.push((
                name.clone(),
                Tensor::from_array(([rows, sequence, hidden_size], hidden))?.into(),
            ));
        }
        for name in &self.spec.graph_inputs {
            let values = match name.as_str() {
                "input_ids" => input_ids,
                "attention_mask" => attention_mask,
                other => return Err(ntdb_error(format!("unknown segment input {other}"))),
            };
            inputs.push((
                name.clone(),
                Tensor::from_array(([rows, sequence], values.to_vec()))?.into(),
            ));
        }
        let outputs = self.session.run(inputs)?;
        let value = outputs
            .get(&self.spec.output)
            .ok_or_else(|| ntdb_error(format!("segment output {} is missing", self.spec.output)))?;
        let (_shape, values) = value.try_extract_tensor::<f32>()?;
        Ok(values.to_vec())
    }
}

/// Rows `keep` of a row-major matrix with rows of `width` values.
fn gather_rows<T: Copy>(values: &[T], width: usize, keep: &[usize]) -> Vec<T> {
    let mut out = Vec::with_capacity(keep.len() * width);
    for row in keep {
        out.extend_from_slice(&values[row * width..(row + 1) * width]);
    }
    out
}

/// Mean of the hidden states over the tokens the attention mask keeps, one row per text.
fn masked_mean(
    hidden: &[f32],
    attention_mask: &[i64],
    rows: usize,
    sequence: usize,
    hidden_size: usize,
) -> Vec<f32> {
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
    pooled
}

#[cfg(test)]
mod tests {
    use super::{gather_rows, masked_mean};

    #[test]
    fn gather_rows_keeps_the_listed_rows_in_order() {
        let values = [1, 1, 2, 2, 3, 3];
        assert_eq!(gather_rows(&values, 2, &[2, 0]), vec![3, 3, 1, 1]);
        assert!(gather_rows(&values, 2, &[]).is_empty());
    }

    #[test]
    fn masked_mean_ignores_padding() {
        // Two rows, three tokens, width two; the second row pads its last token.
        let hidden = [
            1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 1.0, 1.0, 3.0, 3.0, 100.0, 100.0,
        ];
        let mask = [1, 1, 1, 1, 1, 0];
        assert_eq!(
            masked_mean(&hidden, &mask, 2, 3, 2),
            vec![3.0, 4.0, 2.0, 2.0]
        );
    }
}
