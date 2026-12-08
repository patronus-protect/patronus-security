// SPDX-License-Identifier: GPL-3.0-only
//! Early exits inside one L3 encoder pass on ONNX Runtime.
//!
//! `scripts/l3_early_exit/segment_onnx.py` cuts the L3 ONNX at the exit layers of the model's
//! manifest into segment graphs and writes `segments.json`. [`SegmentedEncoder`] runs short
//! windows on the monolithic session and long ones on those segments in order: after each exit
//! layer it pools the hidden state (masked mean over the tokens) and lets the exit head score it
//! on its own thread while the next segment already runs; rows the head decided leave the batch
//! before the segment after that, which continues from the same hidden state. The exit head is
//! the NTDB L2 head ([`NtdbExitHead`]) fed with the layer's pooled representation instead of the
//! static embedding mean. Rows the L2 already decided (exit 0) never enter the encoder. Segment 0
//! also returns the tensors every layer shares (attention masks, rotary tables); the later
//! segments take them as inputs, row-compacted with the batch, instead of recomputing them.
use std::{ffi::CStr, path::Path, sync::OnceLock};

use ort::{
    environment::Environment,
    session::{builder::GraphOptimizationLevel, RunOptions, Session, SessionInputValue},
    value::{DynValue, Tensor},
    AsPointer,
};
use serde::Deserialize;

use super::ntdb_executor::{ntdb_error, NtdbExecutor, NtdbResult};
use crate::NtdbOperatingPoint;

#[derive(Debug, Deserialize)]
struct SegmentsManifest {
    hidden_size: usize,
    logits: String,
    exit_layers: Vec<usize>,
    segments: Vec<SegmentSpec>,
}

#[derive(Debug, Deserialize)]
struct SegmentSpec {
    file: String,
    end_layer: usize,
    hidden_input: Option<String>,
    #[serde(default)]
    side_inputs: Vec<String>,
    graph_inputs: Vec<String>,
    output: String,
    #[serde(default)]
    side_outputs: Vec<SideOutput>,
}

#[derive(Debug, Deserialize)]
struct SideOutput {
    name: String,
    batched: bool,
}

/// A tensor segment 0 computes once for the later segments (attention masks, rotary tables).
/// It stays the ONNX Runtime value segment 0 returned and is only copied when rows leave.
struct SideTensor {
    name: String,
    batched: bool,
    value: DynValue,
}

impl SideTensor {
    fn keep_rows(&mut self, keep: &[usize]) -> NtdbResult<()> {
        if self.batched {
            self.value = compact(&self.value, keep)?;
        }
        Ok(())
    }
}

/// Rows `keep` of a batched f32 or bool tensor as a new tensor.
fn compact(value: &DynValue, keep: &[usize]) -> NtdbResult<DynValue> {
    if let Ok((shape, values)) = value.try_extract_tensor::<f32>() {
        let (shape, width) = kept_shape(shape, keep.len());
        return Ok(Tensor::from_array((shape, gather_rows(values, width, keep)))?.into_dyn());
    }
    let (shape, values) = value.try_extract_tensor::<bool>()?;
    let (shape, width) = kept_shape(shape, keep.len());
    Ok(Tensor::from_array((shape, gather_rows(values, width, keep)))?.into_dyn())
}

/// The shape with `rows` rows and the number of values per row.
fn kept_shape(shape: &[i64], rows: usize) -> (Vec<usize>, usize) {
    let mut shape = shape.iter().map(|dim| *dim as usize).collect::<Vec<_>>();
    let width = shape[1..].iter().product::<usize>();
    shape[0] = rows;
    (shape, width)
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

    /// Whether the exit after `layer` can decide anything; a disabled exit is neither pooled
    /// nor scored.
    fn enabled(&self, _layer: usize) -> bool {
        true
    }
}

/// The NTDB L2 head of one model as exit head: a row leaves when its promote score stays below
/// the threshold (the package's own promote threshold unless overridden for that exit layer).
/// An override of negative infinity turns the exit off.
pub struct NtdbExitHead<'a> {
    pub executor: &'a mut NtdbExecutor,
    pub model_id: String,
    pub operating_point: NtdbOperatingPoint,
    /// `(layer, threshold)` overrides of the promote threshold.
    pub thresholds: Vec<(usize, f32)>,
}

impl NtdbExitHead<'_> {
    fn threshold(&self, layer: usize) -> Option<f32> {
        self.thresholds
            .iter()
            .find(|(exit, _)| *exit == layer)
            .map(|(_, threshold)| *threshold)
    }
}

impl ExitDecider for NtdbExitHead<'_> {
    fn enabled(&self, layer: usize) -> bool {
        self.threshold(layer) != Some(f32::NEG_INFINITY)
    }

    fn decide(&mut self, layer: usize, pooled: Vec<f32>, rows: usize) -> NtdbResult<Vec<bool>> {
        let threshold = self.threshold(layer);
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
/// The encoder's own sessions (`shared`) allocate from one CPU arena registered on the
/// environment instead of an arena of their own: they run one after another, so the arena holds
/// the peak of one run instead of one peak per session. They plan no memory pattern: the segments
/// run on a batch that shrinks after every exit (a plan per batch shape), and the pattern's one
/// large block per run would fragment the shared arena (2048 tokens x 8 rows: over 6 GB peak
/// resident memory with it, 4.7 GB without).
fn load_session_with(path: &Path, intra_threads: usize, shared: bool) -> NtdbResult<Session> {
    let error = |error: String| ntdb_error(format!("failed to configure ORT session: {error}"));
    let mut builder = Session::builder()
        .map_err(|e| error(e.to_string()))?
        .with_memory_pattern(!shared)
        .map_err(|e| error(e.to_string()))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| error(e.to_string()))?
        .with_intra_threads(intra_threads)
        .map_err(|e| error(e.to_string()))?
        .with_inter_threads(1)
        .map_err(|e| error(e.to_string()))?;
    if shared {
        register_shared_cpu_arena()?;
        builder = builder
            .with_env_allocators()
            .map_err(|e| error(e.to_string()))?;
    }
    crate::ml::onnx::commit_session(builder, path)
        .map_err(|error| ntdb_error(format!("failed to load {}: {error}", path.display())))
}

/// A standalone monolithic ONNX Runtime CPU session with its own arena.
pub fn load_session(path: &Path, intra_threads: usize) -> NtdbResult<Session> {
    load_session_with(path, intra_threads, false)
}

/// Registers one CPU arena allocator on the ONNX Runtime environment, once per process.
fn register_shared_cpu_arena() -> NtdbResult<()> {
    static REGISTERED: OnceLock<Result<(), String>> = OnceLock::new();
    REGISTERED
        .get_or_init(|| {
            let environment = Environment::current().map_err(|error| error.to_string())?;
            let api = ort::api();
            let check = |status: ort::sys::OrtStatusPtr| -> Result<(), String> {
                if status.0.is_null() {
                    return Ok(());
                }
                // SAFETY: a non-null status from the ORT API carries a C string message and
                // is released exactly once here.
                let message = unsafe {
                    let text = CStr::from_ptr((api.GetErrorMessage)(status.0))
                        .to_string_lossy()
                        .into_owned();
                    (api.ReleaseStatus)(status.0);
                    text
                };
                Err(message)
            };
            let mut memory_info = std::ptr::null_mut();
            let mut arena = std::ptr::null_mut();
            // The arena grows by what a run requests (kSameAsRequested) instead of doubling, so
            // after a long window it does not hold up to twice that window's peak.
            let keys = [c"arena_extend_strategy".as_ptr()];
            let values = [1_usize];
            // SAFETY: plain ORT C API calls on valid out-pointers; the memory info and the arena
            // config are released after the registration copied them, and the environment
            // outlives the call.
            unsafe {
                check((api.CreateCpuMemoryInfo)(
                    ort::sys::OrtAllocatorType::OrtArenaAllocator,
                    ort::sys::OrtMemType::OrtMemTypeDefault,
                    &mut memory_info,
                ))?;
                if let Err(error) = check((api.CreateArenaCfgV2)(
                    keys.as_ptr(),
                    values.as_ptr(),
                    keys.len(),
                    &mut arena,
                )) {
                    (api.ReleaseMemoryInfo)(memory_info);
                    return Err(error);
                }
                let registered = check((api.CreateAndRegisterAllocator)(
                    environment.ptr().cast_mut(),
                    memory_info,
                    arena,
                ));
                (api.ReleaseArenaCfg)(arena);
                (api.ReleaseMemoryInfo)(memory_info);
                registered
            }
        })
        .clone()
        .map_err(|error| ntdb_error(format!("failed to register the shared CPU arena: {error}")))
}

/// Windows shorter than this many tokens run the monolithic session by default: the segmented
/// path only pays off on long windows.
pub const DEFAULT_SEGMENTED_FROM_TOKENS: usize = 1024;

/// One L3 encoder as its monolithic session and its segment graphs. Windows shorter than
/// `segmented_from_tokens` run the monolithic session; longer ones run the segments in order with
/// speculative early exits.
pub struct SegmentedEncoder {
    monolithic: Session,
    logits: String,
    segments: Vec<Segment>,
    hidden_size: usize,
    exit_layers: Vec<usize>,
    segmented_from_tokens: usize,
}

impl SegmentedEncoder {
    /// Load the monolithic `model` and `dir/segments.json` with its segment graphs.
    pub fn load(
        model: &Path,
        dir: &Path,
        intra_threads: usize,
        segmented_from_tokens: usize,
    ) -> NtdbResult<Self> {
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
                    session: load_session_with(&dir.join(&spec.file), intra_threads, true)?,
                    spec,
                })
            })
            .collect::<NtdbResult<Vec<_>>>()?;
        Ok(Self {
            monolithic: load_session_with(model, intra_threads, true)?,
            logits: manifest.logits,
            segments,
            hidden_size: manifest.hidden_size,
            exit_layers: manifest.exit_layers,
            segmented_from_tokens,
        })
    }

    /// 1-based encoder layers after which a row may leave.
    pub fn exit_layers(&self) -> &[usize] {
        &self.exit_layers
    }

    pub fn hidden_size(&self) -> usize {
        self.hidden_size
    }

    /// Logits of every row of the batch from the monolithic session, one vector per row.
    pub fn monolithic_logits(&mut self, batch: &TokenBatch) -> NtdbResult<Vec<Vec<f32>>> {
        let shape = [batch.rows, batch.sequence];
        let outputs = self.monolithic.run(ort::inputs![
            "input_ids" => Tensor::from_array((shape, batch.input_ids.clone()))?,
            "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone()))?,
        ])?;
        let (_shape, values) = outputs[self.logits.as_str()].try_extract_tensor::<f32>()?;
        if batch.rows == 0 || values.len() % batch.rows != 0 {
            return Err(ntdb_error("monolithic logits do not match the batch"));
        }
        Ok(values
            .chunks(values.len() / batch.rows)
            .map(<[f32]>::to_vec)
            .collect())
    }

    /// Run the batch. `l2_decided` marks rows the L2 already decided (exit 0); they skip the
    /// encoder. Outcomes come back in the order of the input rows.
    ///
    /// Windows of at least `segmented_from_tokens` tokens run the segments with speculative
    /// exits: while the exit head scores the rows after an exit layer on its own thread, the next
    /// segment already runs on all of them; the rows the head decided are then dropped from that
    /// segment's output (their speculative work discarded) before the following segment, and
    /// when the head decides every remaining row it terminates the speculative segment. The
    /// heads stay off the critical path, so a batch where no head fires costs the plain model.
    pub fn run(
        &mut self,
        batch: &TokenBatch,
        l2_decided: &[bool],
        decider: &mut (impl ExitDecider + Send),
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
        if active.is_empty() {
            return Ok(outcomes);
        }
        let mut input_ids = gather_rows(&batch.input_ids, sequence, &active);
        let mut attention_mask = gather_rows(&batch.attention_mask, sequence, &active);
        if sequence < self.segmented_from_tokens {
            let logits = self.monolithic_logits(&TokenBatch {
                input_ids,
                attention_mask,
                rows: active.len(),
                sequence,
            })?;
            for (row, logits) in active.into_iter().zip(logits) {
                outcomes[row] = ExitOutcome::Full { logits };
            }
            return Ok(outcomes);
        }
        let hidden_size = self.hidden_size;
        let width = sequence * hidden_size;
        let mut sides: Vec<SideTensor> = Vec::new();
        let (first, rest) = self
            .segments
            .split_first_mut()
            .ok_or_else(|| ntdb_error("segments.json lists no segment"))?;
        let mut hidden = first.run(
            &input_ids,
            &attention_mask,
            None,
            &mut sides,
            sequence,
            &RunOptions::new()?,
        )?;
        let mut layer = first.spec.end_layer;
        for segment in rest {
            let count = active.len();
            let options = RunOptions::new()?;
            let (output, decided) = {
                let (_shape, values) = hidden.try_extract_tensor::<f32>()?;
                if values.len() != count * width {
                    return Err(ntdb_error(
                        "segment output does not match the hidden state shape",
                    ));
                }
                if decider.enabled(layer) {
                    let mask = &attention_mask;
                    let decider = &mut *decider;
                    let options = &options;
                    std::thread::scope(|scope| {
                        let head = scope.spawn(move || {
                            let pooled = masked_mean(values, mask, count, sequence, hidden_size);
                            let decided = decider.decide(layer, pooled, count)?;
                            // Every row is decided: stop the speculative segment.
                            if decided.len() == count && decided.iter().all(|row| *row) {
                                options.terminate()?;
                            }
                            NtdbResult::Ok(decided)
                        });
                        let output = segment.run(
                            &input_ids,
                            &attention_mask,
                            Some(&hidden),
                            &mut sides,
                            sequence,
                            options,
                        );
                        let decided = head
                            .join()
                            .map_err(|_| ntdb_error("exit head panicked"))??;
                        if decided.len() == count && decided.iter().all(|row| *row) {
                            return Ok((None, decided));
                        }
                        NtdbResult::Ok((Some(output?), decided))
                    })?
                } else {
                    let output = segment.run(
                        &input_ids,
                        &attention_mask,
                        Some(&hidden),
                        &mut sides,
                        sequence,
                        &options,
                    )?;
                    (Some(output), vec![false; count])
                }
            };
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
            let Some(output) = output.filter(|_| !keep.is_empty()) else {
                return Ok(outcomes);
            };
            hidden = output;
            if keep.len() < count {
                hidden = compact(&hidden, &keep)?;
                input_ids = gather_rows(&input_ids, sequence, &keep);
                attention_mask = gather_rows(&attention_mask, sequence, &keep);
                for side in &mut sides {
                    side.keep_rows(&keep)?;
                }
                active = keep.into_iter().map(|position| active[position]).collect();
            }
            layer = segment.spec.end_layer;
        }
        // `hidden` now holds the logits of the last segment for the rows still active.
        let (_shape, values) = hidden.try_extract_tensor::<f32>()?;
        let classes = values.len() / active.len();
        for (position, row) in active.iter().enumerate() {
            outcomes[*row] = ExitOutcome::Full {
                logits: values[position * classes..(position + 1) * classes].to_vec(),
            };
        }
        Ok(outcomes)
    }
}

impl Segment {
    /// Runs the segment and returns its main output; segment 0 also replaces `sides`. The hidden
    /// state and the side tensors go in as the values the previous segment returned, uncopied.
    fn run(
        &mut self,
        input_ids: &[i64],
        attention_mask: &[i64],
        hidden: Option<&DynValue>,
        sides: &mut Vec<SideTensor>,
        sequence: usize,
        options: &RunOptions,
    ) -> NtdbResult<DynValue> {
        let rows = input_ids.len() / sequence;
        let mut inputs = Vec::<(String, SessionInputValue<'_>)>::with_capacity(
            1 + self.spec.side_inputs.len() + self.spec.graph_inputs.len(),
        );
        for name in &self.spec.side_inputs {
            let side = sides
                .iter()
                .find(|side| side.name == *name)
                .ok_or_else(|| ntdb_error(format!("segment side input {name} is missing")))?;
            inputs.push((name.clone(), (&side.value).into()));
        }
        if let Some(name) = &self.spec.hidden_input {
            let hidden = hidden.ok_or_else(|| ntdb_error("segment hidden input is missing"))?;
            inputs.push((name.clone(), hidden.into()));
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
        let mut outputs = self.session.run_with_options(inputs, options)?;
        let mut take = |name: &str| {
            outputs
                .remove(name)
                .ok_or_else(|| ntdb_error(format!("segment output {name} is missing")))
        };
        let output = take(&self.spec.output)?;
        if !self.spec.side_outputs.is_empty() {
            *sides = self
                .spec
                .side_outputs
                .iter()
                .map(|spec| {
                    Ok(SideTensor {
                        name: spec.name.clone(),
                        batched: spec.batched,
                        value: take(&spec.name)?,
                    })
                })
                .collect::<NtdbResult<_>>()?;
        }
        Ok(output)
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
    use ort::value::Tensor;

    use super::{compact, gather_rows, masked_mean};

    #[test]
    fn gather_rows_keeps_the_listed_rows_in_order() {
        let values = [1, 1, 2, 2, 3, 3];
        assert_eq!(gather_rows(&values, 2, &[2, 0]), vec![3, 3, 1, 1]);
        assert!(gather_rows(&values, 2, &[]).is_empty());
    }

    #[test]
    fn compact_keeps_the_listed_rows_of_f32_and_bool_tensors() {
        let floats = Tensor::from_array(([3_usize, 1, 2], vec![1.0_f32, 1.5, 2.0, 2.5, 3.0, 3.5]))
            .unwrap()
            .into_dyn();
        let kept = compact(&floats, &[2, 0]).unwrap();
        let (shape, values) = kept.try_extract_tensor::<f32>().unwrap();
        assert_eq!(&shape[..], &[2, 1, 2]);
        assert_eq!(values, &[3.0, 3.5, 1.0, 1.5]);

        let flags = Tensor::from_array(([2_usize, 2], vec![true, false, false, true]))
            .unwrap()
            .into_dyn();
        let kept = compact(&flags, &[1]).unwrap();
        let (shape, values) = kept.try_extract_tensor::<bool>().unwrap();
        assert_eq!(&shape[..], &[1, 2]);
        assert_eq!(values, &[false, true]);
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
