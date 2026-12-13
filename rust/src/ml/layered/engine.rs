// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit NTDB engine of Ark, split into Ark's L2 and L3 (Wolf with exits): a text's
//! chunks are Wolf's own windows; each chunk leaves at the first exit whose Benefit/Harm promoter
//! lets it go, with the logits of that exit's 1-vs-rest heads, or runs the whole model and keeps
//! its logits. The document pools the chunks class-wise with Wolf's smoothmax, as Wolf does on
//! its own.
//!
//! Exit 0, the masked mean of the token embeddings (the first segment cut from Wolf's model), is
//! Ark's L2 ([`LayeredExit0`], a Core [`LayerModel`] through [`LayeredL2`]): it answers the
//! chunks its promoter lets go and escalates the rest, its answers in the escalation's `chunks`.
//! L3 ([`LayeredExitEngine::run_l3`]) runs only the chunks exit 0 kept, from layer 1 on through
//! the deeper exits, in Wolf's loop ([`WolfRunner::pool_windows`]), and pools them with exit 0's
//! answers.
//!
//! An exited chunk's head for class `c` gives the logits `(rest, c)`; its class value is the log
//! odds `c - rest`. A chunk that runs the whole model keeps the model's logits unchanged, so with
//! no exit the document equals Wolf's own answer.

use std::collections::HashSet;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};

use patronus_ark_core::aggregation::ClassPool;
use patronus_ark_core::cascade::{EscalationSignal, LayerModel, LayerOutput};
use patronus_ark_core::wolf::{WolfProgress, WolfRunner, WolfWindow, WolfWindowing};
use patronus_ark_core::{OnnxRuntimeOptions, ScanControl, ScanError};

use super::encoder::{
    row_logits, ExitOutcome, LayeredExitDecider, SegmentDevice, SegmentedEncoder, TokenBatch,
    TokenEmbeddings,
};
use super::manifest::LayeredExitManifest;
use super::promoter::{ChunkHistory, LayeredExitModels};
use crate::ml::ntdb_executor::{ntdb_error, NtdbResult};

/// Where one chunk was decided and its class values there, in log-odds units.
#[derive(Debug, Clone, PartialEq)]
pub struct ChunkLogits {
    /// The exit layer, or the model's layer count when the chunk ran the whole model.
    pub layer: usize,
    /// One value per class, in the package's label order.
    pub logits: [f64; 2],
}

/// The document's decision over its chunks.
#[derive(Debug, Clone, PartialEq)]
pub struct LayeredDocument {
    /// The pooled injection-minus-benign logit.
    pub logit: f64,
    pub probability: f64,
    /// The package's document threshold at the operating point.
    pub threshold: f64,
    /// `probability > threshold`, the model's published rule.
    pub matched: bool,
}

/// The operating points a request can name, each of which a package Ark runs must carry: the
/// promoter plan and the document threshold both come from `ntdb_operating_point` (through
/// [`package_point`]).
pub const REQUESTABLE_POINTS: [crate::NtdbOperatingPoint; 5] = [
    crate::NtdbOperatingPoint::BestPromote,
    crate::NtdbOperatingPoint::BestF1,
    crate::NtdbOperatingPoint::BestFprInF1,
    crate::NtdbOperatingPoint::BestFnrInF1,
    crate::NtdbOperatingPoint::BestLatencyInF1,
];

/// The package's operating point for the `ntdb_operating_point` a request names, as its
/// promoter plan and its document threshold. `ark_api_short_injection_utility` takes the
/// default point: a layered package has no rule by text length.
pub fn package_point(point: crate::NtdbOperatingPoint) -> &'static str {
    match point {
        crate::NtdbOperatingPoint::ArkApiShortInjectionUtility => {
            crate::NtdbOperatingPoint::BestPromote.as_str()
        }
        point => point.as_str(),
    }
}

/// One chunk of a document: the bytes of the text it covers and where it was decided.
#[derive(Debug, Clone, PartialEq)]
pub struct LayeredChunk {
    pub bytes: Range<usize>,
    pub decided: ChunkLogits,
}

/// A document run of L2 and L3: its decision and its chunks in text order.
#[derive(Debug, Clone, PartialEq)]
pub struct LayeredDocumentRun {
    pub document: LayeredDocument,
    pub chunks: Vec<LayeredChunk>,
}

/// The package's manifest at `package_dir`, validated: two classes, as Wolf pools them.
fn read_manifest(package_dir: &Path) -> NtdbResult<LayeredExitManifest> {
    let path = package_dir.join("manifest.json");
    let manifest = LayeredExitManifest::parse(
        &std::fs::read_to_string(&path)
            .map_err(|error| ntdb_error(format!("failed to read {}: {error}", path.display())))?,
    )?;
    manifest.validate()?;
    if manifest.task.labels.len() != 2 {
        return Err(ntdb_error(
            "the layered-exit path pools two classes, as the L3 model does",
        ));
    }
    Ok(manifest)
}

/// The package's document threshold at `operating_point`.
fn document_threshold(manifest: &LayeredExitManifest, operating_point: &str) -> NtdbResult<f64> {
    manifest
        .document
        .thresholds
        .get(operating_point)
        .copied()
        .ok_or_else(|| {
            ntdb_error(format!(
                "layered NTDB package has no operating point {operating_point}"
            ))
        })
}

/// L3 of a layered-exit package: Wolf's model cut at the package's exits, with the heads and
/// promoters of the exits after layer 0. The encoder is shared with Wolf's runner
/// ([`Self::encoder`]), so Wolf-only requests run on the same segments.
pub struct LayeredExitEngine {
    manifest: LayeredExitManifest,
    models: LayeredExitModels,
    encoder: Arc<Mutex<SegmentedEncoder>>,
}

impl LayeredExitEngine {
    /// Load the package in `package_dir` on `l3_model`, the ONNX export of the L3 model Ark
    /// loads (any precision), cut at the package's exits, with the encoder on `device` (on the
    /// host when `None`), with the ONNX Runtime `options` of the L3 model's own session.
    pub fn load(
        package_dir: &Path,
        l3_model: &Path,
        options: OnnxRuntimeOptions,
        device: Option<SegmentDevice>,
    ) -> NtdbResult<Self> {
        let manifest = read_manifest(package_dir)?;
        let encoder = SegmentedEncoder::load(l3_model, &manifest.exit_layers(), options, device)?;
        let models = LayeredExitModels::load(package_dir, &manifest)?;
        Ok(Self {
            manifest,
            models,
            encoder: Arc::new(Mutex::new(encoder)),
        })
    }

    /// The encoder, for Wolf's runner (`WolfRunner::with_encoder`).
    pub fn encoder(&self) -> patronus_ark_core::wolf::SharedWolfEncoder {
        self.encoder.clone()
    }

    /// Fails unless the package carries every point a request can name
    /// ([`REQUESTABLE_POINTS`]); every exit carries the document's points.
    pub fn require_requestable_points(&self) -> NtdbResult<()> {
        for point in REQUESTABLE_POINTS {
            self.document_threshold(point.as_str())?;
        }
        Ok(())
    }

    /// The package's document threshold at `operating_point`.
    pub fn document_threshold(&self, operating_point: &str) -> NtdbResult<f64> {
        document_threshold(&self.manifest, operating_point)
    }

    /// L3 on `text` at `operating_point`, after L2 (exit 0) escalated it with `signal`: the
    /// windows of `runner` whose bytes exit 0 answered (`signal.chunks`) keep that answer; the
    /// others run from layer 1 on and leave by the point's promoter plan, in Wolf's loop and
    /// batches ([`WolfRunner::pool_windows`]). The document pools all of them at the runner's
    /// temperature and takes the point's threshold. A cancelled or timed-out `control` stops
    /// the segment that runs; `progress` counts the windows of the whole text, exit 0's
    /// included.
    pub fn run_l3(
        &mut self,
        runner: &WolfRunner,
        text: &str,
        signal: &EscalationSignal,
        operating_point: &str,
        control: &ScanControl,
        progress: Option<&mut dyn FnMut(WolfProgress)>,
    ) -> NtdbResult<LayeredDocumentRun> {
        let threshold = self.document_threshold(operating_point)?;
        let windowing = runner.windowing();
        let windows = windowing.token_windows(text, control)?;
        let total = windows.len() as u64;
        let answered: HashSet<&Range<usize>> =
            signal.chunks.iter().map(|chunk| &chunk.span).collect();
        let deeper: Vec<WolfWindow> = windows
            .into_iter()
            .filter(|window| !answered.contains(&window.bytes))
            .collect();
        let mut pool =
            patronus_ark_core::cascade::ChunkLogits::pool(&signal.chunks, windowing.temperature())
                .map_err(ntdb_error)?;
        let mut chunks: Vec<LayeredChunk> = signal
            .chunks
            .iter()
            .map(|chunk| LayeredChunk {
                bytes: chunk.span.clone(),
                decided: ChunkLogits {
                    layer: 0,
                    logits: chunk.logits,
                },
            })
            .collect();
        let mut infer = |windowing: &WolfWindowing,
                         batch: &[WolfWindow],
                         control: &ScanControl|
         -> Result<Vec<[f64; 2]>, ScanError> {
            let (input_ids, attention_mask, sequence) = windowing.window_inputs(batch)?;
            let rows = self
                .chunks(
                    &TokenBatch {
                        input_ids,
                        attention_mask,
                        rows: batch.len(),
                        sequence,
                    },
                    operating_point,
                    control,
                )
                .map_err(scan_error)?;
            let logits = rows.iter().map(|row| row.logits).collect();
            chunks.extend(
                batch
                    .iter()
                    .zip(rows)
                    .map(|(window, decided)| LayeredChunk {
                        bytes: window.bytes.clone(),
                        decided,
                    }),
            );
            Ok(logits)
        };
        runner.pool_windows(
            &deeper,
            &mut pool,
            total,
            control,
            progress,
            Some(&mut infer),
        )?;
        control.check()?;
        chunks.sort_by_key(|chunk| chunk.bytes.start);
        Ok(LayeredDocumentRun {
            document: pooled_document(&pool, threshold)?,
            chunks,
        })
    }

    /// Each row of `batch` (one chunk exit 0 kept) decided at `operating_point` from layer 1
    /// on, in the order of the rows; a cancelled or timed-out `control` stops the segment that
    /// runs.
    pub fn chunks(
        &mut self,
        batch: &TokenBatch,
        operating_point: &str,
        control: &ScanControl,
    ) -> NtdbResult<Vec<ChunkLogits>> {
        let mut encoder = self
            .encoder
            .lock()
            .map_err(|_| ntdb_error("the L3 encoder is poisoned"))?;
        let layers = encoder.layers();
        let mut decider = LayeredExitDecider::new(
            &mut self.models,
            encoder.exit_layers(),
            encoder.hidden_size(),
            batch.rows,
            operating_point,
            true,
        )?;
        encoder
            .run(batch, &mut decider, control)?
            .into_iter()
            .map(|outcome| chunk_logits(outcome, layers))
            .collect()
    }
}

/// An NTDB error as a scan error: the scan error inside (a cancelled or timed-out run), else an
/// inference error.
fn scan_error(error: Box<dyn std::error::Error + Send + Sync>) -> ScanError {
    match error.downcast::<ScanError>() {
        Ok(error) => *error,
        Err(error) => ScanError::Inference(error.to_string()),
    }
}

/// One window exit 0 read: its bytes, its class values there and whether its promoter keeps
/// it for L3.
#[derive(Debug, Clone, PartialEq)]
pub struct Exit0Chunk {
    pub bytes: Range<usize>,
    pub logits: [f64; 2],
    pub continues: bool,
}

/// Exit 0 over a text: every window's answer, the document they pool to (L2's answer when no
/// later layer answers), and the highest promoter score against exit 0's threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct Exit0Run {
    pub chunks: Vec<Exit0Chunk>,
    pub document: LayeredDocument,
    pub promote_score: f64,
    pub promote_threshold: f64,
}

impl Exit0Run {
    /// L2's escalation when exit 0 kept any chunk (`None` otherwise): the spans of the chunks
    /// it kept, the answers of the others in `chunks`, the highest promoter score at exit 0's
    /// threshold, and whether exit 0's document detects the text on its own.
    pub fn escalation(&self, source: &str) -> Option<EscalationSignal> {
        let spans: Vec<Range<usize>> = self
            .chunks
            .iter()
            .filter(|chunk| chunk.continues)
            .map(|chunk| chunk.bytes.clone())
            .collect();
        if spans.is_empty() {
            return None;
        }
        Some(EscalationSignal {
            score: self.promote_score,
            threshold: self.promote_threshold,
            spans,
            chunks: self
                .chunks
                .iter()
                .filter(|chunk| !chunk.continues)
                .map(|chunk| patronus_ark_core::cascade::ChunkLogits {
                    span: chunk.bytes.clone(),
                    logits: chunk.logits,
                })
                .collect(),
            detected_alone: self.document.matched,
            source: source.to_string(),
        })
    }
}

/// Exit 0 of a layered-exit package on token batches: the token embeddings of Wolf's model
/// (the first segment, a host session of its own, so L2 never waits for L3's encoder) and the
/// package's exit-0 heads and promoter.
pub struct Exit0Heads {
    manifest: LayeredExitManifest,
    models: LayeredExitModels,
    embeddings: TokenEmbeddings,
}

/// One row of a batch at exit 0: its class values (the heads' log odds), its promoter score
/// and whether the promoter keeps it for L3.
#[derive(Debug, Clone, PartialEq)]
pub struct Exit0Row {
    pub logits: [f64; 2],
    pub score: f64,
    pub continues: bool,
}

impl Exit0Heads {
    /// Load exit 0 of the package in `package_dir` on `l3_model`, Wolf's ONNX export, with the
    /// ONNX Runtime `options`.
    pub fn load(
        package_dir: &Path,
        l3_model: &Path,
        options: OnnxRuntimeOptions,
    ) -> NtdbResult<Self> {
        let manifest = read_manifest(package_dir)?;
        let models = LayeredExitModels::load(package_dir, &manifest)?;
        let embeddings = TokenEmbeddings::load(l3_model, options)?;
        Ok(Self {
            manifest,
            models,
            embeddings,
        })
    }

    /// Exit 0's threshold at `operating_point`: a row whose promoter score reaches it goes on.
    pub fn promote_threshold(&self, operating_point: &str) -> NtdbResult<f64> {
        self.manifest
            .exits
            .first()
            .and_then(|exit| exit.thresholds.get(operating_point))
            .copied()
            .ok_or_else(|| {
                ntdb_error(format!(
                    "layered NTDB package has no operating point {operating_point}"
                ))
            })
    }

    /// Each row of `batch` at exit 0 at `operating_point`, in the order of the rows; a
    /// cancelled or timed-out `control` stops the run.
    pub fn rows(
        &mut self,
        batch: &TokenBatch,
        operating_point: &str,
        control: &ScanControl,
    ) -> NtdbResult<Vec<Exit0Row>> {
        let pooled = self.embeddings.pooled(batch, control)?;
        let mut histories = vec![ChunkHistory::default(); batch.rows];
        self.models
            .exit_step(
                0,
                &pooled,
                self.embeddings.hidden_size(),
                &mut histories,
                operating_point,
            )?
            .into_iter()
            .map(|readout| {
                let flat: Vec<f32> = readout.head_logits.into_iter().flatten().collect();
                Ok(Exit0Row {
                    logits: log_odds(&flat)?,
                    score: f64::from(readout.score),
                    continues: !readout.exits,
                })
            })
            .collect()
    }
}

/// Exit 0 of a layered-exit package, Ark's L2: its heads ([`Exit0Heads`]) on Wolf's windows.
pub struct LayeredExit0 {
    heads: Exit0Heads,
    windowing: WolfWindowing,
}

impl LayeredExit0 {
    /// Exit 0 of the package in `package_dir` on `l3_model`, Wolf's ONNX export, reading the
    /// windows of `windowing` (the L3 runner's), with the ONNX Runtime `options`.
    pub fn load(
        package_dir: &Path,
        l3_model: &Path,
        windowing: WolfWindowing,
        options: OnnxRuntimeOptions,
    ) -> NtdbResult<Self> {
        Ok(Self {
            heads: Exit0Heads::load(package_dir, l3_model, options)?,
            windowing,
        })
    }

    /// Exit 0 on `text` at `operating_point`, in Wolf's batches; a cancelled or timed-out
    /// `control` stops the run.
    pub fn run(
        &mut self,
        text: &str,
        operating_point: &str,
        control: &ScanControl,
    ) -> NtdbResult<Exit0Run> {
        let threshold = document_threshold(&self.heads.manifest, operating_point)?;
        let promote_threshold = self.heads.promote_threshold(operating_point)?;
        let windows = self.windowing.token_windows(text, control)?;
        let mut pool = ClassPool::new(self.windowing.temperature());
        let mut chunks = Vec::with_capacity(windows.len());
        let mut promote_score = f64::MIN;
        for batch in windows.chunks(self.windowing.batch_size().max(1)) {
            control.check()?;
            let (input_ids, attention_mask, sequence) = self.windowing.window_inputs(batch)?;
            let rows = self.heads.rows(
                &TokenBatch {
                    input_ids,
                    attention_mask,
                    rows: batch.len(),
                    sequence,
                },
                operating_point,
                control,
            )?;
            for (window, row) in batch.iter().zip(rows) {
                pool.push(row.logits).map_err(ntdb_error)?;
                promote_score = promote_score.max(row.score);
                chunks.push(Exit0Chunk {
                    bytes: window.bytes.clone(),
                    logits: row.logits,
                    continues: row.continues,
                });
            }
        }
        control.check()?;
        Ok(Exit0Run {
            chunks,
            document: pooled_document(&pool, threshold)?,
            promote_score,
            promote_threshold,
        })
    }
}

/// [`LayeredExit0`] as Core's L2 for injection at one operating point: its answer is exit 0's
/// document; when exit 0 kept a chunk it does not decide, but escalates
/// ([`Exit0Run::escalation`]).
pub struct LayeredL2<'a> {
    pub exit_0: &'a mut LayeredExit0,
    pub operating_point: &'a str,
    /// The model the answer names (`ntdb_model_id`) and the escalation's source.
    pub model_id: &'a str,
}

/// The answer of exit 0's `run` as Core's L2 layer (see [`LayeredL2`]): exit 0's document,
/// matched only when it decides alone, for `model_id` at `operating_point`.
pub fn layered_l2_output(
    run: &Exit0Run,
    operating_point: &str,
    model_id: &str,
    duration_ms: f64,
) -> LayerOutput {
    let escalation = run.escalation(model_id);
    let document = &run.document;
    let (class_name, confidence) = if document.matched {
        ("attack", document.probability)
    } else {
        ("benign", 1.0 - document.probability)
    };
    let continuing = run.chunks.iter().filter(|chunk| chunk.continues).count();
    LayerOutput {
        result: patronus_ark_core::LayerResult {
            level: patronus_ark_core::cascade::SecurityLevel::L2
                .as_str()
                .to_string(),
            layer_type: LAYERED_L2_LAYER.to_string(),
            class_name: class_name.to_string(),
            confidence,
            matched: document.matched && escalation.is_none(),
            duration_ms,
            thresholds: std::collections::HashMap::from([
                ("attack_probability".to_string(), document.threshold),
                ("promote".to_string(), run.promote_threshold),
            ]),
            details: std::collections::HashMap::from([
                ("ntdb_model_id".to_string(), serde_json::json!(model_id)),
                (
                    "operating_point".to_string(),
                    serde_json::json!(format!("layered-exit-{operating_point}")),
                ),
                (
                    "document_logit".to_string(),
                    serde_json::json!(document.logit),
                ),
                (
                    "attack_probability".to_string(),
                    serde_json::json!(document.probability),
                ),
                (
                    "promote_score".to_string(),
                    serde_json::json!(run.promote_score),
                ),
                ("chunks".to_string(), serde_json::json!(run.chunks.len())),
                (
                    "continuing_chunks".to_string(),
                    serde_json::json!(continuing),
                ),
            ]),
        },
        escalation,
    }
}

/// The layer type of [`LayeredL2`]'s answer.
pub const LAYERED_L2_LAYER: &str = "layered_exit_l2";

impl LayerModel for LayeredL2<'_> {
    fn layer(&self) -> patronus_ark_core::cascade::SecurityLevel {
        patronus_ark_core::cascade::SecurityLevel::L2
    }

    fn module(&self) -> patronus_ark_core::SecurityCategory {
        patronus_ark_core::SecurityCategory::Injection
    }

    fn infer(&mut self, text: &str, control: &ScanControl) -> Result<LayerOutput, ScanError> {
        let started = std::time::Instant::now();
        let run = self
            .exit_0
            .run(text, self.operating_point, control)
            .map_err(scan_error)?;
        Ok(layered_l2_output(
            &run,
            self.operating_point,
            self.model_id,
            started.elapsed().as_secs_f64() * 1000.0,
        ))
    }
}

/// The document of the chunks in `pool` at `threshold`.
fn pooled_document(pool: &ClassPool, threshold: f64) -> NtdbResult<LayeredDocument> {
    let (Some(logit), Some(probability)) = (pool.logit(), pool.probability()) else {
        return Err(ntdb_error("a document has at least one chunk"));
    };
    Ok(LayeredDocument {
        logit,
        probability,
        threshold,
        matched: probability > threshold,
    })
}

/// Where a chunk was decided and its class values there: an exit's head log odds, or the logits
/// of the model, whose `layers` it ran.
fn chunk_logits(outcome: ExitOutcome, layers: usize) -> NtdbResult<ChunkLogits> {
    Ok(match outcome {
        ExitOutcome::Exited { layer, result } => ChunkLogits {
            layer,
            logits: log_odds(&result)?,
        },
        ExitOutcome::Full { logits } => ChunkLogits {
            layer: layers,
            logits: row_logits(&logits)?.map(f64::from),
        },
    })
}

/// The class values of an exited chunk: per class, its head's `class - rest` logit.
fn log_odds(result: &[f32]) -> NtdbResult<[f64; 2]> {
    match result {
        [benign_rest, benign, attack_rest, attack] => Ok([
            f64::from(*benign) - f64::from(*benign_rest),
            f64::from(*attack) - f64::from(*attack_rest),
        ]),
        _ => Err(ntdb_error("an exit gives one (rest, class) pair per class")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_odds_are_class_minus_rest_per_head() {
        assert_eq!(log_odds(&[0.5, -1.0, -2.0, 1.0]).unwrap(), [-1.5, 3.0]);
        assert!(log_odds(&[]).is_err());
        assert!(log_odds(&[1.0, 2.0]).is_err());
    }

    /// A chunk that ran the whole model keeps its logits, two or a scalar export's one (against
    /// zero), at the model's layer count.
    #[test]
    fn a_full_chunk_keeps_the_models_logits_two_or_one() {
        let full = |logits: Vec<f32>| chunk_logits(ExitOutcome::Full { logits }, 6);
        let two = full(vec![-1.0, 2.0]).unwrap();
        assert_eq!((two.layer, two.logits), (6, [-1.0, 2.0]));
        let scalar = full(vec![2.5]).unwrap();
        assert_eq!((scalar.layer, scalar.logits), (6, [0.0, 2.5]));
        assert!(full(vec![]).is_err());
        let exited = chunk_logits(
            ExitOutcome::Exited {
                layer: 2,
                result: vec![0.5, -1.0, -2.0, 1.0],
            },
            6,
        )
        .unwrap();
        assert_eq!((exited.layer, exited.logits), (2, [-1.5, 3.0]));
    }

    #[test]
    fn the_api_point_takes_the_default_point_and_others_their_own() {
        use crate::NtdbOperatingPoint as Point;
        assert_eq!(
            package_point(Point::ArkApiShortInjectionUtility),
            Point::BestPromote.as_str()
        );
        for point in REQUESTABLE_POINTS {
            assert_eq!(package_point(point), point.as_str());
        }
        assert!(!REQUESTABLE_POINTS.contains(&Point::ArkApiShortInjectionUtility));
    }
}
