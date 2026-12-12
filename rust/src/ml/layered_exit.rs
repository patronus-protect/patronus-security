// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit path of Ark (L2 with or without L3): a text's chunks are the L3 model's own
//! windows; each chunk leaves at the first exit whose Benefit/Harm promoter lets it go, with the
//! logits of that exit's 1-vs-rest heads, or runs the whole model and keeps its logits. The
//! document pools the chunks class-wise with the model's smoothmax, as the model does on its own.
//!
//! An exited chunk's head for class `c` gives the logits `(rest, c)`; its class value is the log
//! odds `c - rest`. A chunk that runs the whole model keeps the model's logits unchanged, so with
//! no exit the document equals the model's own answer. Layer 0 is the masked mean of the token
//! embeddings, the first segment the encoder cuts from the model.

use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};

use patronus_ark_core::aggregation::ClassPool;
use patronus_ark_core::wolf::{WolfProgress, WolfRunner};
use patronus_ark_core::ScanControl;

use super::l3_early_exit::{
    ExitOutcome, LayeredExitDecider, SegmentDevice, SegmentedEncoder, TokenBatch,
};
use super::ntdb_executor::layered::LayeredExitManifest;
use super::ntdb_executor::layered_promoter::LayeredExitModels;
use super::ntdb_executor::{ntdb_error, NtdbResult};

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
/// promoter plan comes from `ntdb_operating_point`, the document threshold from
/// `ntdb_decision_threshold_point`.
pub const REQUESTABLE_POINTS: [crate::NtdbOperatingPoint; 5] = [
    crate::NtdbOperatingPoint::BestPromote,
    crate::NtdbOperatingPoint::BestF1,
    crate::NtdbOperatingPoint::BestFprInF1,
    crate::NtdbOperatingPoint::BestFnrInF1,
    crate::NtdbOperatingPoint::BestLatencyInF1,
];

/// The promoter plan for the request's `ntdb_operating_point`. The Ark API's fixed
/// `ark_api_short_injection_utility` runs the default plan: a layered package has no rule by
/// text length.
pub fn promoter_plan(point: crate::NtdbOperatingPoint) -> &'static str {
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

/// A document run: its decision and its chunks in text order.
#[derive(Debug, Clone, PartialEq)]
pub struct LayeredDocumentRun {
    pub document: LayeredDocument,
    pub chunks: Vec<LayeredChunk>,
}

/// A layered-exit package with its L3 model cut at the package's exits. It is L2 and L3 in one
/// pass: there is no L2 without L3. The encoder is shared with Wolf's runner
/// ([`Self::encoder`]), so Wolf-only requests run on the same segments.
pub struct LayeredExitEngine {
    manifest: LayeredExitManifest,
    models: LayeredExitModels,
    encoder: Arc<Mutex<SegmentedEncoder>>,
}

impl LayeredExitEngine {
    /// Load the package in `package_dir` on `l3_model`, the L3 model's ONNX file the package's
    /// heads were trained on (its SHA-256 must match the package's), cut at the package's exits,
    /// with the encoder on `device` (on the host when `None`).
    pub fn load(
        package_dir: &Path,
        l3_model: &Path,
        intra_threads: usize,
        device: Option<SegmentDevice>,
    ) -> NtdbResult<Self> {
        let path = package_dir.join("manifest.json");
        let manifest =
            LayeredExitManifest::parse(&std::fs::read_to_string(&path).map_err(|error| {
                ntdb_error(format!("failed to read {}: {error}", path.display()))
            })?)?;
        manifest.validate()?;
        if manifest.task.labels.len() != 2 {
            return Err(ntdb_error(
                "the layered-exit path pools two classes, as the L3 model does",
            ));
        }
        let sha256 = crate::ml::onnx_cut::model_sha256(l3_model).map_err(|error| {
            ntdb_error(format!("failed to read {}: {error}", l3_model.display()))
        })?;
        if sha256 != manifest.l3_model.sha256 {
            return Err(ntdb_error(format!(
                "{} is not the L3 model the package was trained on (SHA-256 {sha256}, package {})",
                l3_model.display(),
                manifest.l3_model.sha256
            )));
        }
        let encoder =
            SegmentedEncoder::load(l3_model, &manifest.exit_layers(), intra_threads, device)?;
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

    /// The id of the L3 model the package's heads were trained on.
    pub fn l3_model_id(&self) -> &str {
        &self.manifest.l3_model.id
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
        self.manifest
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

    /// Decide `text`: its chunks are `runner`'s windows, fed as the runner feeds them, in
    /// batches of the runner's batch size, and leave by the promoter `plan`; the document pools
    /// them at the runner's temperature and takes the threshold at `decision_point`. `control`
    /// is checked between batches; `progress` gets the windows done and the running document
    /// logit after each batch.
    pub fn run_document(
        &mut self,
        runner: &WolfRunner,
        windows: Vec<patronus_ark_core::wolf::WolfWindow>,
        plan: &str,
        decision_point: &str,
        control: &ScanControl,
        mut progress: Option<&mut dyn FnMut(WolfProgress)>,
    ) -> NtdbResult<LayeredDocumentRun> {
        let total = windows.len() as u64;
        let temperature = runner.temperature();
        let mut report = |done: usize, logit: Option<f64>| {
            if let Some(callback) = progress.as_mut() {
                callback(WolfProgress {
                    windows: done as u64,
                    total_windows: total,
                    document_logit: logit,
                });
            }
        };
        report(0, None);
        let mut chunks = Vec::with_capacity(windows.len());
        let mut decided = Vec::with_capacity(windows.len());
        for batch in windows.chunks(runner.execution_options().batch_size.max(1)) {
            control.check()?;
            let (input_ids, attention_mask, sequence) = runner.window_inputs(batch)?;
            let rows = self.chunks(
                &TokenBatch {
                    input_ids,
                    attention_mask,
                    rows: batch.len(),
                    sequence,
                },
                plan,
            )?;
            for (window, row) in batch.iter().zip(rows) {
                decided.push(row.clone());
                chunks.push(LayeredChunk {
                    bytes: window.bytes.clone(),
                    decided: row,
                });
            }
            let running = self.document(&decided, temperature, decision_point)?;
            report(decided.len(), Some(running.logit));
        }
        control.check()?;
        Ok(LayeredDocumentRun {
            document: self.document(&decided, temperature, decision_point)?,
            chunks,
        })
    }

    /// Each row of `batch` (one chunk) decided at `operating_point`, in the order of the rows.
    pub fn chunks(
        &mut self,
        batch: &TokenBatch,
        operating_point: &str,
    ) -> NtdbResult<Vec<ChunkLogits>> {
        let mut encoder = self
            .encoder
            .lock()
            .map_err(|_| ntdb_error("the L3 encoder is poisoned"))?;
        let mut decider = LayeredExitDecider::new(
            &mut self.models,
            encoder.exit_layers(),
            encoder.hidden_size(),
            batch.rows,
            operating_point,
        )?;
        let outcomes = encoder.run(batch, &mut decider)?;
        let layers = self.manifest.l3_model.layers;
        outcomes
            .into_iter()
            .map(|outcome| match outcome {
                ExitOutcome::Exited { layer, result } => Ok(ChunkLogits {
                    layer,
                    logits: log_odds(&result)?,
                }),
                ExitOutcome::Full { logits } => match logits[..] {
                    [benign, attack] => Ok(ChunkLogits {
                        layer: layers,
                        logits: [f64::from(benign), f64::from(attack)],
                    }),
                    _ => Err(ntdb_error("the L3 model gives two logits per chunk")),
                },
            })
            .collect()
    }

    /// The document over its `chunks`: class-wise smoothmax at `temperature` (the L3 model's),
    /// then the package's document threshold at `operating_point`.
    pub fn document(
        &self,
        chunks: &[ChunkLogits],
        temperature: f64,
        operating_point: &str,
    ) -> NtdbResult<LayeredDocument> {
        let threshold = self.document_threshold(operating_point)?;
        let mut pool = ClassPool::new(temperature);
        for chunk in chunks {
            pool.push(chunk.logits).map_err(ntdb_error)?;
        }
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

    #[test]
    fn the_api_point_runs_the_default_plan_and_others_their_own() {
        use crate::NtdbOperatingPoint as Point;
        assert_eq!(
            promoter_plan(Point::ArkApiShortInjectionUtility),
            Point::BestPromote.as_str()
        );
        for point in REQUESTABLE_POINTS {
            assert_eq!(promoter_plan(point), point.as_str());
        }
        assert!(!REQUESTABLE_POINTS.contains(&Point::ArkApiShortInjectionUtility));
    }
}
