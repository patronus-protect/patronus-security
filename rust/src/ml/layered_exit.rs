// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit path of Ark (L2 with or without L3): a text's chunks are the L3 model's own
//! windows; each chunk leaves at the first exit whose Benefit/Harm promoter lets it go, with the
//! logits of that exit's 1-vs-rest heads, or runs the whole model and keeps its logits. The
//! document pools the chunks class-wise with the model's smoothmax, as the model does on its own.
//!
//! An exited chunk's head for class `c` gives the logits `(rest, c)`; its class value is the log
//! odds `c - rest`. A chunk that runs the whole model keeps the model's logits unchanged, so with
//! no exit the document equals the model's own answer. Layer 0 is the masked mean of the token
//! embeddings ([`EmbeddingMean`]) and runs before the encoder; without an encoder (L2 without L3)
//! every chunk leaves there.

use std::ops::Range;
use std::path::Path;

use patronus_ark_core::aggregation::ClassPool;
use patronus_ark_core::wolf::{WolfProgress, WolfRunner};
use patronus_ark_core::ScanControl;

use super::l3_early_exit::{
    EmbeddingMean, ExitDecider, ExitOutcome, LayeredExitDecider, SegmentedEncoder, TokenBatch,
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

/// A layered-exit package with its L3 model's exit-0 graph and, when L3 is active, its segments.
pub struct LayeredExitEngine {
    manifest: LayeredExitManifest,
    models: LayeredExitModels,
    embedding: EmbeddingMean,
    encoder: Option<SegmentedEncoder>,
}

impl LayeredExitEngine {
    /// Load the package in `package_dir`. With `l3_model` (the L3 model's ONNX file, the one the
    /// package's segments were cut from) the chunks run its segments; without it (L3 inactive)
    /// every chunk leaves at layer 0.
    pub fn load(
        package_dir: &Path,
        l3_model: Option<&Path>,
        intra_threads: usize,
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
        let segments = package_dir.join(manifest.segments_dir()?);
        let embedding = EmbeddingMean::load(&segments, intra_threads)?;
        // The new path runs every window on the segments: no lower bound on its length.
        let encoder = l3_model
            .map(|model| SegmentedEncoder::load(model, &segments, intra_threads, 0))
            .transpose()?;
        if let Some(encoder) = &encoder {
            if encoder.hidden_size() != embedding.hidden_size() {
                return Err(ntdb_error(
                    "the segments and the embedding mean differ in width",
                ));
            }
        }
        let models = LayeredExitModels::load(package_dir, &manifest)?;
        Ok(Self {
            manifest,
            models,
            embedding,
            encoder,
        })
    }

    /// The id of the L3 model the package's heads and segments were made for.
    pub fn l3_model_id(&self) -> &str {
        &self.manifest.l3_model.id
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

    /// Decide `text` at `operating_point`: its chunks are `runner`'s windows, fed as the runner
    /// feeds them, in batches of the runner's batch size; the document pools them at the
    /// runner's temperature. `control` is checked between batches; `progress` gets the windows
    /// done and the running document logit after each batch.
    pub fn run_document(
        &mut self,
        runner: &WolfRunner,
        windows: Vec<patronus_ark_core::wolf::WolfWindow>,
        operating_point: &str,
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
                operating_point,
            )?;
            for (window, row) in batch.iter().zip(rows) {
                decided.push(row.clone());
                chunks.push(LayeredChunk {
                    bytes: window.bytes.clone(),
                    decided: row,
                });
            }
            let running = self.document(&decided, temperature, operating_point)?;
            report(decided.len(), Some(running.logit));
        }
        control.check()?;
        Ok(LayeredDocumentRun {
            document: self.document(&decided, temperature, operating_point)?,
            chunks,
        })
    }

    /// Whether the chunks run the L3 model's segments after layer 0.
    pub fn has_encoder(&self) -> bool {
        self.encoder.is_some()
    }

    /// Each row of `batch` (one chunk) decided at `operating_point`, in the order of the rows.
    pub fn chunks(
        &mut self,
        batch: &TokenBatch,
        operating_point: &str,
    ) -> NtdbResult<Vec<ChunkLogits>> {
        let pooled = self.embedding.pooled(batch)?;
        let exit_layers = self.encoder.as_ref().map(|encoder| encoder.exit_layers());
        let mut decider = LayeredExitDecider::new(
            &mut self.models,
            exit_layers,
            self.embedding.hidden_size(),
            batch.rows,
            operating_point,
        )?;
        let rows: Vec<usize> = (0..batch.rows).collect();
        let before = decider.decide(0, pooled, &rows)?;
        let outcomes = match &mut self.encoder {
            Some(encoder) => encoder.run(batch, &before, &mut decider)?,
            None => before
                .into_iter()
                .map(|result| {
                    result
                        .map(|result| ExitOutcome::Exited { layer: 0, result })
                        .ok_or_else(|| ntdb_error("a chunk did not leave at layer 0"))
                })
                .collect::<NtdbResult<_>>()?,
        };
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
}
