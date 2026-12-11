// SPDX-License-Identifier: AGPL-3.0-only
use std::error::Error;
use std::path::PathBuf;

use crate::NtdbOperatingPoint;

mod decision;
mod encoder;
mod joint_v3_runtime;
pub mod layered;
pub mod layered_promoter;
mod lightgbm;
pub mod manifest;
mod package;
mod package_fingerprint;
mod session;

pub use decision::NtdbDecision;
pub(crate) use joint_v3_runtime::aggregate_probabilities;
pub use package::{
    ByteSpan, L2ChunkOutput, L3Candidate, MultiScoreOutput, NtdbChunkInference,
    NtdbModelChunkInferences, NtdbMultiPackage, NtdbPackageSpec, PreparedNtdbChunk, ScoreOutput,
};
pub(crate) use package::{JointV3CandidatePolicy, JointV3DecisionContext};

/// Internal items re-exported for the integration test suite. Not public API.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod test_util {
    pub use super::encoder::StaticEncoderStore;
    pub use super::lightgbm::Tree;
    pub use crate::ml::tokenizer::{
        RuntimeTokenizer, TokenChunk, CONTENT_TOKENS, MODEL_TOKENS, TEXT_WINDOW_BYTES,
    };
}

pub type NtdbResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// An NTDB error as a plain boxed error; the error inside stays the same, so callers can still
/// downcast it (a cancelled or timed-out scan stays a `ScanError`).
pub(crate) fn boxed_error(error: Box<dyn Error + Send + Sync>) -> Box<dyn Error> {
    error
}

pub(crate) fn ntdb_error(message: impl Into<String>) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::other(message.into()))
}

pub struct NtdbExecutor {
    packages: NtdbMultiPackage,
}

impl NtdbExecutor {
    pub fn load_specs<I>(specs: I) -> NtdbResult<Self>
    where
        I: IntoIterator<Item = NtdbPackageSpec>,
    {
        Ok(Self {
            packages: NtdbMultiPackage::load_specs(specs)?,
        })
    }

    pub fn load<I, P>(packages: I) -> NtdbResult<Self>
    where
        I: IntoIterator<Item = (String, P)>,
        P: Into<PathBuf>,
    {
        Self::load_specs(
            packages
                .into_iter()
                .map(|(id, path)| NtdbPackageSpec::new(id, path.into())),
        )
    }

    pub fn len(&self) -> usize {
        self.packages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    pub fn model_ids(&self) -> impl Iterator<Item = &str> {
        self.packages.model_ids()
    }

    pub fn model_aggregator_ids(&self, model_id: &str) -> Option<Vec<String>> {
        self.packages.model_aggregator_ids(model_id)
    }

    /// Runtime identities exchanged by distributed coordinators and workers.
    pub fn distributed_fingerprints(&self) -> NtdbResult<(String, String)> {
        self.packages.distributed_fingerprints()
    }

    /// Tokenize a document once into transport-safe Package-v4 chunks.
    pub fn prepare_chunks(&self, text: &str) -> NtdbResult<Vec<PreparedNtdbChunk>> {
        self.packages.prepare_chunks(text)
    }

    pub fn prepare_chunks_with_overlap(
        &self,
        text: &str,
        overlap: usize,
    ) -> NtdbResult<Vec<PreparedNtdbChunk>> {
        self.packages.prepare_chunks_with_overlap(text, overlap)
    }

    /// Infer independent chunk evidence without performing document aggregation.
    /// `document_chunk_count` is the full document count, even when `chunks` is one worker batch.
    pub fn infer_prepared_chunks(
        &mut self,
        chunks: &[PreparedNtdbChunk],
        document_chunk_count: usize,
        operating_point: NtdbOperatingPoint,
    ) -> NtdbResult<Vec<NtdbModelChunkInferences>> {
        self.packages
            .infer_prepared_chunks(chunks, document_chunk_count, operating_point)
    }

    pub fn infer_prepared_chunks_for_models<I, S>(
        &mut self,
        model_ids: I,
        chunks: &[PreparedNtdbChunk],
        document_chunk_count: usize,
        operating_point: NtdbOperatingPoint,
    ) -> NtdbResult<Vec<NtdbModelChunkInferences>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.packages.infer_prepared_chunks_for_models(
            model_ids
                .into_iter()
                .map(|model| model.as_ref().to_string())
                .collect(),
            chunks,
            document_chunk_count,
            operating_point,
        )
    }

    /// Aggregate all per-chunk evidence for a document using the existing Package-v4 policy.
    pub fn aggregate_chunk_inferences(
        &self,
        inferred: &[NtdbModelChunkInferences],
        operating_point: NtdbOperatingPoint,
    ) -> NtdbResult<Vec<NtdbDecision>> {
        decisions_from_multi_outputs(
            self.packages
                .aggregate_chunk_inferences(inferred, operating_point)?,
        )
    }

    /// Promote score and threshold of `model_id`'s L2 head for pooled representations; the
    /// early-exit heads of the L3 encoder.
    #[cfg(feature = "l3-early-exit")]
    pub fn promote_scores(
        &mut self,
        model_id: &str,
        pooled: Vec<f32>,
        rows: usize,
        operating_point: NtdbOperatingPoint,
    ) -> NtdbResult<Vec<(f32, f32)>> {
        self.packages
            .promote_scores(model_id, pooled, rows, operating_point)
    }

    pub fn score_all(
        &mut self,
        text: &str,
        operating_point: NtdbOperatingPoint,
    ) -> NtdbResult<Vec<NtdbDecision>> {
        let outputs = self.packages.score_all_models(text, operating_point)?;
        decisions_from_multi_outputs(outputs)
    }

    /// Scores multiple texts while preserving each package's runtime contract.
    /// Package-v4 executes every prepared chunk as an independent neural row.
    pub fn score_all_batch(
        &mut self,
        texts: &[String],
        operating_point: NtdbOperatingPoint,
    ) -> NtdbResult<Vec<Vec<NtdbDecision>>> {
        self.packages
            .score_all_models_batch(texts, operating_point)?
            .into_iter()
            .map(decisions_from_multi_outputs)
            .collect()
    }

    pub fn score_models<I, S>(
        &mut self,
        model_ids: I,
        text: &str,
        operating_point: NtdbOperatingPoint,
    ) -> NtdbResult<Vec<NtdbDecision>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let outputs = self
            .packages
            .score_models(model_ids, text, operating_point)?;
        decisions_from_multi_outputs(outputs)
    }

    pub fn score_models_with_overlap<I, S>(
        &mut self,
        model_ids: I,
        text: &str,
        operating_point: NtdbOperatingPoint,
        overlap: usize,
    ) -> NtdbResult<Vec<NtdbDecision>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let outputs =
            self.packages
                .score_models_with_overlap(model_ids, text, operating_point, overlap)?;
        decisions_from_multi_outputs(outputs)
    }
}

fn decisions_from_multi_outputs(outputs: Vec<MultiScoreOutput>) -> NtdbResult<Vec<NtdbDecision>> {
    outputs
        .into_iter()
        .flat_map(|model| {
            let model_id = model.model_id;
            model
                .outputs
                .into_iter()
                .map(move |output| NtdbDecision::from_score_output(model_id.clone(), output))
        })
        .collect()
}

#[cfg(test)]
pub(crate) use package::token_outputs_for_test;
