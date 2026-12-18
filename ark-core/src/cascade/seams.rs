//! Extension points of the cascade: application L1 detectors, layer models,
//! L3 executors and the escalation signal they pass on.
use std::{ops::Range, sync::Arc};

use serde::Serialize;

use super::SecurityLevel;
use crate::{EvaluationResult, LayerResult, ScanControl, ScanError, SecurityCategory};

/// A layer's request to hand its input to the next configured layer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EscalationSignal {
    /// Escalation score of the layer (for L1 its rule or model score, for L2
    /// its promote score).
    pub score: f64,
    /// The lower bound of the layer's escalate band, the same meaning for
    /// every producer: the signal escalates when `score >= threshold`
    /// ([`Self::escalates`]). For an L1 stage it is its clear cut, or
    /// `f64::MIN` when clearing is off.
    pub threshold: f64,
    /// Byte ranges the next layer should look at; empty means the whole input.
    /// An L1 model's windows of a long text ([`super::LongTextConfig`]) are
    /// ranges of the text it read ([`crate::threat::NativeText::model_text`],
    /// the input itself unless it undid obfuscation); Core's scanner hands L3
    /// that text.
    pub spans: Vec<Range<usize>>,
    /// The model ids of each span (in the order of `spans`) when the layer
    /// already tokenized them with Wolf's tokenizer (exit 0 of a layered NTDB
    /// engine, whose spans are Wolf windows): a later L3 on the same windows
    /// runs them without tokenizing the text again. Empty otherwise.
    #[serde(skip)]
    pub span_ids: Vec<Vec<u32>>,
    /// The decision each span's exit took (in the order of `spans`) when the
    /// layer is the first exit of a layered NTDB engine: the history a later
    /// exit's promoter reads, so a later L3 does not run that exit again.
    /// Empty otherwise.
    #[serde(skip)]
    pub span_decisions: Vec<usize>,
    /// The number of windows the layer cut the input into when `spans` and
    /// `chunks` are those windows (exit 0 of a layered NTDB engine): each
    /// window is in exactly one of the two. A later L3 checks the windows it
    /// is handed against it instead of cutting the text again. 0 otherwise.
    #[serde(skip)]
    pub windows: usize,
    /// Answers of chunks of the input that a layer before already scored on
    /// Wolf's scale (for example exit 0 of a layered NTDB engine): a later L3
    /// computes only the chunks that go deeper and pools these together with
    /// its own ([`ChunkLogits::pool`]). Empty when no layer scored chunks.
    pub chunks: Vec<ChunkLogits>,
    /// Whether the layer that raised the signal detects the input on its own
    /// cuts when no later layer answers it (the escalation is not run, or
    /// the next layer fails or times out): an L1 model in front of Wolf above
    /// the detect cut it runs at alone
    /// ([`crate::detectors::text::L1ModelOutcome::detected_alone`]), or a
    /// host's L2 that promotes an input it detects at its own threshold.
    /// `false`: Clear then.
    pub detected_alone: bool,
    /// Model or detector that raised the signal.
    pub source: String,
}

/// One chunk's answer passed on in an [`EscalationSignal`]: the bytes of the
/// input it covers and its two class logits (benign, attack) on Wolf's scale.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChunkLogits {
    pub span: Range<usize>,
    pub logits: [f64; 2],
}

impl ChunkLogits {
    /// A pool of `chunks` as Wolf pools its windows
    /// ([`crate::aggregation::ClassPool`]: a classwise smoothmax at
    /// `temperature`), for an L3 to push the logits of the chunks it computes
    /// next to them; an error for a non-finite logit.
    pub fn pool<'a>(
        chunks: impl IntoIterator<Item = &'a Self>,
        temperature: f64,
    ) -> Result<crate::aggregation::ClassPool, &'static str> {
        let mut pool = crate::aggregation::ClassPool::new(temperature);
        for chunk in chunks {
            pool.push(chunk.logits)?;
        }
        Ok(pool)
    }
}

impl EscalationSignal {
    /// The signal of an L1 stage that escalated `score`: it did not clear, so
    /// the score is in the band from the clear cut up (`None`: no lower
    /// bound).
    pub fn above(score: f64, clear_threshold: Option<f64>, source: &str) -> Self {
        Self {
            score,
            threshold: clear_threshold.unwrap_or(f64::MIN),
            spans: Vec::new(),
            span_ids: Vec::new(),
            span_decisions: Vec::new(),
            windows: 0,
            chunks: Vec::new(),
            detected_alone: false,
            source: source.to_string(),
        }
    }

    /// Whether the signal asks for the next layer.
    pub fn escalates(&self) -> bool {
        escalates(self.score, self.threshold)
    }
}

/// The escalation predicate of L2 and L3 signals: `score >= threshold`. L1
/// stages decide by [`super::StageOutcome::from_cuts`] instead.
pub fn escalates(score: f64, threshold: f64) -> bool {
    score >= threshold
}

/// What a model layer answers for one input.
#[derive(Debug, Clone)]
pub struct LayerOutput {
    /// The layer's evidence; `matched` is its detection, `confidence` its score.
    pub result: LayerResult,
    /// Set when the layer leaves the input to the next layer.
    pub escalation: Option<EscalationSignal>,
}

/// A model that runs at L2 or L3 for one analysis module.
pub trait LayerModel: Send {
    /// The layer this model runs at (L2 or L3).
    fn layer(&self) -> SecurityLevel;
    /// The analysis module it serves.
    fn module(&self) -> SecurityCategory;
    /// Infer on the whole input.
    fn infer(&mut self, text: &str, control: &ScanControl) -> Result<LayerOutput, ScanError>;
}

/// Runs L3 work for escalated inputs: in-process for a local [`LayerModel`],
/// or through a host's scheduler.
pub trait L3Executor {
    /// Run the L3 stage of `module` on an escalated input; `None` when this
    /// executor has no L3 for the module.
    fn execute_l3(
        &mut self,
        module: SecurityCategory,
        text: &str,
        escalation: &EscalationSignal,
        control: &ScanControl,
    ) -> Result<Option<LayerOutput>, ScanError>;

    /// Whether the executor reads the spans of an escalation itself: it gets
    /// the whole text once, with every span in `escalation.spans`, instead of
    /// one call per span ([`super::run_l3`]). Default `false`.
    fn reads_spans(&self) -> bool {
        false
    }

    /// Whether the executor may have an L3 for `module`; `false` only when it
    /// surely has none. Default `true`.
    fn answers(&self, module: SecurityCategory) -> bool {
        let _ = module;
        true
    }

    /// Whether the executor already holds its answer of `module` for `text`
    /// (one pass of a model answers several modules), so answering costs no
    /// new work: a `cancel_l3` gate never throws such an answer away.
    /// Default `false`.
    fn answered(&self, module: SecurityCategory, text: &str) -> bool {
        let _ = (module, text);
        false
    }
}

impl<M: LayerModel> L3Executor for M {
    fn execute_l3(
        &mut self,
        module: SecurityCategory,
        text: &str,
        _escalation: &EscalationSignal,
        control: &ScanControl,
    ) -> Result<Option<LayerOutput>, ScanError> {
        if !L3Executor::answers(self, module) {
            return Ok(None);
        }
        self.infer(text, control).map(Some)
    }

    fn answers(&self, module: SecurityCategory) -> bool {
        self.layer() == SecurityLevel::L3 && self.module() == module
    }
}

/// Input passed to an externally registered L1 heuristic.
#[derive(Debug, Clone)]
pub struct ExternalL1Input {
    pub category: SecurityCategory,
    pub text: Arc<str>,
}

impl ExternalL1Input {
    /// Create an input for one security category.
    pub fn new(category: SecurityCategory, text: impl Into<String>) -> Self {
        Self::from_shared_text(category, Arc::<str>::from(text.into()))
    }

    /// Create an input that shares request text with other categories.
    pub fn from_shared_text(category: SecurityCategory, text: Arc<str>) -> Self {
        Self { category, text }
    }
}

/// An application-provided L1 heuristic attached to one security category:
/// the L1 extension point of an analysis module.
pub trait ExternalL1Detector: Send + Sync {
    /// Stable detector id used in the public model name `external:<id>`.
    fn id(&self) -> &'static str;

    /// Security pipeline extended by this detector.
    fn category(&self) -> SecurityCategory;

    /// Evaluate one request input.
    fn evaluate(&self, input: &ExternalL1Input) -> EvaluationResult;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_can_share_request_text_across_categories() {
        let text = Arc::<str>::from("shared large request text");

        let first =
            ExternalL1Input::from_shared_text(SecurityCategory::Injection, Arc::clone(&text));
        let second = ExternalL1Input::from_shared_text(SecurityCategory::Dlp, Arc::clone(&text));

        assert!(Arc::ptr_eq(&first.text, &second.text));
        assert!(Arc::ptr_eq(&first.text, &text));
    }

    #[test]
    fn escalation_predicate_is_inclusive() {
        assert!(escalates(0.5, 0.5));
        assert!(escalates(0.51, 0.5));
        assert!(!escalates(0.49, 0.5));
        let signal = EscalationSignal {
            score: 0.2,
            threshold: 0.3,
            spans: vec![0..4, 6..8],
            span_ids: Vec::new(),
            span_decisions: Vec::new(),
            windows: 0,
            chunks: Vec::new(),
            detected_alone: false,
            source: "m".into(),
        };
        assert!(!signal.escalates());
    }
}
