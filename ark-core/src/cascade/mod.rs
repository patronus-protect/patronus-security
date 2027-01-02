//! The layer cascade: analysis modules (rows) run through L1 -> L2 -> L3
//! (columns). L1 answers Detected, Clear or Escalate per module; a later layer
//! runs only on what the earlier configured layers escalated, and only when
//! the configuration allows its level. If no later layer is configured, L1's
//! answer is final: not detected is Clear, unless an L1 model in front of Wolf
//! scored above the detect cut it runs at alone.
//!
//! The module also holds the model-agnostic execution schema shared with Ark
//! (levels, gates, the L3 scheduling policy), chunk aggregation, the final
//! L2/L3 arbiter and the extension traits for host models.
use std::collections::HashMap;

use crate::detectors::text::{Finding, L1ModelConfig, L1TextModel, SharedFacts};
use crate::native::ScoreMode;
use crate::{LayerResult, ScanControl, ScanError, SecurityCategory};
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod arbiter;
mod chunks;
mod gates;
mod run;
mod seams;
mod wolf_chunks;

pub use arbiter::{
    accepts_class, arbitrate_l2, arbitrate_l3_l2, sync_final_layers, threshold_l2_result,
    with_arbitration, ArbitrationTrace, LayerDecision, LayeredResult, ThresholdTable, UnionPolicy,
};
pub use chunks::{
    aggregate_chunk_outputs, aggregate_decision_index, is_safe_label, ChunkDecision,
    HeadDecisionState, LongTextAggregate,
};
pub use gates::{
    gate_reads, l3_cancelled, limit_gate_keys, pipeline_allowed, text_kind_result,
    ConditionalPipelineGate, EffectiveL3PipelinePolicy, GateAction, GateExpression, GateResult,
    L1Profile, L1Route, L3AggregationStrategy, L3ClusteringStrategy, L3EarlyExitMode,
    L3PipelineEarlyExit, L3PipelinePolicy, L3ProgressMode, L3SchedulerPolicy, LayerExecution,
    MetadataCondition, ResultCondition, ScanGateMatrix, SecurityLevel, L1_MODEL_GATE,
    TEXT_KIND_PIPELINE,
};
pub use run::{
    l1_route_results, l1_routes, run_cascade, run_cascade_l1, CascadeHost, CascadeL1,
    ChunkTokenizer, L1Host,
};
pub use seams::{
    escalates, ChunkLogits, EscalationSignal, ExternalL1Detector, ExternalL1Input, L3Executor,
    LayerModel, LayerOutput,
};

/// Who decided a module's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The module's anchor heuristic and rule scorer.
    Heuristic,
    /// The module's L1 text model.
    L1Model,
    /// The module's policies over its L1 results.
    Policy,
    L2,
    L3,
}

impl From<SecurityLevel> for Stage {
    /// The stage that answers at `level`; L1's answer is the heuristic's.
    fn from(level: SecurityLevel) -> Self {
        match level {
            SecurityLevel::L1 => Self::Heuristic,
            SecurityLevel::L2 => Self::L2,
            SecurityLevel::L3 => Self::L3,
        }
    }
}

/// A stage's answer for one module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    Detected,
    Clear,
    /// Undecided: the next configured layer answers.
    Escalate,
}

/// When a score counts against a cut: the comparison a stage's scorer
/// declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutRule {
    /// `score >= cut`: the heuristic's rule scorers (and Core's native
    /// acceptance).
    AtOrAbove,
    /// `score > cut`: the L1 models, whose files declare
    /// `decision_rule: "score > threshold"`.
    Above,
}

impl CutRule {
    /// Whether `score` counts against `cut`.
    pub fn counts(self, score: f64, cut: f64) -> bool {
        match self {
            Self::AtOrAbove => score >= cut,
            Self::Above => score > cut,
        }
    }
}

impl StageOutcome {
    /// Whether a chunk answering `self` at `score` says more about its text
    /// than one answering `other` at `other_score`, by Core's chunk rule: a
    /// detected chunk before an undecided one before a clear one, then the
    /// higher score ([`decisive_chunk`]).
    pub(crate) fn outranks(self, score: f64, other: Self, other_score: f64) -> bool {
        let rank = |outcome| match outcome {
            Self::Clear => 0,
            Self::Escalate => 1,
            Self::Detected => 2,
        };
        (rank(self), score).partial_cmp(&(rank(other), other_score))
            == Some(std::cmp::Ordering::Greater)
    }

    /// The one cut rule of every L1 stage, heuristic and L1 model alike, under
    /// the stage's [`CutRule`]: a score that counts against the detect cut
    /// (`detected`) is Detected, a score that does not count against the
    /// clear cut is Clear, anything else escalates. A `None` clear cut
    /// switches clearing off.
    pub fn from_cuts(
        detected: bool,
        score: f64,
        clear_threshold: Option<f64>,
        rule: CutRule,
    ) -> Self {
        if detected {
            Self::Detected
        } else if clear_threshold.is_some_and(|clear| !rule.counts(score, clear)) {
            Self::Clear
        } else {
            Self::Escalate
        }
    }
}

/// The chunk whose answer (outcome and score, in chunk order) decides a text
/// read in chunks, for one module: Core's chunk rule, which also answers the
/// L1 chunks in front of Wolf ([`Cascade::l1_chunk_answer`]). A detected
/// chunk before an undecided one before a clear one, then the higher score,
/// the first of equals: the text is detected when any chunk is, and clear
/// only when every chunk is. `None` for no chunks.
fn decisive_chunk(chunks: impl IntoIterator<Item = (StageOutcome, f64)>) -> Option<usize> {
    let mut best: Option<(usize, StageOutcome, f64)> = None;
    for (index, (outcome, score)) in chunks.into_iter().enumerate() {
        if best.is_none_or(|(_, kept, kept_score)| outcome.outranks(score, kept, kept_score)) {
            best = Some((index, outcome, score));
        }
    }
    best.map(|(index, ..)| index)
}

/// One part's answer, for one module, of a text a host read in parts (Ark's
/// coordinator splits long texts): its outcome and score, and the windows the
/// layer that decided it pooled when that layer read the part as a whole
/// (its `details.pooled_windows`, not one of several spans).
#[derive(Debug, Clone, Copy)]
pub struct PartAnswer<'a> {
    pub outcome: StageOutcome,
    pub score: f64,
    pub pooled: Option<&'a crate::aggregation::PooledWindows>,
}

/// The document's answer over its parts ([`document_decision`]).
#[derive(Debug, Clone, PartialEq)]
pub enum DocumentAnswer {
    /// This part's answer is the document's.
    Part(usize),
    /// The windows of these parts (in order), pooled as one text's: detected
    /// or clear, at the pooled attack probability.
    Pooled {
        parts: Vec<usize>,
        outcome: StageOutcome,
        probability: f64,
    },
}

/// Core's document decision for one module over the parts of a text a host
/// read in parts, as close as the parts allow to Core's decision on the text
/// read at once.
///
/// Parts whose deciding layers pool at the same cut (the same temperature and
/// threshold) pool their windows again as one text's, with Core's smoothmax
/// ([`crate::aggregation::PooledWindows::decide`]). That is the answer the
/// layer gives the whole text: the parts Wolf decided, and the parts a layered
/// package decided at L2 (exit 0) or L3, whose L3 pools exit 0's answers with
/// the deeper ones at the same cut.
///
/// Parts decided otherwise keep their own answers: an L1 answer, a layer that
/// read separate spans, a layer at another cut (a layered L2 next to Wolf). Of
/// all answers, Core's chunk rule picks, as Core decides a text whose L1 chunks
/// in front of Wolf answer at different layers: detected before undecided
/// before clear, then the higher score, and of equal answers the one that
/// starts first in the text. So an L1 detection of any part stays final, and
/// the text is clear only when every answer is.
///
/// The limit: read at once, a text one of whose parts went on to a deeper layer
/// goes there as a whole, and that layer also reads the other parts. Read in
/// parts, a part an earlier layer decided (cleared by L1, or decided by a
/// layered L2 while Wolf read another part) keeps that layer's answer.
///
/// A pool that fails to decide leaves its parts' own answers. `None` for no
/// parts.
pub fn document_decision(parts: &[PartAnswer<'_>]) -> Option<DocumentAnswer> {
    let mut pools: Vec<Vec<usize>> = Vec::new();
    // Each answer with the first part it covers, which orders the answers as the text.
    let mut answers: Vec<(usize, DocumentAnswer, StageOutcome, f64)> = Vec::new();
    let own = |index: usize| {
        (
            index,
            DocumentAnswer::Part(index),
            parts[index].outcome,
            parts[index].score,
        )
    };
    for (index, part) in parts.iter().enumerate() {
        match part.pooled {
            Some(pooled) => match pools.iter_mut().find(|pool| {
                parts[pool[0]]
                    .pooled
                    .is_some_and(|first| first.pools_with(pooled))
            }) {
                Some(pool) => pool.push(index),
                None => pools.push(vec![index]),
            },
            None => answers.push(own(index)),
        }
    }
    for pool in pools {
        let windows = pool.iter().filter_map(|&index| parts[index].pooled);
        match crate::aggregation::PooledWindows::decide(windows) {
            Ok(decision) => {
                let outcome = if decision.matched {
                    StageOutcome::Detected
                } else {
                    StageOutcome::Clear
                };
                answers.push((
                    pool[0],
                    DocumentAnswer::Pooled {
                        parts: pool,
                        outcome,
                        probability: decision.probability,
                    },
                    outcome,
                    decision.probability,
                ));
            }
            Err(_) => answers.extend(pool.into_iter().map(own)),
        }
    }
    answers.sort_by_key(|(first, ..)| *first);
    let decisive = decisive_chunk(
        answers
            .iter()
            .map(|(_, _, outcome, score)| (*outcome, *score)),
    )?;
    Some(answers.swap_remove(decisive).1)
}

/// One analysis module's cascade settings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModuleConfig {
    /// The heuristic's detect cut on its rule scorer's probability
    /// (`0.0..=1.0`): the injection scorer's candidate score for `injection`
    /// and the rule classes it feeds (rejected candidates included), for the
    /// Threat classes the higher of the document scorer's own probability
    /// (recomputed from `details.matched_rules`, also below its cut) and the
    /// points score of an accepted points rule that kept its evidence, the
    /// confidence of a result with evidence for PII and DLP. A score at or above it is
    /// Detected when the module's score mode admits it. A Threat points rule
    /// accepted on its own (with evidence left after the mode floor) is
    /// Detected regardless. `None` (the default) keeps the scorers' shipped
    /// acceptance as reported in the native results, so results stay
    /// identical.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detect_threshold: Option<f64>,
    /// The heuristic's clear cut on the same score: an undetected score below
    /// it is Clear without a later stage. `None` (the default) switches it
    /// off, so every undetected input escalates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clear_threshold: Option<f64>,
    /// The module's optional L1 model (cuts on its logit scale), run on what
    /// the heuristic escalates; loaded once by [`crate::Scanner::new`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub l1_model: Option<L1ModelConfig>,
}

/// The cascade's settings (it always runs): early exit between the layers
/// that run, and per module its L1 cuts and optional L1 model. Which layers run is not part of
/// the cascade: the level keys of the gates decide that for Core and Ark
/// alike ([`LayerExecution`]: `max_level` is the ceiling, `l1`, `l2`, `l3`
/// switch a level off and `conditional` gates L2 and L3), so any one layer
/// can run alone (for example `l1: false` leaves Wolf, the injection L3, to
/// answer every input). Per module, the L1 model runs when `l1_model` is
/// configured and the heuristic runs unless its native producers are
/// switched off with the existing `models` gates (for example
/// `native:injection_l1`, `native:threat_l1`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CascadeConfig {
    /// Per-module settings keyed by category.
    pub modules: HashMap<SecurityCategory, ModuleConfig>,
    /// How the L1 models read a text longer than one L3 window.
    #[serde(skip_serializing_if = "LongTextConfig::is_default")]
    pub long_text: LongTextConfig,
}

/// Bytes per token the window sizes assume (mmBERT on English and German
/// prose), so no tokenizer runs on L1.
pub const BYTES_PER_TOKEN: usize = 4;

/// Long texts: an L1 model scores the whole text and, in the same pass over
/// its hashes, windows of `l1_window_tokens` (one every `l1_window_tokens -
/// l1_overlap_tokens`). The windows never decide (the cuts hold for whole
/// texts): every window above the clear cut is a place L1 is unsure of, the
/// text escalates, and the L3 model reads an `l3_window_tokens` window around
/// each of them (at most `max_l3_windows`, the highest scores first) instead
/// of the whole text. Texts up to one L3 window are read as a whole, as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LongTextConfig {
    /// `false`: read every text as a whole, as before.
    pub enabled: bool,
    pub l1_window_tokens: usize,
    pub l1_overlap_tokens: usize,
    pub l3_window_tokens: usize,
    pub max_l3_windows: usize,
}

impl Default for LongTextConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            l1_window_tokens: 128,
            l1_overlap_tokens: 64,
            l3_window_tokens: 512,
            max_l3_windows: 1,
        }
    }
}

impl LongTextConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The L1 window and its stride in bytes, and the L3 window in bytes, for
    /// a text of `len` bytes; `None` when the text is read as a whole.
    pub fn windows(&self, len: usize) -> Option<(usize, usize, usize)> {
        let l3 = self.l3_window_tokens * BYTES_PER_TOKEN;
        (self.enabled && len > l3).then(|| {
            (
                self.l1_window_tokens * BYTES_PER_TOKEN,
                (self.l1_window_tokens - self.l1_overlap_tokens) * BYTES_PER_TOKEN,
                l3,
            )
        })
    }

    fn validate(&self) -> Result<(), String> {
        if self.l1_window_tokens == 0
            || self.l1_overlap_tokens >= self.l1_window_tokens
            || self.l3_window_tokens < self.l1_window_tokens
            || self.max_l3_windows == 0
        {
            return Err(
                "cascade.long_text needs 0 <= l1_overlap_tokens < l1_window_tokens <= \
                 l3_window_tokens and max_l3_windows >= 1"
                    .to_string(),
            );
        }
        Ok(())
    }
}

impl CascadeConfig {
    /// The configured L1 models by module.
    pub fn l1_models(&self) -> impl Iterator<Item = (SecurityCategory, &L1ModelConfig)> {
        self.modules
            .iter()
            .filter_map(|(module, config)| Some((*module, config.l1_model.as_ref()?)))
    }

    /// Refuse heuristic cuts outside `0..=1` or with the clear cut above the
    /// detect cut.
    pub fn validate(&self) -> Result<(), String> {
        self.long_text.validate()?;
        for (module, config) in &self.modules {
            for (name, value) in [
                ("detect_threshold", config.detect_threshold),
                ("clear_threshold", config.clear_threshold),
            ] {
                if value.is_some_and(|value| !(0.0..=1.0).contains(&value)) {
                    return Err(format!(
                        "cascade.modules.{}.{name} must be between 0.0 and 1.0",
                        module.as_str()
                    ));
                }
            }
            if let (Some(detect), Some(clear)) = (config.detect_threshold, config.clear_threshold) {
                if clear > detect {
                    return Err(format!(
                        "cascade.modules.{}.clear_threshold must not exceed detect_threshold",
                        module.as_str()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The final answer of one module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDecision {
    pub module: SecurityCategory,
    /// `detected` or `clear`.
    pub outcome: StageOutcome,
    pub decided_by: Stage,
    /// Score of the deciding stage, on that stage's scale: a probability for
    /// the heuristic, L2 and L3, the decision logit for the L1 model.
    pub score: f64,
    /// The layers that ran after the heuristic (L1 model, L2, L3), in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<LayerResult>,
}

/// L1's answer for one module, computed once per scan: the heuristic's from
/// its native results, refined by the module's L1 model when the heuristic
/// escalates.
#[derive(Debug, Clone)]
pub struct L1Stage {
    pub outcome: StageOutcome,
    pub score: f64,
    /// The L1 stage that answered: [`Stage::Heuristic`] or [`Stage::L1Model`].
    pub decided_by: Stage,
    /// Set when the outcome is [`StageOutcome::Escalate`].
    pub escalation: Option<EscalationSignal>,
    layers: Vec<LayerResult>,
    /// Whether an L1 stage ran (not with L1 switched off).
    ran: bool,
}

impl L1Stage {
    /// The layers that ran after the heuristic (the L1 model), in order.
    pub fn layers(&self) -> &[LayerResult] {
        &self.layers
    }

    /// Whether an L1 stage ran: the heuristic or the module's L1 model.
    pub fn ran(&self) -> bool {
        self.ran
    }

    /// The gate results of `module`'s L1 model layers, for the request's
    /// gate results ([`Cascade::decide`]), and L1's final detection of
    /// `module` by the rules: class `module` (the class an L1 model's
    /// detection carries) at its score. So `classes: [<module>]` at L1 reads
    /// the cascade's L1 detection; an escalation, and a benign L1 model next
    /// to a rule detection, leave it out or in as the decision does.
    pub fn gate_results(&self, module: SecurityCategory) -> impl Iterator<Item = GateResult> + '_ {
        let rules_detect = (self.outcome == StageOutcome::Detected
            && self.decided_by == Stage::Heuristic)
            .then(|| (module.as_str().to_string(), self.score));
        self.layers
            .iter()
            .map(|layer| (layer.class_name.clone(), layer.confidence))
            .chain(rules_detect)
            .map(move |(class_name, confidence)| GateResult {
                pipeline: module.as_str().to_string(),
                class_name,
                confidence,
                level: SecurityLevel::L1,
            })
    }

    /// The module's final decision when L1 answered Detected or Clear;
    /// `None` when it escalates to the next configured layer.
    pub fn decision(&self, module: SecurityCategory) -> Option<ModuleDecision> {
        (self.outcome != StageOutcome::Escalate).then_some(ModuleDecision {
            module,
            outcome: self.outcome,
            decided_by: self.decided_by,
            score: self.score,
            layers: self.layers.clone(),
        })
    }
}

/// Runs the configured layers per module with early exit.
#[derive(Clone, Default)]
pub struct Cascade {
    config: CascadeConfig,
    /// Each module's loaded L1 model (`modules.<module>.l1_model`), shared
    /// process-wide through [`crate::shared_models`].
    l1_models: HashMap<SecurityCategory, std::sync::Arc<L1TextModel>>,
    /// One L1 profile gate per built-in module of the loaded L1 models
    /// ([`Self::default_l1_gates`]).
    default_l1_gates: Vec<ConditionalPipelineGate>,
}

/// Serializes as its [`CascadeConfig`], the `cascade` key it is read from.
impl Serialize for Cascade {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.config.serialize(serializer)
    }
}

impl std::fmt::Debug for Cascade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cascade")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Cascade {
    /// Validate `config` and load its L1 models once; a model another
    /// cascade of the process holds under the same config is shared.
    pub fn new(config: CascadeConfig) -> Result<Self, ScanError> {
        config.validate().map_err(ScanError::Config)?;
        let l1_models = config
            .l1_models()
            .map(|(module, model)| Ok((module, load_l1_model(module, model)?)))
            .collect::<Result<_, ScanError>>()?;
        let mut cascade = Self {
            config,
            l1_models,
            default_l1_gates: Vec::new(),
        };
        cascade.set_default_l1_gates();
        Ok(cascade)
    }

    /// The default L1 gates: for each built-in module of a loaded L1 model
    /// ([`L1TextModel::builtin_modules`]), the gate
    /// `{"level": "l1", "pipeline": <category>, "when": {"text_kind": [<kind>]},
    /// "action": {"profile": {"module": <module>}}}`, in category order. They
    /// apply before the configured conditional gates, so a configured
    /// profile gate applies over them ([`LayerExecution::l1_route`]).
    pub fn default_l1_gates(&self) -> &[ConditionalPipelineGate] {
        &self.default_l1_gates
    }

    fn set_default_l1_gates(&mut self) {
        let mut models: Vec<_> = self.l1_models.iter().collect();
        models.sort_by_key(|(category, _)| category.as_str());
        self.default_l1_gates = models
            .into_iter()
            .flat_map(|(category, model)| {
                model
                    .builtin_modules()
                    .iter()
                    .map(|(kind, name)| ConditionalPipelineGate {
                        level: SecurityLevel::L1,
                        pipeline: Some(category.as_str().to_string()),
                        when: GateExpression::TextKind(vec![*kind]),
                        action: GateAction::Profile(L1Profile {
                            module: Some(name.as_str().into()),
                            ..L1Profile::NONE
                        }),
                        l3_policy: None,
                    })
            })
            .collect();
    }

    /// Put `model` in as `module`'s L1 model, with its default L1 gates.
    #[cfg(test)]
    pub(crate) fn set_l1_model(
        &mut self,
        module: SecurityCategory,
        model: std::sync::Arc<L1TextModel>,
    ) {
        self.l1_models.insert(module, model);
        self.set_default_l1_gates();
    }

    /// Run `module`'s L1 model at `cuts` unless its config names its own
    /// ([`L1ModelConfig::default_cuts`]), reloading only that model; whether
    /// it changed.
    #[cfg(feature = "wolf")]
    pub(crate) fn default_l1_cuts(
        &mut self,
        module: SecurityCategory,
        cuts: crate::detectors::text::L1Cuts,
    ) -> Result<bool, ScanError> {
        let Some(model) = self
            .config
            .modules
            .get_mut(&module)
            .and_then(|config| config.l1_model.as_mut())
        else {
            return Ok(false);
        };
        if !model.default_cuts(cuts) {
            return Ok(false);
        }
        let loaded = load_l1_model(module, model)?;
        self.l1_models.insert(module, loaded);
        self.set_default_l1_gates();
        Ok(true)
    }

    /// The module settings this cascade runs.
    pub fn config(&self) -> &CascadeConfig {
        &self.config
    }

    /// The loaded L1 model of `module`, if one is configured.
    pub fn l1_model(&self, module: SecurityCategory) -> Option<&L1TextModel> {
        self.l1_models.get(&module).map(|model| model.as_ref())
    }

    /// L1's answer for `module` when its heuristic did not run (L1 switched
    /// off, or its rules switched off or failed): the input escalates to the
    /// next stage that runs and is never cleared for lack of evidence; if no
    /// stage runs, [`Self::decide`] reports no decision for the module.
    pub fn l1_off(&self, module: SecurityCategory) -> L1Stage {
        L1Stage {
            outcome: StageOutcome::Escalate,
            score: 0.0,
            decided_by: Stage::Heuristic,
            escalation: Some(EscalationSignal::above(0.0, None, module.as_str())),
            layers: Vec::new(),
            ran: false,
        }
    }

    /// The heuristic's outcome for `module` from its L1 results (see
    /// [`ModuleConfig::detect_threshold`] for the score per module):
    /// Detected for a rule hit that detects on its own, a score at or above
    /// the module's `detect_threshold` that `mode` admits, or, without a
    /// `detect_threshold`, a result its scorer accepted (or that has evidence
    /// without a decision envelope); else Clear below the `clear_threshold`;
    /// else Escalate.
    pub fn l1_stage<'a, R: LayeredResult + 'a>(
        &self,
        module: SecurityCategory,
        mode: ScoreMode,
        results: impl IntoIterator<Item = &'a R>,
    ) -> L1Stage {
        self.heuristic_stage(
            module,
            mode,
            results
                .into_iter()
                .map(|result| (result.model(), heuristic_score(result))),
        )
    }

    /// [`Self::l1_stage`] over the heuristic's view of each result: its
    /// source (model) and score.
    fn heuristic_stage<'a>(
        &self,
        module: SecurityCategory,
        mode: ScoreMode,
        scores: impl IntoIterator<Item = (&'a str, HeuristicScore)>,
    ) -> L1Stage {
        let (mut accepted, mut rule_hit) = (false, false);
        let mut best: Option<(&str, f64)> = None;
        for (model, score) in scores {
            accepted |= score.accepted;
            rule_hit |= score.rule_hit;
            if best.is_none_or(|(_, top)| score.score > top) {
                best = Some((model, score.score));
            }
        }
        let (source, score) = best.unwrap_or((module.as_str(), 0.0));
        let config = self.config.modules.get(&module);
        let rule = CutRule::AtOrAbove;
        let detected = rule_hit
            || match config.and_then(|config| config.detect_threshold) {
                Some(detect) => rule.counts(score, detect) && mode.admits(score),
                None => accepted,
            };
        let clear_threshold = config.and_then(|config| config.clear_threshold);
        let outcome = StageOutcome::from_cuts(detected, score, clear_threshold, rule);
        L1Stage {
            outcome,
            score,
            decided_by: Stage::Heuristic,
            escalation: (outcome == StageOutcome::Escalate)
                .then(|| EscalationSignal::above(score, clear_threshold, source)),
            layers: Vec::new(),
            ran: true,
        }
    }

    /// L1's answer for `module` in one scan, shared by the Core scanner and
    /// Ark's gateway. With L1 switched off in `levels`, [`Self::l1_off`].
    /// Else the heuristic ([`Self::l1_stage`]) over the module's results in
    /// `scan` when the caller's L1 producers of the module ran (`ran`: Core's
    /// enabled native producers, see [`crate::native::NativeEngine::runs`],
    /// and a host's own L1 producers; also when they reported no result: the
    /// module is then clear of evidence), else [`Self::l1_off`]; then the
    /// module's L1 model ([`Self::l1_model`]) on an escalation
    /// ([`Self::l1_model_stage`]) as `route` says: only when it lets the
    /// model run, at its profile's cuts. `scan` holds every native L1 result of the
    /// scan: the model reads their rule findings, as in training, and `text`
    /// as the scan prepared it. `facts` are shared by the L1 models of every
    /// module of the scan.
    #[allow(clippy::too_many_arguments)]
    pub fn l1_scan_answer<'a, 't>(
        &self,
        levels: &LayerExecution,
        module: SecurityCategory,
        ran: bool,
        scan: impl Iterator<Item = &'a crate::NativeResult> + Clone,
        text: &'t crate::threat::NativeText<'_>,
        facts: &SharedFacts<'t>,
        route: &L1Route,
    ) -> L1Stage {
        if !levels.allows_level(SecurityLevel::L1) {
            return self.l1_off(module);
        }
        self.l1_answer(
            module,
            levels.gates().mode(module),
            ran,
            scan,
            text,
            facts,
            route,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn l1_answer<'a, 't>(
        &self,
        module: SecurityCategory,
        mode: ScoreMode,
        heuristic: bool,
        scan: impl Iterator<Item = &'a crate::NativeResult> + Clone,
        text: &'t crate::threat::NativeText<'_>,
        facts: &SharedFacts<'t>,
        route: &L1Route,
    ) -> L1Stage {
        let stage = if heuristic {
            self.l1_stage(
                module,
                mode,
                scan.clone()
                    .filter(|result| result.category == module.as_str()),
            )
        } else {
            self.l1_off(module)
        };
        let model = self.l1_model(module).filter(|_| route.l1_model);
        self.l1_model_stage(stage, model, text, facts, &route.profile, || {
            scan.flat_map(|result| &result.layers)
                .flat_map(|layer| crate::detectors::threat::facts_findings(&layer.details))
                .collect()
        })
    }

    /// Run `model`, the module's L1 model, on an input the heuristic
    /// escalated; its Detected or Clear replaces the escalation, its
    /// Escalate passes on. A decided stage or no model leaves `stage` as is.
    /// `findings` gives the scan's rule findings as the model is trained on
    /// them (the accepted Threat points findings, see
    /// [`crate::detectors::threat::facts_findings`]), read only when the
    /// model runs; the model reads their facts from `facts`. The model runs
    /// at the cuts `profile` sets over its own ([`L1Profile::apply`]).
    pub fn l1_model_stage<'t>(
        &self,
        mut stage: L1Stage,
        model: Option<&L1TextModel>,
        text: &'t crate::threat::NativeText<'_>,
        facts: &SharedFacts<'t>,
        profile: &L1Profile,
        findings: impl FnOnce() -> Vec<Finding<'static>>,
    ) -> L1Stage {
        let Some(model) = model.filter(|_| stage.outcome == StageOutcome::Escalate) else {
            return stage;
        };
        let answer =
            model.evaluate_shared(text, facts, findings(), &self.config.long_text, profile);
        stage.layers.push(answer.layer_result());
        stage.outcome = answer.outcome;
        stage.score = answer.score;
        stage.decided_by = Stage::L1Model;
        stage.ran = true;
        stage.escalation = (answer.outcome == StageOutcome::Escalate).then(|| {
            let mut signal = EscalationSignal::above(
                answer.score,
                answer.thresholds.clear_threshold,
                &answer.model,
            );
            signal.detected_alone = answer.detected_alone;
            if let Some(long_text) = answer.long_text {
                signal.spans = long_text.l3_windows;
            }
            signal
        });
        stage
    }

    /// Final decision of `module`: L1's Detected or Clear stands; an
    /// escalation runs the first L2 model of the module `levels` allows, then
    /// the L3 executor ([`run_l3`]), each only while the previous layer
    /// escalates. An escalation no configured layer answers ends Clear,
    /// decided by the last stage that ran; one no later layer answered at all
    /// ends with L1's answer alone: Detected where an L1 model in front of
    /// Wolf scored above the detect cut it runs at without Wolf, else Clear.
    /// `None` when no stage ran at all (L1 switched off and no later layer
    /// answered): the module has no decision.
    ///
    /// `metadata` is the request's metadata and `results` the request's
    /// gate results so far (every scanned module's L1 results, this module's
    /// [`L1Stage::gate_results`] among them), which the conditional gates
    /// read; the module's L2 and L3 answers are added to `results` when
    /// `levels` has conditional gates. A `cancel_l3` gate that holds when L3
    /// would run skips the work L3 has not done yet
    /// ([`PendingModule::cancel_l3`]); an answer the executor already holds
    /// ([`L3Executor::answered`]) still counts. `text` is the text the
    /// escalation's spans index ([`PendingModule::reads_model_text`]).
    ///
    /// [`Self::start`], then [`Self::after_l2`] and [`Self::after_l3`] in
    /// place; a host that runs L2 or L3 elsewhere drives those steps itself.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &self,
        levels: &LayerExecution,
        metadata: &Value,
        module: SecurityCategory,
        text: &str,
        l1: L1Stage,
        results: &mut Vec<GateResult>,
        l2: &mut [&mut dyn LayerModel],
        l3: Option<&mut dyn L3Executor>,
        control: &ScanControl,
    ) -> Result<Option<ModuleDecision>, ScanError> {
        let step = self.start(levels, metadata, module, l1, results);
        self.finish_in_place(levels, metadata, step, text, results, l2, l3, control)
    }

    /// The steps after `step` of [`Self::decide`], with L2 and L3 run in
    /// place.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_in_place(
        &self,
        levels: &LayerExecution,
        metadata: &Value,
        mut step: CascadeStep,
        text: &str,
        results: &mut Vec<GateResult>,
        l2: &mut [&mut dyn LayerModel],
        mut l3: Option<&mut dyn L3Executor>,
        control: &ScanControl,
    ) -> Result<Option<ModuleDecision>, ScanError> {
        loop {
            step = match step {
                CascadeStep::Done(decision) => return Ok(decision),
                CascadeStep::NeedsL2(pending) => {
                    let module = pending.module();
                    let output = l2
                        .iter_mut()
                        .find(|model| {
                            model.layer() == SecurityLevel::L2 && model.module() == module
                        })
                        .map(|model| model.infer(text, control))
                        .transpose()?;
                    self.after_l2(levels, metadata, pending, output, results)
                }
                CascadeStep::NeedsL3(pending) => {
                    let module = pending.module();
                    let Some(executor) = l3.as_mut() else {
                        return Ok(self.after_l3(pending, None, results));
                    };
                    let executor = &mut **executor;
                    if !levels.l3_cancelled(module.as_str(), metadata, results) {
                        let output = run_l3(executor, module, text, pending.signal(), control)?;
                        return Ok(self.after_l3(pending, output, results));
                    }
                    if !executor.answers(module) {
                        return Ok(self.after_l3(pending, None, results));
                    }
                    // Cancelled: only an answer the executor already holds.
                    let held =
                        run_l3(&mut Held(executor), module, text, pending.signal(), control)?;
                    return Ok(match held {
                        Some(output) => self.after_l3(pending, Some(output), results),
                        None => pending.cancel_l3(),
                    });
                }
            };
        }
    }

    /// The first step of `module`'s decision after L1 (`l1`): Done when L1
    /// answered Detected or Clear, or no later layer may run (then as
    /// [`Self::decide`] ends an escalation no layer answered); else the first
    /// level that runs for the escalation: L2, then L3, each enabled in
    /// `levels` and allowed by its conditional gates for the request's
    /// `metadata` and gate results so far (`results`, see [`Self::decide`]).
    /// The host runs that level on [`PendingModule::signal`] over the text
    /// [`PendingModule::reads_model_text`] names and hands its answer to
    /// [`Self::after_l2`] or [`Self::after_l3`] (`None`: no model answered,
    /// the escalation passes on).
    pub fn start(
        &self,
        levels: &LayerExecution,
        metadata: &Value,
        module: SecurityCategory,
        l1: L1Stage,
        results: &[GateResult],
    ) -> CascadeStep {
        if let Some(decision) = l1.decision(module) {
            return CascadeStep::Done(Some(decision));
        }
        let L1Stage {
            outcome,
            score,
            decided_by,
            escalation,
            layers,
            ran,
        } = l1;
        let state = ModuleState {
            module,
            outcome,
            score,
            decided_by,
            layers,
            ran,
            detected_alone: escalation
                .as_ref()
                .is_some_and(|signal| signal.detected_alone),
            // Long-text windows are ranges of the text the L1 model read;
            // chunk spans in front of Wolf ranges of the text itself.
            reads_model_text: !self.reads_chunks(module)
                && escalation
                    .as_ref()
                    .is_some_and(|signal| !signal.spans.is_empty()),
        };
        match escalation {
            Some(signal) => state.next(levels, metadata, signal, SecurityLevel::L2, results),
            None => CascadeStep::Done(state.finish()),
        }
    }

    /// The module of `step`, its first, and L1's answer ([`Self::start`]), and how far
    /// its score is above the detect cut, in log odds, so that modules compare:
    /// the L1 model's own scale, and that of the heuristic's probability, whose
    /// cut is an even chance unless the module sets one. `None` when L1 did not
    /// run.
    pub(crate) fn l1_margin(
        &self,
        step: &CascadeStep,
    ) -> Option<(SecurityCategory, StageOutcome, f64)> {
        let (module, outcome, score, layers) = match step {
            CascadeStep::Done(decision) => {
                let decision = decision.as_ref()?;
                (
                    decision.module,
                    decision.outcome,
                    decision.score,
                    &decision.layers,
                )
            }
            CascadeStep::NeedsL2(pending) | CascadeStep::NeedsL3(pending) => {
                let state = &pending.state;
                (state.module, state.outcome, state.score, &state.layers)
            }
        };
        let margin = match layers
            .last()
            .and_then(|layer| layer.thresholds.get("detect"))
        {
            Some(detect) => score - detect,
            None => {
                let cut = self
                    .config
                    .modules
                    .get(&module)
                    .and_then(|config| config.detect_threshold)
                    .unwrap_or(0.5);
                let log_odds = |p: f64| (p / (1.0 - p)).ln();
                log_odds(score) - log_odds(cut)
            }
        };
        Some((module, outcome, margin))
    }

    /// The step after L2 answered `pending` with `output` (`None`: no L2
    /// model for the module, the escalation passes on): Done when L2
    /// answered, else L3 when it runs for the escalation (see
    /// [`Self::start`]). L2's answer joins `results`.
    pub fn after_l2(
        &self,
        levels: &LayerExecution,
        metadata: &Value,
        pending: PendingModule,
        output: Option<LayerOutput>,
        results: &mut Vec<GateResult>,
    ) -> CascadeStep {
        let PendingModule { mut state, signal } = pending;
        let Some(output) = output else {
            return state.next(levels, metadata, signal, SecurityLevel::L3, results);
        };
        match state.answer(SecurityLevel::L2, output, results) {
            Some(signal) => state.next(levels, metadata, signal, SecurityLevel::L3, results),
            None => CascadeStep::Done(state.finish()),
        }
    }

    /// The module's decision after L3 answered `pending` with `output`
    /// (`None`: no L3 answer, or it failed to answer: the last layer that ran
    /// decides). L3's answer joins `results`. A
    /// cancelled L3 ends with [`PendingModule::cancel_l3`] instead.
    pub fn after_l3(
        &self,
        pending: PendingModule,
        output: Option<LayerOutput>,
        results: &mut Vec<GateResult>,
    ) -> Option<ModuleDecision> {
        let PendingModule { mut state, .. } = pending;
        if let Some(output) = output {
            state.answer(SecurityLevel::L3, output, results);
        }
        state.finish()
    }
}

/// The `skip_reason` of the `l3_skipped` layer a cancelled L3 leaves on its
/// module's decision ([`PendingModule::cancel_l3`]).
pub const CANCEL_L3_REASON: &str = "cancel_l3";

/// One step of a module's decision ([`Cascade::start`]).
#[derive(Debug)]
pub enum CascadeStep {
    /// The module's final decision; `None` when no stage ran at all.
    Done(Option<ModuleDecision>),
    /// The module's L2 runs next on the pending escalation; its answer goes
    /// to [`Cascade::after_l2`].
    NeedsL2(PendingModule),
    /// The module's L3 runs next on the pending escalation ([`run_l3`]); its
    /// answer goes to [`Cascade::after_l3`].
    NeedsL3(PendingModule),
}

/// A module whose escalation waits for a later layer: what ran so far and
/// the signal the next layer reads. It owns its data, so a host can keep it
/// with an L3 job on another thread.
#[derive(Debug, Clone)]
pub struct PendingModule {
    state: ModuleState,
    signal: EscalationSignal,
}

impl PendingModule {
    /// The module the decision is for.
    pub fn module(&self) -> SecurityCategory {
        self.state.module
    }

    /// The escalation the next layer reads: its spans and chunk answers.
    pub fn signal(&self) -> &EscalationSignal {
        &self.signal
    }

    /// The layers that ran after the heuristic so far (L1 model, L2), in
    /// order.
    pub fn layers(&self) -> &[LayerResult] {
        &self.state.layers
    }

    /// Whether the escalation's spans are ranges of the text the module's
    /// L1 model read ([`crate::threat::NativeText::model_text`], the windows
    /// of a long text) rather than of the scanned text itself (chunks in
    /// front of Wolf, or no spans): the text L2 and L3 read.
    pub fn reads_model_text(&self) -> bool {
        self.state.reads_model_text
    }

    /// The text of `text` the next layer reads ([`Self::reads_model_text`]):
    /// the text the module's L1 model read, built once in `model_text` for
    /// every module that reads it, else `text` itself.
    pub fn read_text<'t>(
        &self,
        text: &'t crate::threat::NativeText<'_>,
        model_text: &'t std::cell::OnceCell<std::borrow::Cow<'t, str>>,
    ) -> &'t str {
        if self.reads_model_text() {
            model_text.get_or_init(|| text.model_text())
        } else {
            text.text()
        }
    }

    /// The module's decision when a `cancel_l3` gate cancelled its L3 work
    /// before L3 answered: the last layer that ran decides, and the decision
    /// carries an `l3_skipped` layer (class [`crate::SKIPPED_CLASS`],
    /// `skip_reason` [`CANCEL_L3_REASON`]), the marker Ark leaves on an L3
    /// job its request-wide early exit skips.
    pub fn cancel_l3(self) -> Option<ModuleDecision> {
        let mut state = self.state;
        state.layers.push(LayerResult {
            level: SecurityLevel::L3.as_str().to_string(),
            layer_type: "l3_skipped".to_string(),
            class_name: crate::SKIPPED_CLASS.to_string(),
            confidence: 0.0,
            matched: false,
            duration_ms: 0.0,
            thresholds: HashMap::new(),
            details: HashMap::from([("skip_reason".to_string(), Value::from(CANCEL_L3_REASON))]),
        });
        state.finish()
    }
}

/// What ran for a module so far.
#[derive(Debug, Clone)]
struct ModuleState {
    module: SecurityCategory,
    outcome: StageOutcome,
    score: f64,
    decided_by: Stage,
    layers: Vec<LayerResult>,
    ran: bool,
    /// Whether the last layer that answered detects its escalation on its own
    /// cuts ([`EscalationSignal::detected_alone`]).
    detected_alone: bool,
    /// See [`PendingModule::reads_model_text`].
    reads_model_text: bool,
}

impl ModuleState {
    /// The first level from `from` on that runs for `signal`: enabled in
    /// `levels` and allowed by the conditional gates for `metadata` and
    /// `results`; Done when none does.
    fn next(
        self,
        levels: &LayerExecution,
        metadata: &Value,
        signal: EscalationSignal,
        from: SecurityLevel,
        results: &[GateResult],
    ) -> CascadeStep {
        let pipeline = self.module.as_str();
        let level = [SecurityLevel::L2, SecurityLevel::L3]
            .into_iter()
            .find(|&level| {
                level >= from && levels.allows_pipeline(level, pipeline, metadata, results)
            });
        let pending = PendingModule {
            state: self,
            signal,
        };
        match level {
            Some(SecurityLevel::L2) => CascadeStep::NeedsL2(pending),
            Some(_) => CascadeStep::NeedsL3(pending),
            None => CascadeStep::Done(pending.state.finish()),
        }
    }

    /// Take `level`'s answer `output`, adding its gate result to `results`;
    /// the escalation it passes on, if any.
    fn answer(
        &mut self,
        level: SecurityLevel,
        output: LayerOutput,
        results: &mut Vec<GateResult>,
    ) -> Option<EscalationSignal> {
        self.decided_by = Stage::from(level);
        self.ran = true;
        self.score = output.result.confidence;
        results.push(GateResult {
            pipeline: self.module.as_str().to_string(),
            class_name: output.result.class_name.clone(),
            confidence: self.score,
            level,
        });
        let escalation = output
            .escalation
            .filter(|signal| !output.result.matched && signal.escalates());
        self.detected_alone = escalation
            .as_ref()
            .is_some_and(|signal| signal.detected_alone);
        self.outcome = if output.result.matched {
            StageOutcome::Detected
        } else if escalation.is_some() {
            StageOutcome::Escalate
        } else {
            StageOutcome::Clear
        };
        self.layers.push(output.result);
        escalation
    }

    /// The decision: an escalation no layer answered ends as the last layer
    /// that ran decides it on its own cuts (Detected where that layer alone
    /// detects it, [`EscalationSignal::detected_alone`]), else Clear; `None`
    /// when no stage ran.
    fn finish(mut self) -> Option<ModuleDecision> {
        if self.outcome == StageOutcome::Escalate {
            self.outcome = if self.detected_alone {
                StageOutcome::Detected
            } else {
                StageOutcome::Clear
            };
        }
        self.ran.then_some(ModuleDecision {
            module: self.module,
            outcome: self.outcome,
            decided_by: self.decided_by,
            score: self.score,
            layers: self.layers,
        })
    }
}

/// An L3 executor reduced to the answers it already holds
/// ([`L3Executor::answered`]): what a cancelled L3 still counts.
struct Held<'e>(&'e mut dyn L3Executor);

impl L3Executor for Held<'_> {
    fn execute_l3(
        &mut self,
        module: SecurityCategory,
        text: &str,
        escalation: &EscalationSignal,
        control: &ScanControl,
    ) -> Result<Option<LayerOutput>, ScanError> {
        if self.0.answered(module, text) {
            self.0.execute_l3(module, text, escalation, control)
        } else {
            Ok(None)
        }
    }

    fn reads_spans(&self) -> bool {
        self.0.reads_spans()
    }
}

/// `module`'s L1 model of `config`, loaded once: a model another cascade of
/// the process holds under the same config is shared.
fn load_l1_model(
    module: SecurityCategory,
    config: &L1ModelConfig,
) -> Result<std::sync::Arc<L1TextModel>, ScanError> {
    if !crate::native::NATIVE_CATEGORIES.contains(&module) {
        return Err(ScanError::Config(format!(
            "l1 model for non-native category {}",
            module.as_str()
        )));
    }
    let key = format!("{}|{config:?}", module.as_str());
    crate::shared_models::shared(&key, || L1TextModel::load(module, config))
        .map_err(ScanError::Asset)
}

/// The L3 step of a module's escalation `signal` on `text`, as a host runs
/// it for [`CascadeStep::NeedsL3`]: the whole text without spans (or with
/// spans of another text), or when the executor reads the spans itself
/// ([`L3Executor::reads_spans`]); else one pass per span until a span is
/// detected ([`windows_l3`]). `None` when the executor has no L3 for
/// `module`.
pub fn run_l3(
    executor: &mut dyn L3Executor,
    module: SecurityCategory,
    text: &str,
    signal: &EscalationSignal,
    control: &ScanControl,
) -> Result<Option<LayerOutput>, ScanError> {
    let whole = signal.spans.is_empty()
        || signal
            .spans
            .iter()
            .any(|span| text.get(span.clone()).is_none());
    if whole || executor.reads_spans() {
        executor.execute_l3(module, text, signal, control)
    } else {
        windows_l3(executor, module, text, signal, control)
    }
}

/// L3 on the places of a text an L1 model was unsure of (`signal.spans`,
/// byte ranges of `text`: the windows of a long text, highest L1 score first,
/// or the spans of unsure chunks in front of Wolf, in document order): one
/// pass per span until a span is detected. The answer is the detected
/// window's, else the most confident clear one's; each window's layer
/// carries its range in `details.window`. `None` when the executor has no L3
/// for `module`.
fn windows_l3(
    executor: &mut dyn L3Executor,
    module: SecurityCategory,
    text: &str,
    signal: &EscalationSignal,
    control: &ScanControl,
) -> Result<Option<LayerOutput>, ScanError> {
    let mut answer: Option<LayerOutput> = None;
    let mut duration_ms = 0.0;
    for span in &signal.spans {
        let Some(mut output) = executor.execute_l3(module, &text[span.clone()], signal, control)?
        else {
            return Ok(None);
        };
        duration_ms += output.result.duration_ms;
        output.result.details.insert(
            "window".to_string(),
            serde_json::json!([span.start, span.end]),
        );
        let matched = output.result.matched;
        let better = answer
            .as_ref()
            .is_none_or(|best| matched || output.result.confidence > best.result.confidence);
        if better {
            answer = Some(output);
        }
        if matched {
            break;
        }
    }
    Ok(answer.map(|mut answer| {
        // The windows' time together: the cost of the L3 step.
        answer.result.duration_ms = duration_ms;
        answer.escalation = None;
        answer
    }))
}

/// The gate result of one result for conditional gates (its category, class,
/// confidence and level); `None` for a result without a known level.
pub fn gate_result(result: &impl LayeredResult) -> Option<GateResult> {
    Some(GateResult {
        pipeline: result.category().to_string(),
        class_name: result.class_name().to_string(),
        confidence: result.confidence(),
        level: result.level().parse().ok()?,
    })
}

/// The gate results of L1 results, shared by every host: one per result
/// ([`gate_result`]) and one per injection L1 candidate the scorer rejected,
/// under the pipeline `native:injection_l1`, so a gate can ask for a rule
/// match below the acceptance cut.
pub fn l1_gate_results<'a, R: LayeredResult + 'a>(
    results: impl IntoIterator<Item = &'a R>,
) -> Vec<GateResult> {
    let mut gates = Vec::new();
    let mut rejected = Vec::new();
    for result in results {
        gates.extend(gate_result(result));
        if result.model() != crate::injection_l1::MODEL {
            continue;
        }
        let candidates = result.decision().into_iter().flat_map(|d| &d.candidates);
        rejected.extend(
            candidates
                .filter(|candidate| candidate.source == "l1" && !candidate.accepted)
                .map(|candidate| GateResult {
                    pipeline: crate::injection_l1::MODEL.to_string(),
                    class_name: candidate.class_name.clone(),
                    confidence: candidate.confidence,
                    level: SecurityLevel::L1,
                }),
        );
    }
    gates.extend(rejected);
    gates
}

/// What the heuristic reads from one L1 result.
#[derive(Clone, Copy)]
struct HeuristicScore {
    /// Accepted at the scorer's own cut (with evidence left after the mode
    /// floor).
    accepted: bool,
    /// A rule hit that detects on its own: a Threat points rule accepted
    /// with evidence left after the mode floor.
    rule_hit: bool,
    /// The graded rule score (`0.0..=1.0`), also below the scorer's cut; a
    /// detection never scores 0.
    score: f64,
}

/// The heuristic's view of `result`: with a decision envelope its
/// acceptance and the score of its best candidate (accepted or not); else
/// (Threat rules) the document scorer's probability and accepted points
/// hits, read from the native layer details
/// ([`crate::detectors::threat::cascade_view`]); else evidence as acceptance
/// and the confidence of a result with evidence.
fn heuristic_score(result: &impl LayeredResult) -> HeuristicScore {
    if let Some(decision) = result.decision() {
        return HeuristicScore {
            accepted: decision.recommendation.accepted,
            rule_hit: false,
            score: decision
                .decision_candidate
                .as_ref()
                .map_or(0.0, |candidate| candidate.confidence),
        };
    }
    let evidence = result.has_evidence();
    let threat = result.layers().iter().find_map(|layer| {
        crate::detectors::threat::cascade_view(&layer.details, |start, end| {
            result.has_evidence_at(start, end)
        })
    });
    HeuristicScore {
        accepted: evidence,
        rule_hit: threat.is_some_and(|(_, points_accepted)| points_accepted),
        score: match threat {
            Some((score, _)) => score,
            None if evidence => result.confidence(),
            None => 0.0,
        },
    }
}

#[cfg(test)]
mod tests;
