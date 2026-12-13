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
use std::ops::Range;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::detectors::text::{Finding, L1ModelConfig, L1TextModel, SharedFacts};
use crate::native::ScoreMode;
use crate::{LayerResult, ScanControl, ScanError, SecurityCategory};

mod arbiter;
mod chunks;
mod gates;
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
    pipeline_allowed, ConditionalPipelineGate, EffectiveL3PipelinePolicy, GateExpression,
    GateResult, L3AggregationStrategy, L3ClusteringStrategy, L3EarlyExitMode, L3PipelineEarlyExit,
    L3PipelinePolicy, L3ProgressMode, L3SchedulerPolicy, LayerExecution, MetadataCondition,
    ResultCondition, ScanGateMatrix, SecurityLevel,
};
pub use seams::{
    escalates, EscalationSignal, ExternalL1Detector, ExternalL1Input, L3Executor, LayerModel,
    LayerOutput,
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

/// The opt-in cascade: early exit between the layers that run, and per
/// module its L1 cuts and optional L1 model. Which layers run is not part of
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
    /// The escalation comes from an L1 model in front of Wolf that scored
    /// above the detect cut it runs at alone
    /// ([`crate::detectors::text::L1ModelOutcome::detected_alone`]): Detected
    /// when no later layer answers it.
    detected_alone: bool,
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
        Ok(Self { config, l1_models })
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
            detected_alone: false,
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
                .map(|result| (result.model(), heuristic_score(result, None))),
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
            detected_alone: false,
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
    /// ([`Self::l1_model_stage`]). `scan` holds every native L1 result of the
    /// scan: the model reads their rule findings, as in training, and `text`
    /// as the scan prepared it. `facts` are shared by the L1 models of every
    /// module of the scan.
    pub fn l1_scan_answer<'a, 't>(
        &self,
        levels: &LayerExecution,
        module: SecurityCategory,
        ran: bool,
        scan: impl Iterator<Item = &'a crate::NativeResult> + Clone,
        text: &'t crate::threat::NativeText<'_>,
        facts: &SharedFacts<'t>,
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
            None,
        )
    }

    /// L1's answer for `module` on `text`, which is the scanned text, or
    /// with `within` the bytes `within` of it: then only the findings of
    /// `scan` that overlap them count ([`heuristic_score`]), and the rule
    /// findings the model reads are cut to them, relative to `text`.
    #[allow(clippy::too_many_arguments)]
    fn l1_answer<'a, 't>(
        &self,
        module: SecurityCategory,
        mode: ScoreMode,
        heuristic: bool,
        scan: impl Iterator<Item = &'a crate::NativeResult> + Clone,
        text: &'t crate::threat::NativeText<'_>,
        facts: &SharedFacts<'t>,
        within: Option<&Range<usize>>,
    ) -> L1Stage {
        let model = self.l1_model(module);
        let stage = if heuristic {
            self.heuristic_stage(
                module,
                mode,
                scan.clone()
                    .filter(|result| result.category == module.as_str())
                    .map(|result| (result.model.as_str(), heuristic_score(result, within))),
            )
        } else {
            self.l1_off(module)
        };
        let findings = if model.is_some() && stage.outcome == StageOutcome::Escalate {
            scan.flat_map(|result| &result.layers)
                .flat_map(|layer| crate::detectors::threat::facts_findings(&layer.details))
                .filter_map(|finding| match within {
                    Some(bytes) => finding_within(finding, bytes),
                    None => Some(finding),
                })
                .collect()
        } else {
            Vec::new()
        };
        self.l1_model_stage(stage, model, text, findings, facts)
    }

    /// Run `model`, the module's L1 model, on an input the heuristic
    /// escalated; its Detected or Clear replaces the escalation, its
    /// Escalate passes on. A decided stage or no model leaves `stage` as is.
    /// `findings` are the scan's rule findings as the model is trained on
    /// them (the accepted Threat points findings, see
    /// [`crate::detectors::threat::facts_findings`]); the model reads their
    /// facts from `facts`.
    pub fn l1_model_stage<'t>(
        &self,
        mut stage: L1Stage,
        model: Option<&L1TextModel>,
        text: &'t crate::threat::NativeText<'_>,
        findings: Vec<Finding<'static>>,
        facts: &SharedFacts<'t>,
    ) -> L1Stage {
        let Some(model) = model.filter(|_| stage.outcome == StageOutcome::Escalate) else {
            return stage;
        };
        let answer = model.evaluate_shared(text, facts, findings, &self.config.long_text);
        stage.layers.push(answer.layer_result());
        stage.outcome = answer.outcome;
        stage.score = answer.score;
        stage.decided_by = Stage::L1Model;
        stage.ran = true;
        stage.detected_alone = answer.detected_alone;
        stage.escalation = (answer.outcome == StageOutcome::Escalate).then(|| {
            let mut signal = EscalationSignal::above(
                answer.score,
                answer.thresholds.clear_threshold,
                &answer.model,
            );
            if let Some(long_text) = answer.long_text {
                signal.spans = long_text.l3_windows;
            }
            signal
        });
        stage
    }

    /// Final decision of `module`: L1's Detected or Clear stands; an
    /// escalation runs the first L2 model of the module `levels` allows, then
    /// the L3 executor, each only while the previous layer escalates. An
    /// escalation no configured layer answers ends Clear, decided by the last
    /// stage that ran; one no later layer answered at all ends with L1's
    /// answer alone: Detected where an L1 model in front of Wolf scored above
    /// the detect cut it runs at without Wolf, else Clear. `None` when no stage ran at all (L1 switched off and no
    /// later layer answered): the module has no decision.
    /// `l1_results` are the L1 gate results of every scanned module, read
    /// only when `levels` has conditional gates.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &self,
        levels: &LayerExecution,
        module: SecurityCategory,
        text: &str,
        l1: L1Stage,
        l1_results: &[GateResult],
        l2: &mut [&mut dyn LayerModel],
        mut l3: Option<&mut dyn L3Executor>,
        control: &ScanControl,
    ) -> Result<Option<ModuleDecision>, ScanError> {
        if let Some(decision) = l1.decision(module) {
            return Ok(Some(decision));
        }
        let L1Stage {
            mut outcome,
            mut score,
            mut decided_by,
            mut escalation,
            mut layers,
            mut ran,
            detected_alone,
        } = l1;
        let conditional = &levels.gates().conditional;
        let gated = !conditional.is_empty();
        let mut results = Vec::new();
        if gated {
            results.extend_from_slice(l1_results);
            results.extend(layers.iter().map(|layer| GateResult {
                pipeline: module.as_str().to_string(),
                class_name: layer.class_name.clone(),
                confidence: layer.confidence,
                level: SecurityLevel::L1,
            }));
        }
        for level in [SecurityLevel::L2, SecurityLevel::L3] {
            let Some(signal) = escalation.take() else {
                break;
            };
            if !levels.allows_level(level) {
                // Switched off: the escalation passes on.
                escalation = Some(signal);
                continue;
            }
            let allowed = !gated
                || pipeline_allowed(conditional, level, module.as_str(), &Value::Null, &results);
            let output = match level {
                _ if !allowed => None,
                SecurityLevel::L2 => l2
                    .iter_mut()
                    .find(|model| model.layer() == SecurityLevel::L2 && model.module() == module)
                    .map(|model| model.infer(text, control))
                    .transpose()?,
                _ => match l3.as_mut() {
                    // Whole text: no windows, or windows of another text.
                    Some(executor)
                        if signal.spans.is_empty()
                            || signal
                                .spans
                                .iter()
                                .any(|span| text.get(span.clone()).is_none()) =>
                    {
                        executor.execute_l3(module, text, &signal, control)?
                    }
                    Some(executor) => windows_l3(&mut **executor, module, text, &signal, control)?,
                    None => None,
                },
            };
            let Some(output) = output else {
                // Gated off or no model at this level: the escalation passes on.
                escalation = Some(signal);
                continue;
            };
            decided_by = Stage::from(level);
            ran = true;
            score = output.result.confidence;
            if gated {
                results.push(GateResult {
                    pipeline: module.as_str().to_string(),
                    class_name: output.result.class_name.clone(),
                    confidence: score,
                    level,
                });
            }
            escalation = output
                .escalation
                .filter(|signal| !output.result.matched && signal.escalates());
            outcome = if output.result.matched {
                StageOutcome::Detected
            } else if escalation.is_some() {
                StageOutcome::Escalate
            } else {
                StageOutcome::Clear
            };
            layers.push(output.result);
        }
        if outcome == StageOutcome::Escalate {
            let unanswered = matches!(decided_by, Stage::Heuristic | Stage::L1Model);
            outcome = if unanswered && detected_alone {
                StageOutcome::Detected
            } else {
                StageOutcome::Clear
            };
        }
        Ok(ran.then_some(ModuleDecision {
            module,
            outcome,
            decided_by,
            score,
            layers,
        }))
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
///
/// `within` some bytes of the scanned text, the view of a decision envelope
/// is that of its best candidate overlapping them (a candidate without a
/// byte span overlaps every range); none overlapping is score 0, not
/// accepted. A result without a decision envelope counts whole, as it
/// reports no score per finding (the injection module's results, the only
/// ones read in chunks, carry one).
fn heuristic_score(result: &impl LayeredResult, within: Option<&Range<usize>>) -> HeuristicScore {
    if let Some(decision) = result.decision() {
        let (score, accepted) = match within {
            None => (
                decision
                    .decision_candidate
                    .as_ref()
                    .map_or(0.0, |candidate| candidate.confidence),
                decision.recommendation.accepted,
            ),
            Some(bytes) => decision
                .candidates
                .iter()
                .filter(|candidate| {
                    candidate_span(candidate).is_none_or(|span| overlaps(&span, bytes))
                })
                .map(|candidate| (candidate.confidence, candidate.accepted))
                .max_by(|left, right| left.0.total_cmp(&right.0))
                .unwrap_or((0.0, false)),
        };
        return HeuristicScore {
            accepted,
            rule_hit: false,
            score,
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

/// The bytes of the scanned text a decision candidate covers, from its
/// chunk evidence (the scored L1 candidate), when it reports them.
fn candidate_span(candidate: &crate::DecisionCandidate) -> Option<Range<usize>> {
    let evidence = candidate.chunk_evidence.as_ref()?;
    let byte = |key: &str| evidence.get(key)?.as_u64().map(|value| value as usize);
    Some(byte("start_byte")?..byte("end_byte")?)
}

/// `finding` of the scanned text as a finding of its bytes `bytes`: its span
/// cut to them and relative to their start; `None` when it does not overlap
/// them.
fn finding_within<'a>(mut finding: Finding<'a>, bytes: &Range<usize>) -> Option<Finding<'a>> {
    if !overlaps(&finding.span, bytes) {
        return None;
    }
    finding.span = finding.span.start.max(bytes.start) - bytes.start
        ..finding.span.end.min(bytes.end) - bytes.start;
    Some(finding)
}

/// Whether the bytes `span` (an empty span: the byte it starts at) overlap
/// the bytes `bytes`.
fn overlaps(span: &Range<usize>, bytes: &Range<usize>) -> bool {
    span.start < bytes.end && bytes.start < span.end.max(span.start + 1)
}

#[cfg(test)]
mod tests;
