//! One cascade run over the modules of a scan, for every host: Core's
//! scanner and any host that brings its own L2 and L3 models.
use std::cell::OnceCell;
use std::ops::Range;

use serde_json::Value;

use super::{
    l1_gate_results, text_kind_result, Cascade, CascadeStep, GateResult, L1Route, L1Stage,
    L3Executor, LayerExecution, LayerModel, ModuleDecision, SecurityLevel, StageOutcome,
};
use crate::detectors::orca::TextKind;
use crate::detectors::text::SharedFacts;
use crate::native::NativeEngine;
use crate::threat::NativeText;
use crate::{NativeResult, ScanControl, ScanError, SecurityCategory};

/// Cuts a text into the tokens the chunks of an L1 model in front of Wolf
/// count ([`Cascade::l1_chunk_answer`]): Wolf's tokenizer
/// (`crate::wolf::WolfTokenizer`, with the `wolf` feature), loaded without
/// Wolf itself.
pub trait ChunkTokenizer {
    /// The byte range of each token of `text`, into `offsets` (cleared
    /// first); `false` when the tokenizer does not read `text`.
    fn token_offsets(&self, text: &str, offsets: &mut Vec<Range<usize>>) -> bool;
}

/// What a host plugs into the L1 part of a cascade run ([`run_cascade_l1`]).
pub struct L1Host<'a> {
    /// The native L1 engine the scan's results come from: whether a module's
    /// L1 producers ran.
    pub engine: &'a NativeEngine,
    /// The modules the host's own L1 producers ran for (for example Ark's
    /// external L1 detectors): their L1 stage ran like the engine's.
    pub host_ran: &'a [SecurityCategory],
    /// Wolf's tokenizer, for the modules whose L1 model reads chunks in
    /// front of Wolf; `None`: no Wolf behind L1, they read the whole text.
    pub tokenizer: Option<&'a dyn ChunkTokenizer>,
    /// The host's buffer for the token offsets of a text, kept between runs
    /// to reuse its memory.
    pub token_offsets: &'a mut Vec<Range<usize>>,
    /// The text's kind and the probability of the label it comes from, when
    /// the host ran Orca (`routing`); `None`: `text_kind` conditions never
    /// hold, and L1 gates that read them do nothing.
    pub text_kind: Option<(TextKind, f64)>,
    /// Whether the host reads the gate results beyond the gates (dynamic PII's conditional
    /// rules, [`crate::dynamic_pii::classes_by_pipeline`]): they are then built even without
    /// conditional gates.
    pub reads_results: bool,
}

/// What a host plugs into a whole cascade run ([`run_cascade`]).
pub struct CascadeHost<'a, 'm> {
    pub l1: L1Host<'a>,
    /// The host's L2 models; the first one of a module answers it.
    pub l2: &'a mut [&'m mut dyn LayerModel],
    /// The host's L3, for every module: it answers `None` for a module it
    /// has no L3 for.
    pub l3: Option<&'a mut dyn L3Executor>,
}

/// The L1 part of a cascade run ([`run_cascade_l1`]).
#[derive(Debug)]
pub struct CascadeL1 {
    /// Each module's first step ([`Cascade::start`]), in the order of the
    /// modules.
    pub steps: Vec<CascadeStep>,
    /// The request's gate results so far: the native L1 results, the text
    /// kind and every module's L1 model layers; empty without conditional
    /// gates unless the host reads them ([`L1Host::reads_results`]). The later
    /// steps add the L2 and L3 answers.
    pub results: Vec<GateResult>,
}

/// The L1 part of one scan of `text` under `execution`'s cascade, for a host
/// that runs L2 and L3 itself: each module's L1 answer
/// ([`Cascade::l1_scan_answer`], or [`Cascade::l1_chunk_answer`] for an L1
/// model in front of Wolf, its text cut by the host's tokenizer) over
/// `native`, the scan's native L1 results; the request's gate results; and
/// each module's first step, which the conditional gates decide for the
/// request's `metadata` and the L1 results of every module.
pub fn run_cascade_l1(
    execution: &LayerExecution,
    metadata: &Value,
    host: L1Host<'_>,
    text: &NativeText<'_>,
    modules: &[SecurityCategory],
    native: &[NativeResult],
    control: &ScanControl,
) -> Result<CascadeL1, ScanError> {
    let cascade = &execution.gates().cascade;
    let (stages, results) = l1_stages(execution, metadata, host, text, modules, native, control)?;
    let steps = modules
        .iter()
        .zip(stages)
        .map(|(&module, stage)| cascade.start(execution, metadata, module, stage, &results))
        .collect();
    Ok(CascadeL1 { steps, results })
}

/// The gate results L1 gates read: the native L1 results
/// ([`l1_gate_results`]) and the text's kind ([`text_kind_result`]), when
/// the host ran Orca.
pub fn l1_route_results(
    native: &[NativeResult],
    text_kind: Option<(TextKind, f64)>,
) -> Vec<GateResult> {
    let mut results = l1_gate_results(native);
    results.extend(text_kind.map(|(kind, confidence)| text_kind_result(kind, confidence)));
    results
}

/// Each module's L1 route ([`LayerExecution::l1_route`]) for the request's
/// `metadata` and `results` ([`l1_route_results`]), in the order of
/// `modules`; `None` when no gate routes L1
/// ([`crate::cascade::ScanGateMatrix::routes_l1`]): every route is
/// [`L1Route::DEFAULT`].
pub fn l1_routes(
    execution: &LayerExecution,
    metadata: &Value,
    modules: &[SecurityCategory],
    results: &[GateResult],
) -> Option<Vec<L1Route>> {
    execution.gates().routes_l1(modules).then(|| {
        modules
            .iter()
            .map(|&module| execution.l1_route(module, metadata, results))
            .collect()
    })
}

/// Each module's L1 answer of [`run_cascade_l1`], in the order of `modules`,
/// and the request's gate results: the native L1 results, the text kind and
/// every module's L1 gate results ([`L1Stage::gate_results`]), empty without
/// conditional gates. Each module's L1 model runs as its L1 route says
/// ([`l1_routes`]), which reads the results before any L1 model answered.
fn l1_stages(
    execution: &LayerExecution,
    metadata: &Value,
    host: L1Host<'_>,
    text: &NativeText<'_>,
    modules: &[SecurityCategory],
    native: &[NativeResult],
    control: &ScanControl,
) -> Result<(Vec<L1Stage>, Vec<GateResult>), ScanError> {
    let cascade = &execution.gates().cascade;
    let L1Host {
        engine,
        host_ran,
        tokenizer,
        token_offsets,
        text_kind,
        reads_results,
    } = host;
    // Built only when conditional or default L1 gates, or the host, read them.
    let gated = reads_results
        || !execution.gates().conditional.is_empty()
        || !cascade.default_l1_gates().is_empty();
    let mut results = if gated {
        l1_route_results(native, text_kind)
    } else {
        Vec::new()
    };
    let routes = l1_routes(execution, metadata, modules, &results);
    let route_of = |index: usize| {
        routes
            .as_ref()
            .map_or(&L1Route::DEFAULT, |routes| &routes[index])
    };
    let injection = modules
        .iter()
        .position(|&module| module == SecurityCategory::Injection)
        .map(route_of);
    let chunks = tokenizer.and_then(|tokenizer| {
        injection_chunks(execution, cascade, engine, host_ran, injection, native)
            .then(|| tokenizer.token_offsets(text.text(), token_offsets))
    });
    let facts = SharedFacts::default();
    let mut stages = Vec::with_capacity(modules.len());
    for (index, &module) in modules.iter().enumerate() {
        let route = route_of(index);
        let ran = engine.runs(module, execution.gates()) || host_ran.contains(&module);
        let stage = match chunks.filter(|_| cascade.reads_chunks(module)) {
            Some(tokenized) => cascade.l1_chunk_answer(
                execution,
                module,
                ran,
                text.text(),
                tokenized.then_some(&token_offsets[..]),
                native,
                &route.profile,
                control,
            )?,
            None => {
                cascade.l1_scan_answer(execution, module, ran, native.iter(), text, &facts, route)
            }
        };
        if gated {
            results.extend(stage.gate_results(module));
        }
        stages.push(stage);
    }
    Ok((stages, results))
}

/// The decisions of `modules` in one scan of `text` under `execution`'s
/// cascade: each module's L1 answer (as [`run_cascade_l1`]), then its steps with the
/// host's L2 and L3 in place ([`Cascade::decide`]), one module after the
/// other in [`LayerExecution::decision_order`]. A module's first step is
/// decided only once the modules before it are decided, so its gates read
/// the L2 and L3 answers of the modules they read, and a `cancel_l3` gate
/// sees the modules it reads, whatever the order of `modules`. The decisions
/// come in the order of `modules`; a module no stage ran for has none. The
/// gate results come with them: what the gates read, every module's L1, L2 and
/// L3 answers included (empty without gates unless the host reads them,
/// [`L1Host::reads_results`]).
pub fn run_cascade(
    execution: &LayerExecution,
    metadata: &Value,
    host: CascadeHost<'_, '_>,
    text: &NativeText<'_>,
    modules: &[SecurityCategory],
    native: &[NativeResult],
    control: &ScanControl,
) -> Result<(Vec<ModuleDecision>, Vec<GateResult>), ScanError> {
    let CascadeHost { l1, l2, mut l3 } = host;
    let (stages, mut results) = l1_stages(execution, metadata, l1, text, modules, native, control)?;
    let cascade = &execution.gates().cascade;
    let pipelines = modules
        .iter()
        .map(|module| module.as_str())
        .collect::<Vec<_>>();
    let order = execution.decision_order(&pipelines);
    let mut stages = stages.into_iter().map(Some).collect::<Vec<_>>();
    // The text an L1 model read, for L2 and L3 on its windows of a long text.
    let model_text = OnceCell::new();
    let mut decisions = Vec::with_capacity(modules.len());
    for index in order {
        let stage = stages[index].take().expect("each module is decided once");
        let step = cascade.start(execution, metadata, modules[index], stage, &results);
        let read = match &step {
            CascadeStep::NeedsL2(pending) | CascadeStep::NeedsL3(pending) => {
                pending.read_text(text, &model_text)
            }
            CascadeStep::Done(_) => text.text(),
        };
        let decision = cascade.finish_in_place(
            execution,
            metadata,
            step,
            read,
            &mut results,
            &mut *l2,
            l3.as_mut()
                .map(|executor| &mut **executor as &mut dyn L3Executor),
            control,
        )?;
        decisions.extend(decision.map(|decision| (index, decision)));
    }
    decisions.sort_by_key(|(index, _)| *index);
    Ok((
        decisions
            .into_iter()
            .map(|(_, decision)| decision)
            .collect(),
        results,
    ))
}

/// Whether the injection module's L1 model reads this scan's text in chunks
/// of Wolf's tokens: it runs at its cuts in front of Wolf, `injection` is
/// among the scan's modules (its L1 route `route`) and its route lets the
/// model run, L1 runs, and the rules do not detect the whole text
/// already (that only adds recall to the measured pipeline), whether the
/// engine's producers or the host's (`host_ran`) found them.
fn injection_chunks(
    execution: &LayerExecution,
    cascade: &Cascade,
    engine: &NativeEngine,
    host_ran: &[SecurityCategory],
    route: Option<&L1Route>,
    native: &[NativeResult],
) -> bool {
    let module = SecurityCategory::Injection;
    if !route.is_some_and(|route| route.l1_model)
        || !cascade.reads_chunks(module)
        || !execution.allows_level(SecurityLevel::L1)
    {
        return false;
    }
    let ran = engine.runs(module, execution.gates()) || host_ran.contains(&module);
    let rules_detect = ran
        && cascade
            .l1_stage(
                module,
                execution.gates().mode(module),
                native
                    .iter()
                    .filter(|result| result.category == module.as_str()),
            )
            .outcome
            == StageOutcome::Detected;
    !rules_detect
}
