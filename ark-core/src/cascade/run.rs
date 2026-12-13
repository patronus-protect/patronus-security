//! One cascade run over the modules of a scan, for every host: Core's
//! scanner and any host that brings its own L2 and L3 models.
use std::cell::OnceCell;
use std::ops::Range;

use serde_json::Value;

use super::{
    l1_gate_results, Cascade, CascadeStep, GateResult, L3Executor, LayerExecution, LayerModel,
    ModuleDecision, SecurityLevel, StageOutcome,
};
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
    /// The request's gate results so far: the native L1 results and every
    /// module's L1 model layers; empty without conditional gates. The later
    /// steps add the L2 and L3 answers.
    pub results: Vec<GateResult>,
}

/// The L1 part of one scan of `text` under `execution`'s cascade, for a host
/// that runs L2 and L3 itself: each module's L1 answer
/// ([`Cascade::l1_scan_answer`], or [`Cascade::l1_chunk_answer`] for an L1
/// model in front of Wolf, its text cut by the host's tokenizer) over
/// `native`, the scan's native L1 results; the request's gate results; and
/// each module's first step, which the conditional gates decide for the
/// request's `metadata` and the L1 results of every module. No steps without
/// a cascade.
pub fn run_cascade_l1(
    execution: &LayerExecution,
    metadata: &Value,
    host: L1Host<'_>,
    text: &NativeText<'_>,
    modules: &[SecurityCategory],
    native: &[NativeResult],
    control: &ScanControl,
) -> Result<CascadeL1, ScanError> {
    let Some(cascade) = execution.gates().cascade.as_ref() else {
        return Ok(CascadeL1 {
            steps: Vec::new(),
            results: Vec::new(),
        });
    };
    let L1Host {
        engine,
        host_ran,
        tokenizer,
        token_offsets,
    } = host;
    let chunks = tokenizer.and_then(|tokenizer| {
        injection_chunks(execution, cascade, engine, modules, native)
            .then(|| tokenizer.token_offsets(text.text(), token_offsets))
    });
    // Built only when conditional gates read them.
    let gated = !execution.gates().conditional.is_empty();
    let mut results = if gated {
        l1_gate_results(native)
    } else {
        Vec::new()
    };
    let facts = SharedFacts::default();
    let mut stages = Vec::with_capacity(modules.len());
    for &module in modules {
        let ran = engine.runs(module, execution.gates()) || host_ran.contains(&module);
        let stage = match chunks.filter(|_| cascade.reads_chunks(module)) {
            Some(tokenized) => cascade.l1_chunk_answer(
                execution,
                module,
                ran,
                text.text(),
                tokenized.then_some(&token_offsets[..]),
                native,
                control,
            )?,
            None => cascade.l1_scan_answer(execution, module, ran, native.iter(), text, &facts),
        };
        if gated {
            results.extend(stage.gate_results(module));
        }
        stages.push((module, stage));
    }
    let steps = stages
        .into_iter()
        .map(|(module, stage)| cascade.start(execution, metadata, module, stage, &results))
        .collect();
    Ok(CascadeL1 { steps, results })
}

/// The decisions of `modules` in one scan of `text` under `execution`'s
/// cascade (none without a cascade): [`run_cascade_l1`], then each module's
/// steps with the host's L2 and L3 in place ([`Cascade::decide`]), in the
/// order of `modules` except that the modules a `cancel_l3` gate reads go
/// first ([`LayerExecution::cancel_reads`]), so whether a cancel holds does
/// not depend on that order. The decisions come in the order of `modules`;
/// a module no stage ran for has none.
pub fn run_cascade(
    execution: &LayerExecution,
    metadata: &Value,
    host: CascadeHost<'_, '_>,
    text: &NativeText<'_>,
    modules: &[SecurityCategory],
    native: &[NativeResult],
    control: &ScanControl,
) -> Result<Vec<ModuleDecision>, ScanError> {
    let CascadeHost { l1, l2, mut l3 } = host;
    let CascadeL1 { steps, mut results } =
        run_cascade_l1(execution, metadata, l1, text, modules, native, control)?;
    let Some(cascade) = execution.gates().cascade.as_ref() else {
        return Ok(Vec::new());
    };
    let mut steps = steps.into_iter().enumerate().collect::<Vec<_>>();
    // Stable: the other modules keep their order.
    steps.sort_by_key(|(index, _)| !execution.cancel_reads(modules[*index].as_str()));
    // The text an L1 model read, for L2 and L3 on its windows of a long text.
    let model_text = OnceCell::new();
    let mut decisions = Vec::with_capacity(steps.len());
    for (index, step) in steps {
        let read: &str = match &step {
            CascadeStep::NeedsL2(pending) | CascadeStep::NeedsL3(pending)
                if pending.reads_model_text() =>
            {
                model_text.get_or_init(|| text.model_text())
            }
            _ => text.text(),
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
    Ok(decisions
        .into_iter()
        .map(|(_, decision)| decision)
        .collect())
}

/// Whether the injection module's L1 model reads this scan's text in chunks
/// of Wolf's tokens: it runs at its cuts in front of Wolf, `injection` is
/// among `modules`, L1 runs, and the rules do not detect the whole text
/// already (that only adds recall to the measured pipeline).
fn injection_chunks(
    execution: &LayerExecution,
    cascade: &Cascade,
    engine: &NativeEngine,
    modules: &[SecurityCategory],
    native: &[NativeResult],
) -> bool {
    let module = SecurityCategory::Injection;
    if !modules.contains(&module)
        || !cascade.reads_chunks(module)
        || !execution.allows_level(SecurityLevel::L1)
    {
        return false;
    }
    let rules_detect = engine.runs(module, execution.gates())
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
