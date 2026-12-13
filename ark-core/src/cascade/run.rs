//! One cascade run over the modules of a scan, for every host: Core's
//! scanner and any host that brings its own L2 and L3 models.
use std::cell::OnceCell;
use std::ops::Range;

use super::{
    l1_gate_results, Cascade, GateResult, L3Executor, LayerExecution, LayerModel, ModuleDecision,
    SecurityLevel, Stage, StageOutcome,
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

/// What a host plugs into a cascade run ([`run_cascade`]).
pub struct CascadeHost<'a, 'm> {
    /// The native L1 engine the scan's results come from: whether a module's
    /// L1 producers ran.
    pub engine: &'a NativeEngine,
    /// Wolf's tokenizer, for the modules whose L1 model reads chunks in
    /// front of Wolf; `None`: no Wolf behind L1, they read the whole text.
    pub tokenizer: Option<&'a dyn ChunkTokenizer>,
    /// The host's buffer for the token offsets of a text, kept between runs
    /// to reuse its memory.
    pub token_offsets: &'a mut Vec<Range<usize>>,
    /// The host's L2 models; the first one of a module answers it.
    pub l2: &'a mut [&'m mut dyn LayerModel],
    /// The host's L3, for every module: it answers `None` for a module it
    /// has no L3 for.
    pub l3: Option<&'a mut dyn L3Executor>,
}

/// The decisions of `modules` in one scan of `text` under `execution`'s
/// cascade (none without a cascade): each module's L1 answer
/// ([`Cascade::l1_scan_answer`], or [`Cascade::l1_chunk_answer`] for an L1
/// model in front of Wolf) over `native`, the scan's native L1 results, then
/// [`Cascade::decide`] with the host's L2 and L3. Conditional gates read the
/// request's metadata ([`LayerExecution::metadata`]) and every module's L1
/// results; a `cancel_l3` gate also reads the L3 answers of the modules
/// decided before and skips the remaining L3 work once it holds. A module no
/// stage ran for has no decision.
pub fn run_cascade(
    execution: &LayerExecution,
    host: CascadeHost<'_, '_>,
    text: &NativeText<'_>,
    modules: &[SecurityCategory],
    native: &[NativeResult],
    control: &ScanControl,
) -> Result<Vec<ModuleDecision>, ScanError> {
    let Some(cascade) = execution.gates().cascade.as_ref() else {
        return Ok(Vec::new());
    };
    let CascadeHost {
        engine,
        tokenizer,
        token_offsets,
        l2,
        mut l3,
    } = host;
    let chunks = tokenizer.and_then(|tokenizer| {
        injection_chunks(execution, cascade, engine, modules, native)
            .then(|| tokenizer.token_offsets(text.text(), token_offsets))
    });
    // Conditional gates read the L1 results of every scanned module, then the
    // L3 answers of the modules decided so far; built only when gates exist.
    let gated = !execution.gates().conditional.is_empty();
    let mut results = if gated {
        l1_gate_results(native)
    } else {
        Vec::new()
    };
    let l1_results = results.len();
    let facts = SharedFacts::default();
    // The text an L1 model read, for L3 on its windows of a long text.
    let model_text = OnceCell::new();
    let mut decisions = Vec::with_capacity(modules.len());
    for &module in modules {
        let ran = engine.runs(module, execution.gates());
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
        // Chunk spans are ranges of the text itself, long-text windows of
        // the text the L1 model read.
        let windows = !cascade.reads_chunks(module)
            && stage
                .escalation
                .as_ref()
                .is_some_and(|signal| !signal.spans.is_empty());
        let read: &str = if windows {
            model_text.get_or_init(|| text.model_text())
        } else {
            text.text()
        };
        let decision = cascade.decide_in_request(
            execution,
            module,
            read,
            stage,
            &results[..l1_results],
            &results,
            &mut *l2,
            l3.as_mut()
                .map(|executor| &mut **executor as &mut dyn L3Executor),
            control,
        )?;
        if let Some(decision) = decision.as_ref().filter(|_| gated) {
            results.extend(l3_gate_result(decision));
        }
        decisions.extend(decision);
    }
    Ok(decisions)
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

/// The gate result of a decision L3 answered, for the gates of the modules
/// after it.
fn l3_gate_result(decision: &ModuleDecision) -> Option<GateResult> {
    let layer = decision.layers.last()?;
    (decision.decided_by == Stage::L3).then(|| GateResult {
        pipeline: decision.module.as_str().to_string(),
        class_name: layer.class_name.clone(),
        confidence: decision.score,
        level: SecurityLevel::L3,
    })
}
