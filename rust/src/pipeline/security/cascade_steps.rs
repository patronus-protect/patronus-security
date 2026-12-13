// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's host side of Core's cascade steps (the gate key `cascade`): Core
//! decides every module from L1 to L3 ([`run_cascade_l1`], [`Cascade::after_l2`],
//! [`Cascade::after_l3`]); Ark plugs in its L1 producers, its L2 models and
//! its L3 worker, and checks only which of its models can run. Shared by the
//! queue and the distributed plan.
use std::collections::HashMap;

use patronus_ark_core::cascade::{
    run_cascade_l1, Cascade, CascadeL1, CascadeStep, EscalationSignal, L1Host, LayerOutput,
    PendingModule,
};
use patronus_ark_core::ScanControl;

use crate::pipeline::{has_l3_pending, is_benign_class};
use crate::{
    ExternalL1Input, GateResult, LayerResult, ScanExecution, SecurityCategory, SecurityLevel,
    SecurityScanResult,
};

use super::SecurityGateway;

/// The model of the result that carries the decision of a module that has
/// no result of its own (its producers ran without one, its L1 model
/// answered alone, or no later layer answered); [`super::scan_report`]
/// leaves it out of `native`, as Core reports only the decision.
pub(super) const DECISION_MODEL: &str = "cascade.l1_decision";

/// The modules that go on after L1: their inputs, and the step of each that
/// waits for L2 or L3 (none without a cascade).
pub(super) struct AfterL1 {
    pub inputs: Vec<ExternalL1Input>,
    pub steps: HashMap<SecurityCategory, CascadeStep>,
}

impl SecurityGateway {
    /// L1's step of the cascade: Core's first step of each module
    /// ([`run_cascade_l1`]) over the request's L1 results, its text cut by
    /// Wolf's tokenizer where the injection L1 model reads chunks in front of
    /// Wolf. A module Core decides gets its decision on its L1 results (one
    /// [`DECISION_MODEL`] result when it has none); a module that waits for a
    /// layer Ark has no model for goes on as if that layer had not answered.
    /// Returns the modules that go on: without a cascade, every input with no
    /// pending module, as before. A request whose L1 had a failure
    /// (`l1_failed`) starts every module as if L1 were off.
    pub(super) fn cascade_l1(
        &self,
        inputs: &[ExternalL1Input],
        l1_results: &mut Vec<SecurityScanResult>,
        l1_failed: bool,
        execution: &ScanExecution,
        metadata: &serde_json::Value,
        gate_results: &[GateResult],
    ) -> AfterL1 {
        let Some(cascade) = execution.gates().cascade.as_ref() else {
            return AfterL1 {
                inputs: inputs.to_vec(),
                steps: HashMap::new(),
            };
        };
        let steps = if l1_failed {
            inputs
                .iter()
                .map(|input| {
                    let module = input.category;
                    let stage = cascade.l1_off(module);
                    (module, cascade.start(execution, metadata, module, stage, gate_results))
                })
                .collect()
        } else {
            self.l1_steps(inputs, l1_results, execution, metadata)
        };
        let mut after = AfterL1 {
            inputs: Vec::new(),
            steps: HashMap::new(),
        };
        let mut results = gate_results.to_vec();
        for (module, step) in steps {
            let step = self.available_step(cascade, execution, metadata, step, &mut results);
            if let Ok(CascadeStep::NeedsL2(pending) | CascadeStep::NeedsL3(pending)) = &step {
                // The L1 model's answer is published with L1's results.
                let layers = pending.layers();
                if !layers.is_empty() && !has_result(l1_results, module) {
                    l1_results.push(decision_result(module, layers, 0.0));
                }
            }
            match step {
                Ok(step) => {
                    if let Some(input) = inputs.iter().find(|input| input.category == module) {
                        after.inputs.push(input.clone());
                    }
                    after.steps.insert(module, step);
                }
                Err(Some(decision)) => decide_module(l1_results, decision),
                Err(None) => {}
            }
        }
        after
    }

    /// Core's first step of each input's module over the L1 results, one
    /// [`run_cascade_l1`] per text the inputs share.
    fn l1_steps(
        &self,
        inputs: &[ExternalL1Input],
        l1_results: &mut [SecurityScanResult],
        execution: &ScanExecution,
        metadata: &serde_json::Value,
    ) -> Vec<(SecurityCategory, CascadeStep)> {
        // Core reads the native results; Ark's other L1 producers (its shell
        // pipeline, external L1 detectors) ran for the modules they reported.
        let host_ran = l1_results
            .iter()
            .filter_map(|result| result.category.parse::<SecurityCategory>().ok())
            .collect::<Vec<_>>();
        let natives = l1_results
            .iter_mut()
            .map(|result| std::mem::take(&mut result.native))
            .collect::<Vec<_>>();
        let mut offsets = Vec::new();
        let mut steps = Vec::with_capacity(inputs.len());
        let mut texts: Vec<&std::sync::Arc<str>> = Vec::new();
        for input in inputs {
            if !texts.iter().any(|text| **text == input.text) {
                texts.push(&input.text);
            }
        }
        for text in texts {
            let modules = inputs
                .iter()
                .filter(|input| input.text == *text)
                .map(|input| input.category)
                .collect::<Vec<_>>();
            let prepared = patronus_ark_core::threat::NativeText::new(text);
            let tokenizer = self
                .chunk_tokenizer
                .get()
                .map(|tokenizer| tokenizer as &dyn patronus_ark_core::cascade::ChunkTokenizer);
            let host = L1Host {
                engine: &self.native_engine,
                host_ran: &host_ran,
                tokenizer,
                token_offsets: &mut offsets,
            };
            // An L1 model's error leaves its modules as if L1 were off.
            let step = run_cascade_l1(
                execution,
                metadata,
                host,
                &prepared,
                &modules,
                &natives,
                &ScanControl::default(),
            );
            let cascade = execution.gates().cascade.as_ref();
            match (step, cascade) {
                (Ok(CascadeL1 { steps: started, .. }), _) => {
                    steps.extend(modules.into_iter().zip(started));
                }
                (Err(_), Some(cascade)) => {
                    steps.extend(modules.into_iter().map(|module| {
                        let stage = cascade.l1_off(module);
                        (module, cascade.start(execution, metadata, module, stage, &[]))
                    }));
                }
                (Err(_), None) => {}
            }
        }
        for (result, native) in l1_results.iter_mut().zip(natives) {
            result.native = native;
        }
        steps
    }

    /// `step` once Ark checked it has a model for the layer it waits for: a
    /// module whose L2 Ark has no model for goes on as if L2 had not answered
    /// ([`Cascade::after_l2`] without an answer), one whose L3 Ark has no
    /// model for ends as if L3 had not answered. `Ok`: the module waits for a
    /// layer Ark runs (`NeedsL2`, `NeedsL3`); `Err`: its decision (`None`
    /// when no stage ran).
    fn available_step(
        &self,
        cascade: &Cascade,
        execution: &ScanExecution,
        metadata: &serde_json::Value,
        step: CascadeStep,
        results: &mut Vec<GateResult>,
    ) -> Result<CascadeStep, Option<crate::ModuleDecision>> {
        let step = match step {
            CascadeStep::NeedsL2(pending)
                if !super::l2_runs_for(execution, metadata, results, pending.module()) =>
            {
                cascade.after_l2(execution, metadata, pending, None, results)
            }
            step => step,
        };
        match step {
            CascadeStep::Done(decision) => Err(decision),
            step @ CascadeStep::NeedsL2(_) => Ok(step),
            CascadeStep::NeedsL3(pending) => {
                if self.l3_runs_for(execution, metadata, results, pending.module()) {
                    Ok(CascadeStep::NeedsL3(pending))
                } else {
                    Err(cascade.after_l3(pending, None, results))
                }
            }
        }
    }

    /// Whether Ark has an L3 a module that skips L2 can go to: a direct L3
    /// model with L2 off, dynamic PII's GLiNER, or Tiger Guard.
    fn l3_runs_for(
        &self,
        execution: &ScanExecution,
        metadata: &serde_json::Value,
        gate_results: &[GateResult],
        module: SecurityCategory,
    ) -> bool {
        if patronus_ark_core::tiger_guard::CATEGORIES.contains(&module) {
            return self.allows_l3_category(module) && self.l3_worker.has_tiger_guard();
        }
        if module == SecurityCategory::DynamicPii {
            return self.allows_l3_category(module)
                && super::request_queue::dynamic_pii_runs(execution, metadata, gate_results);
        }
        !execution.allows_level(SecurityLevel::L2)
            && !super::direct_l3::direct_l3_configs(execution, metadata, gate_results, module)
                .is_empty()
    }
}

/// L2's step of the cascade for the modules waiting for L2 or L3 after L1
/// (`steps`): each L2 result's answer goes to [`Cascade::after_l2`]. A module
/// Core decides gets its decision on its result; a result Core skips L3 for
/// no longer waits for it (`l3_skipped`, its L2 decision restored). Returns
/// the modules that go on to L3, by module: their result waits for L3 (a
/// promoted L2 result, a direct L3 result), or dynamic PII's job does. A
/// module with neither L2 result nor L2 failure (`l2_failed`) goes on as if
/// L2 had not answered. Without a cascade, none.
pub(super) fn cascade_l2(
    execution: &ScanExecution,
    metadata: &serde_json::Value,
    results: &mut Vec<SecurityScanResult>,
    l2_failed: bool,
    steps: HashMap<SecurityCategory, CascadeStep>,
    gate_results: &mut Vec<GateResult>,
) -> HashMap<SecurityCategory, PendingModule> {
    let mut l3 = HashMap::new();
    let Some(cascade) = execution.gates().cascade.as_ref() else {
        return l3;
    };
    for (module, step) in steps {
        let index = module_result(results, module);
        let step = match (step, index) {
            (CascadeStep::NeedsL2(pending), Some(index)) => cascade.after_l2(
                execution,
                metadata,
                pending,
                Some(l2_answer(&results[index])),
                gate_results,
            ),
            (CascadeStep::NeedsL2(_), None) if l2_failed => continue,
            (CascadeStep::NeedsL2(pending), None) => {
                cascade.after_l2(execution, metadata, pending, None, gate_results)
            }
            (step, _) => step,
        };
        match (step, index) {
            (CascadeStep::NeedsL3(pending), Some(index)) if has_l3_pending(&results[index]) => {
                l3.insert(module, pending);
            }
            // Dynamic PII and Tiger Guard's categories have no L2 result:
            // their L3 jobs are planned on their own.
            (CascadeStep::NeedsL3(pending), None)
                if module == SecurityCategory::DynamicPii
                    || patronus_ark_core::tiger_guard::CATEGORIES.contains(&module) =>
            {
                l3.insert(module, pending);
            }
            (CascadeStep::NeedsL3(pending), index) => {
                let decision = cascade.after_l3(pending, None, gate_results);
                decide_or_carry(results, index, module, decision);
            }
            (CascadeStep::Done(decision), Some(index)) => {
                if has_l3_pending(&results[index]) {
                    skip_l3(&mut results[index], execution, "conditional_gate");
                }
                results[index].module_decision = decision;
            }
            (CascadeStep::Done(decision), None) => decide_or_carry(results, None, module, decision),
            (CascadeStep::NeedsL2(_), _) => unreachable!("L2 answered the module"),
        }
    }
    l3
}

/// An L2 result as the cascade's L2 answer: its class at L2's own cuts. A
/// result that waits for L3 escalates; it detects on its own when no L3
/// answers and its class is not benign.
fn l2_answer(result: &SecurityScanResult) -> LayerOutput {
    let pending = has_l3_pending(result);
    let detected = !is_benign_class(&result.class_name);
    let mut layer = result
        .layers
        .iter()
        .find(|layer| layer.level == SecurityLevel::L2.as_str() && layer.layer_type != "l3_pending")
        .cloned()
        .unwrap_or_else(|| LayerResult {
            level: SecurityLevel::L2.as_str().to_string(),
            layer_type: "l2".to_string(),
            class_name: String::new(),
            confidence: 0.0,
            matched: false,
            duration_ms: 0.0,
            thresholds: HashMap::new(),
            details: HashMap::new(),
        });
    layer.class_name = result.class_name.clone();
    layer.confidence = result.confidence;
    layer.matched = detected && !pending;
    let escalation = pending.then(|| {
        let promote = |key: &str| {
            result
                .layers
                .iter()
                .find_map(|layer| layer.details.get(key))
                .and_then(serde_json::Value::as_f64)
        };
        let mut signal = EscalationSignal::above(
            promote("promote_score").unwrap_or(result.confidence),
            promote("promote_threshold"),
            "ark_l2",
        );
        // Promoted on its score: it asks for L3 even below the threshold.
        signal.threshold = signal.threshold.min(signal.score);
        signal.detected_alone = detected;
        signal
    });
    LayerOutput {
        result: layer,
        escalation,
    }
}

/// Mark a result's pending L3 as skipped for `reason` and restore its L2
/// decision: Core decided the module without L3.
pub(super) fn skip_l3(result: &mut SecurityScanResult, execution: &ScanExecution, reason: &str) {
    if let Some(layer) = result
        .layers
        .iter_mut()
        .find(|layer| layer.layer_type == "l3_pending")
    {
        layer.layer_type = "l3_skipped".to_string();
        layer.class_name = "skipped".to_string();
        layer
            .details
            .insert("skip_reason".to_string(), serde_json::json!(reason));
    }
    *result = super::ntdb_l2::restore_l2_decision(
        result.clone(),
        execution.ntdb_decision_threshold_point(),
    );
}

/// The index of a module's result: its category's, or for the unified threat
/// model's `unsafe_action` module, the answer published under its attack
/// class.
fn module_result(results: &[SecurityScanResult], module: SecurityCategory) -> Option<usize> {
    results
        .iter()
        .position(|result| result.category == module.as_str())
        .or_else(|| {
            (module == SecurityCategory::UnsafeAction)
                .then(|| {
                    results
                        .iter()
                        .position(super::request_queue::is_threat_model_answer)
                })
                .flatten()
        })
}

fn has_result(results: &[SecurityScanResult], module: SecurityCategory) -> bool {
    results
        .iter()
        .any(|result| result.category == module.as_str())
}

/// Put `decision` on every result of its module, adding a
/// [`DECISION_MODEL`] result when the module has none.
pub(super) fn decide_module(results: &mut Vec<SecurityScanResult>, decision: crate::ModuleDecision) {
    let module = decision.module;
    if !has_result(results, module) {
        results.push(decision_result(module, &[], decision.score));
    }
    for result in results
        .iter_mut()
        .filter(|result| result.category == module.as_str())
    {
        result.module_decision = Some(decision.clone());
    }
}

/// Put `decision` on the result at `index`, else on a [`DECISION_MODEL`]
/// result of its own.
fn decide_or_carry(
    results: &mut Vec<SecurityScanResult>,
    index: Option<usize>,
    module: SecurityCategory,
    decision: Option<crate::ModuleDecision>,
) {
    let Some(decision) = decision else {
        return;
    };
    match index {
        Some(index) => results[index].module_decision = Some(decision),
        None => {
            let mut carrier = decision_result(module, &decision.layers, decision.score);
            carrier.module_decision = Some(decision);
            results.push(carrier);
        }
    }
}

/// The result of a module that has no other: the last layer's answer when
/// layers after the heuristic ran, else a clear L1 result at the heuristic's
/// `score`.
pub(super) fn decision_result(
    module: SecurityCategory,
    layers: &[LayerResult],
    score: f64,
) -> SecurityScanResult {
    let (class_name, confidence, level, model) = match layers.last() {
        Some(last) => (
            last.class_name.clone(),
            last.confidence,
            last.level.clone(),
            last.details
                .get("model")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(patronus_ark_core::detectors::text::L1_MODEL_LAYER)
                .to_string(),
        ),
        None => (
            "safe".to_string(),
            1.0 - score,
            SecurityLevel::L1.as_str().to_string(),
            DECISION_MODEL.to_string(),
        ),
    };
    patronus_ark_core::NativeResult {
        category: module.as_str().to_string(),
        class_name,
        confidence,
        level,
        model,
        duration_ms: layers.iter().map(|layer| layer.duration_ms).sum(),
        layers: layers.to_vec(),
        evidence_spans: Vec::new(),
        label_scores: Vec::new(),
        decision: None,
    }
    .into()
}
