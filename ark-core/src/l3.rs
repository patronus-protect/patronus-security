//! The cascade's L3 models: each one answers a fixed set of categories, and a
//! category whose cascade has an L3 model but no L2 escalates from L1
//! straight to it. One scan runs each model at most once per text it reads
//! (the whole input, or a window of a long one): the first escalated category
//! of a model runs its pass, every other category of the same model reuses
//! that answer, and a category its L1 decides never reaches L3.
use crate::{
    cascade::{EscalationSignal, L3Executor, LayerOutput},
    wolf::WolfResult,
    ScanControl, ScanError, SecurityCategory,
};

/// How a model's result reads as the L3 layer's answer, given its time.
pub type Output = fn(&WolfResult, f64) -> LayerOutput;

/// One L3 model of a scan: the categories it answers, its pass over a text
/// and how a result reads as the layer's answer.
pub struct ModelL3<F> {
    categories: &'static [SecurityCategory],
    /// One pass of the model over a text (the runner's `scan_with_control`).
    scan: F,
    output: Output,
    /// The passes of this scan, by the text they read.
    results: Vec<(Box<str>, WolfResult)>,
}

impl<F> ModelL3<F>
where
    F: FnMut(&str, &ScanControl) -> Result<WolfResult, ScanError>,
{
    pub fn new(categories: &'static [SecurityCategory], scan: F, output: Output) -> Self {
        Self {
            categories,
            scan,
            output,
            results: Vec::new(),
        }
    }

    /// The model's result when it ran in this scan: of the text it found
    /// most likely unsafe when it read several windows.
    pub fn into_result(self) -> Option<WolfResult> {
        self.results
            .into_iter()
            .map(|(_, result)| result)
            .max_by(|a, b| a.attack_probability.total_cmp(&b.attack_probability))
    }
}

impl<F> L3Executor for ModelL3<F>
where
    F: FnMut(&str, &ScanControl) -> Result<WolfResult, ScanError>,
{
    fn execute_l3(
        &mut self,
        module: SecurityCategory,
        text: &str,
        _escalation: &EscalationSignal,
        control: &ScanControl,
    ) -> Result<Option<LayerOutput>, ScanError> {
        if !self.answers(module) {
            return Ok(None);
        }
        // Reused answers carry no time of their own, so layer durations add
        // up to the model's time.
        if let Some((_, result)) = self.results.iter().find(|(read, _)| **read == *text) {
            return Ok(Some((self.output)(result, 0.0)));
        }
        let started = std::time::Instant::now();
        let result = (self.scan)(text, control)?;
        let output = (self.output)(&result, started.elapsed().as_secs_f64() * 1000.0);
        self.results.push((text.into(), result));
        Ok(Some(output))
    }

    fn answers(&self, module: SecurityCategory) -> bool {
        self.categories.contains(&module)
    }

    fn answered(&self, module: SecurityCategory, text: &str) -> bool {
        self.answers(module) && self.results.iter().any(|(read, _)| **read == *text)
    }
}

/// A scan's L3 models as one executor: each module goes to the model that
/// answers it; a module no model answers has no L3.
pub(crate) struct ModelsL3<F>(pub(crate) Vec<ModelL3<F>>);

impl<F> L3Executor for ModelsL3<F>
where
    F: FnMut(&str, &ScanControl) -> Result<WolfResult, ScanError>,
{
    fn execute_l3(
        &mut self,
        module: SecurityCategory,
        text: &str,
        escalation: &EscalationSignal,
        control: &ScanControl,
    ) -> Result<Option<LayerOutput>, ScanError> {
        match self.0.iter_mut().find(|model| model.answers(module)) {
            Some(model) => model.execute_l3(module, text, escalation, control),
            None => Ok(None),
        }
    }

    fn answers(&self, module: SecurityCategory) -> bool {
        self.0.iter().any(|model| model.answers(module))
    }

    fn answered(&self, module: SecurityCategory, text: &str) -> bool {
        self.0.iter().any(|model| model.answered(module, text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cascade::{Cascade, L1Stage, LayerExecution, Stage, StageOutcome};

    type Scan = Box<dyn FnMut(&str, &ScanControl) -> Result<WolfResult, ScanError>>;

    fn result(probability: f64) -> WolfResult {
        WolfResult {
            document_logit: 0.0,
            attack_probability: probability,
            threshold: 0.5,
            matched: probability >= 0.5,
            windows: 1,
            model_id: "test".into(),
            revision: "test".into(),
            precision: "fp32".into(),
            pooled: crate::aggregation::PooledWindows {
                classes: crate::aggregation::INJECTION_CLASSES.map(String::from),
                ..Default::default()
            },
        }
    }

    fn counting(passes: std::rc::Rc<std::cell::Cell<u32>>, probability: f64) -> Scan {
        Box::new(move |_: &str, _: &ScanControl| {
            passes.set(passes.get() + 1);
            Ok(result(probability))
        })
    }

    /// An L1 stage with `outcome`; Escalate carries an escalation signal.
    fn stage(outcome: StageOutcome) -> L1Stage {
        let mut stage = Cascade::default().l1_off(SecurityCategory::Injection);
        stage.outcome = outcome;
        if outcome != StageOutcome::Escalate {
            stage.escalation = None;
        }
        stage
    }

    fn escalated() -> L1Stage {
        stage(StageOutcome::Escalate)
    }

    /// Run the cascade's L3 step for `modules` the way a scan does: each
    /// module routed to the model that answers it.
    fn decide_all(
        models: &mut ModelsL3<Scan>,
        modules: &[(SecurityCategory, crate::cascade::L1Stage)],
    ) -> Vec<Option<crate::cascade::ModuleDecision>> {
        let (cascade, levels, control) = (
            Cascade::default(),
            LayerExecution::default(),
            ScanControl::default(),
        );
        modules
            .iter()
            .map(|(module, stage)| {
                let l3 = Some(&mut *models as &mut dyn L3Executor);
                cascade
                    .decide(
                        &levels,
                        &serde_json::Value::Null,
                        *module,
                        "text",
                        stage.clone(),
                        &mut Vec::new(),
                        &mut [],
                        l3,
                        &control,
                    )
                    .unwrap()
            })
            .collect()
    }

    const CONTENT: [SecurityCategory; 2] = [
        SecurityCategory::ToxicLanguage,
        SecurityCategory::HarmfulContent,
    ];

    #[test]
    fn categories_of_one_model_share_one_pass_and_each_model_runs_once() {
        let (wolf, tiger) = Default::default();
        let mut models = ModelsL3(vec![
            ModelL3::new(
                &[SecurityCategory::Injection],
                counting(std::rc::Rc::clone(&wolf), 0.9),
                crate::wolf::layer_output,
            ),
            ModelL3::new(
                &CONTENT,
                counting(std::rc::Rc::clone(&tiger), 0.8),
                crate::tiger_guard::layer_output,
            ),
        ]);
        let decisions = decide_all(
            &mut models,
            &[
                (SecurityCategory::Injection, escalated()),
                (SecurityCategory::ToxicLanguage, escalated()),
                (SecurityCategory::HarmfulContent, escalated()),
            ],
        );
        assert_eq!((wolf.get(), tiger.get()), (1, 1));
        for decision in &decisions {
            let decision = decision.as_ref().unwrap();
            assert_eq!(decision.decided_by, Stage::L3, "{:?}", decision.module);
            assert_eq!(decision.outcome, StageOutcome::Detected);
        }
        let durations: Vec<_> = decisions[1..]
            .iter()
            .map(|d| d.as_ref().unwrap().layers.last().unwrap().duration_ms)
            .collect();
        assert_eq!(durations[1], 0.0, "the second category reuses the pass");
        assert_eq!(
            decisions[1].as_ref().unwrap().layers[0].layer_type,
            "tiger_guard"
        );
        assert_eq!(decisions[0].as_ref().unwrap().layers[0].layer_type, "wolf");
        let mut models = models.0.into_iter().map(ModelL3::into_result);
        assert!(models.all(|result| result.is_some()));
    }

    #[test]
    fn a_cancel_l3_gate_keeps_an_answer_a_shared_pass_already_holds() {
        let (tiger, other) = Default::default();
        let mut models = ModelsL3(vec![
            ModelL3::new(
                &CONTENT,
                counting(std::rc::Rc::clone(&tiger), 0.8),
                crate::tiger_guard::layer_output,
            ),
            ModelL3::new(
                &[SecurityCategory::Jailbreak],
                counting(std::rc::Rc::clone(&other), 0.8),
                crate::tiger_guard::layer_output,
            ),
        ]);
        // Any toxic_language result cancels the L3 work left.
        let levels = LayerExecution::with_gates(
            crate::cascade::SecurityLevel::L3,
            serde_json::from_value(serde_json::json!({"conditional": [{
                "level": "l3", "action": "cancel_l3",
                "when": {"result": {"pipeline": "toxic_language"}}
            }]}))
            .unwrap(),
        );
        let (cascade, control) = (Cascade::default(), ScanControl::default());
        let mut results = Vec::new();
        let mut decide = |module| {
            cascade
                .decide(
                    &levels,
                    &serde_json::Value::Null,
                    module,
                    "text",
                    escalated(),
                    &mut results,
                    &mut [],
                    Some(&mut models as &mut dyn L3Executor),
                    &control,
                )
                .unwrap()
        };
        let toxic = decide(SecurityCategory::ToxicLanguage).unwrap();
        // The pass for toxic_language answered harmful_content too: kept.
        let harmful = decide(SecurityCategory::HarmfulContent).unwrap();
        // Jailbreak's model has not run: cancelled; with L1 off no stage ran.
        let jailbreak = decide(SecurityCategory::Jailbreak);
        assert_eq!((tiger.get(), other.get()), (1, 0));
        assert_eq!(
            (toxic.decided_by, harmful.decided_by),
            (Stage::L3, Stage::L3)
        );
        assert!(jailbreak.is_none());
    }

    #[test]
    fn a_category_without_an_l2_escalates_from_l1_to_any_model_that_answers_it() {
        // No category is special: a model declaring jailbreak answers it the
        // same way Wolf answers injection.
        let passes = std::rc::Rc::default();
        let mut models = ModelsL3(vec![ModelL3::new(
            &[SecurityCategory::Jailbreak],
            counting(std::rc::Rc::clone(&passes), 0.1),
            crate::tiger_guard::layer_output,
        )]);
        let decisions = decide_all(
            &mut models,
            &[
                (SecurityCategory::Jailbreak, escalated()),
                (SecurityCategory::Exfiltration, escalated()),
            ],
        );
        assert_eq!(passes.get(), 1);
        let jailbreak = decisions[0].as_ref().unwrap();
        assert_eq!(
            (jailbreak.decided_by, jailbreak.outcome),
            (Stage::L3, StageOutcome::Clear)
        );
        // No model answers exfiltration: nothing runs for it at L3.
        assert!(decisions[1].is_none());
    }

    #[test]
    fn a_category_its_l1_decides_runs_no_l3() {
        let (wolf, tiger) = Default::default();
        let mut models = ModelsL3(vec![
            ModelL3::new(
                &[SecurityCategory::Injection],
                counting(std::rc::Rc::clone(&wolf), 0.9),
                crate::wolf::layer_output,
            ),
            ModelL3::new(
                &CONTENT,
                counting(std::rc::Rc::clone(&tiger), 0.9),
                crate::tiger_guard::layer_output,
            ),
        ]);
        let decisions = decide_all(
            &mut models,
            &[
                (SecurityCategory::Injection, stage(StageOutcome::Detected)),
                (SecurityCategory::ToxicLanguage, stage(StageOutcome::Clear)),
                (SecurityCategory::HarmfulContent, escalated()),
            ],
        );
        assert_eq!((wolf.get(), tiger.get()), (0, 1));
        assert_eq!(
            decisions[0].as_ref().unwrap().outcome,
            StageOutcome::Detected
        );
        assert_eq!(decisions[1].as_ref().unwrap().outcome, StageOutcome::Clear);
        assert_eq!(decisions[2].as_ref().unwrap().decided_by, Stage::L3);
        let results: Vec<_> = models.0.into_iter().map(ModelL3::into_result).collect();
        assert!(results[0].is_none() && results[1].is_some());
    }
}
