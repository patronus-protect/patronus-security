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
pub(crate) type Output = fn(&WolfResult, f64) -> LayerOutput;

/// One L3 model of a scan: the categories it answers, its pass over a text
/// and how a result reads as the layer's answer.
pub(crate) struct ModelL3<F> {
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
    pub(crate) fn new(categories: &'static [SecurityCategory], scan: F, output: Output) -> Self {
        Self {
            categories,
            scan,
            output,
            results: Vec::new(),
        }
    }

    pub(crate) fn answers(&self, module: SecurityCategory) -> bool {
        self.categories.contains(&module)
    }

    /// The model's result when it ran in this scan: of the text it found
    /// most likely unsafe when it read several windows.
    pub(crate) fn into_result(self) -> Option<WolfResult> {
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
}

/// The L3 model of `module` among a scan's `models`, if any.
pub(crate) fn model_for<F>(
    models: &mut [ModelL3<F>],
    module: SecurityCategory,
) -> Option<&mut ModelL3<F>> {
    models
        .iter_mut()
        .find(|model| model.categories.contains(&module))
}

/// The shipped cascade operating point of one category with an L3 model:
/// the built-in L1 model's detect and clear cuts per text language, chosen
/// together with the L3 model's threshold for at most 1 % FPR per language
/// with the highest TPR.
struct JointCuts {
    module: SecurityCategory,
    builtin: &'static str,
    /// `(language, detect cut, clear cut)` on the L1 model's logit scale.
    languages: &'static [(&'static str, f64, f64)],
}

/// Wolf's threshold at the shipped operating point.
const WOLF_THRESHOLD: f64 = 0.55;
/// Tiger Guard's threshold at the shipped operating point.
const TIGER_GUARD_THRESHOLD: f64 = 0.45;

const WOLF_CUTS: [JointCuts; 1] = [JointCuts {
    module: SecurityCategory::Injection,
    builtin: "instruction_injection",
    languages: &[
        ("de", 20.508705531437844, -0.3153434288430929),
        ("en", 29.861722553308972, 4.737609381067958),
    ],
}];

const TIGER_GUARD_CUTS: [JointCuts; 2] = [
    JointCuts {
        module: SecurityCategory::ToxicLanguage,
        builtin: "toxic_language",
        languages: &[
            ("de", 3.210614197044395, -1.3204210434306483),
            ("en", 21.27117708523923, 1.2723953579534708),
        ],
    },
    JointCuts {
        module: SecurityCategory::HarmfulContent,
        builtin: "harmful_content",
        languages: &[
            ("de", 8.397681836379268, 0.2914873225890348),
            ("en", 12.703054448712495, -0.5114530090300778),
        ],
    },
];

/// Fill the shipped operating point into `cascade` where a module runs its
/// built-in L1 model in front of its active L3 model and leaves the cuts
/// unset: the per-language L1 cuts of [`JointCuts`], and the L3 model's
/// threshold when unset. Explicit cuts and thresholds always win; a module
/// without its L3 model keeps the L1 model's own cuts. Returns whether the
/// operating point applied to any module of the model.
fn apply_joint_cuts(cascade: &mut crate::cascade::CascadeConfig, cuts: &[JointCuts]) -> bool {
    let mut applied = false;
    for joint in cuts {
        let Some(model) = cascade
            .modules
            .get_mut(&joint.module)
            .and_then(|module| module.l1_model.as_mut())
            .filter(|model| model.builtin.as_deref() == Some(joint.builtin))
        else {
            continue;
        };
        if model.detect_threshold.is_some() || model.clear_threshold.is_some() {
            continue;
        }
        applied = true;
        for &(language, detect, clear) in joint.languages {
            model.languages.entry(language.to_string()).or_insert(
                crate::detectors::text::LanguageCuts {
                    detect_threshold: Some(detect),
                    clear_threshold: Some(clear),
                },
            );
        }
    }
    applied
}

/// [`apply_joint_cuts`] for every L3 model `config` runs in its cascade.
pub(crate) fn apply_operating_point(config: &mut crate::ScannerConfig) -> Result<(), ScanError> {
    let Some(cascade) = &config.gates.cascade else {
        return Ok(());
    };
    let l3_runs = crate::cascade::SecurityLevel::L3 <= config.max_level
        && config.gates.allows_level(crate::cascade::SecurityLevel::L3);
    let wolf = l3_runs && config.wolf.is_some();
    let tiger_guard = config.active_tiger_guard().is_some();
    if !wolf && !tiger_guard {
        return Ok(());
    }
    let mut modules = cascade.config().clone();
    let wolf_applied = wolf && apply_joint_cuts(&mut modules, &WOLF_CUTS);
    let tiger_applied = tiger_guard && apply_joint_cuts(&mut modules, &TIGER_GUARD_CUTS);
    if !wolf_applied && !tiger_applied {
        return Ok(());
    }
    if let Some(wolf) = config.wolf.as_mut().filter(|_| wolf_applied) {
        wolf.threshold.get_or_insert(WOLF_THRESHOLD);
    }
    if let Some(tiger) = config.tiger_guard.as_mut().filter(|_| tiger_applied) {
        tiger.threshold.get_or_insert(TIGER_GUARD_THRESHOLD);
    }
    config.gates.cascade = Some(crate::cascade::Cascade::new(modules)?);
    Ok(())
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
    /// module routed to the model that answers it, `None` without one.
    fn decide_all(
        models: &mut [ModelL3<Scan>],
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
                let l3 = model_for(models, *module).map(|model| model as &mut dyn L3Executor);
                cascade
                    .decide(
                        &levels,
                        *module,
                        "text",
                        stage.clone(),
                        &[],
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
        let mut models = vec![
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
        ];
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
        let mut models = models.into_iter().map(ModelL3::into_result);
        assert!(models.all(|result| result.is_some()));
    }

    #[test]
    fn a_category_without_an_l2_escalates_from_l1_to_any_model_that_answers_it() {
        // No category is special: a model declaring jailbreak answers it the
        // same way Wolf answers injection.
        let passes = std::rc::Rc::default();
        let mut models = vec![ModelL3::new(
            &[SecurityCategory::Jailbreak],
            counting(std::rc::Rc::clone(&passes), 0.1),
            crate::tiger_guard::layer_output,
        )];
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
        let mut models = vec![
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
        ];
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
        let results: Vec<_> = models.into_iter().map(ModelL3::into_result).collect();
        assert!(results[0].is_none() && results[1].is_some());
    }

    /// A scanner config of `extra` keys over every attack class.
    fn scanner_config(extra: serde_json::Value) -> crate::ScannerConfig {
        let mut config: crate::ScannerConfig = serde_json::from_value(extra).unwrap();
        config.categories = vec![
            SecurityCategory::Injection,
            SecurityCategory::ToxicLanguage,
            SecurityCategory::HarmfulContent,
        ];
        config
    }

    fn builtin_cascade() -> serde_json::Value {
        serde_json::json!({"modules": {
            "injection": {"l1_model": {"builtin": "instruction_injection"}},
            "toxic_language": {"l1_model": {"builtin": "toxic_language"}},
            "harmful_content": {"l1_model": {"builtin": "harmful_content"}},
        }})
    }

    fn l1_model(
        config: &crate::ScannerConfig,
        module: SecurityCategory,
    ) -> crate::detectors::text::L1ModelConfig {
        let cascade = config.gates.cascade.as_ref().unwrap().config();
        cascade.modules[&module].l1_model.clone().unwrap()
    }

    fn cut(detect: f64, clear: f64) -> crate::detectors::text::LanguageCuts {
        crate::detectors::text::LanguageCuts {
            detect_threshold: Some(detect),
            clear_threshold: Some(clear),
        }
    }

    #[test]
    fn built_in_l1_models_in_front_of_their_l3_take_the_shipped_operating_point() {
        let mut config = scanner_config(serde_json::json!({
            "cascade": builtin_cascade(), "wolf": {}, "tiger_guard": {},
        }));
        apply_operating_point(&mut config).unwrap();
        assert_eq!(
            config.wolf.as_ref().unwrap().threshold,
            Some(WOLF_THRESHOLD)
        );
        assert_eq!(
            config.tiger_guard.as_ref().unwrap().threshold,
            Some(TIGER_GUARD_THRESHOLD)
        );
        for joint in WOLF_CUTS.iter().chain(&TIGER_GUARD_CUTS) {
            let model = l1_model(&config, joint.module);
            assert_eq!(
                (model.detect_threshold, model.clear_threshold),
                (None, None)
            );
            for &(language, detect, clear) in joint.languages {
                assert_eq!(model.languages[language], cut(detect, clear), "{language}");
            }
            // Other languages keep the model's own cuts.
            assert!(!model.languages.contains_key("fr"));
        }
    }

    #[test]
    fn explicit_cuts_and_thresholds_win_over_the_operating_point() {
        let mut cascade = builtin_cascade();
        cascade["modules"]["injection"]["l1_model"]["languages"] =
            serde_json::json!({"de": {"detect_threshold": 1.0, "clear_threshold": 0.0}});
        // Above the built-in model's clear cut in every language, so the module-wide cut is valid.
        cascade["modules"]["toxic_language"]["l1_model"]["detect_threshold"] = 12.0.into();
        let mut config = scanner_config(serde_json::json!({
            "cascade": cascade, "wolf": {"threshold": 0.7}, "tiger_guard": {"threshold": 0.6},
        }));
        apply_operating_point(&mut config).unwrap();
        assert_eq!(config.wolf.as_ref().unwrap().threshold, Some(0.7));
        assert_eq!(config.tiger_guard.as_ref().unwrap().threshold, Some(0.6));
        let injection = l1_model(&config, SecurityCategory::Injection);
        assert_eq!(injection.languages["de"], cut(1.0, 0.0));
        let (_, detect, clear) = WOLF_CUTS[0].languages[1];
        assert_eq!(injection.languages["en"], cut(detect, clear));
        let toxic = l1_model(&config, SecurityCategory::ToxicLanguage);
        assert!(
            toxic.languages.is_empty(),
            "module-wide cuts set: untouched"
        );
        let harmful = l1_model(&config, SecurityCategory::HarmfulContent);
        assert_eq!(harmful.languages.len(), 2);
    }

    #[test]
    fn without_its_l3_model_an_l1_model_keeps_its_own_cuts() {
        // Wolf off, Tiger Guard on: only the Tiger Guard classes move.
        let mut config = scanner_config(serde_json::json!({
            "cascade": builtin_cascade(), "tiger_guard": {},
        }));
        apply_operating_point(&mut config).unwrap();
        assert!(l1_model(&config, SecurityCategory::Injection)
            .languages
            .is_empty());
        assert_eq!(
            l1_model(&config, SecurityCategory::ToxicLanguage)
                .languages
                .len(),
            2
        );
        // L3 not allowed: nothing moves, Wolf keeps its published threshold.
        for extra in [
            serde_json::json!({"max_level": "l1"}),
            serde_json::json!({"l3": false}),
        ] {
            let mut keys = serde_json::json!({
                "cascade": builtin_cascade(), "wolf": {}, "tiger_guard": {},
            });
            keys.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let mut config = scanner_config(keys);
            let before = config.gates.cascade.as_ref().unwrap().config().clone();
            apply_operating_point(&mut config).unwrap();
            assert_eq!(config.gates.cascade.as_ref().unwrap().config(), &before);
            assert_eq!(config.wolf.as_ref().unwrap().threshold, None);
            assert_eq!(config.tiger_guard.as_ref().unwrap().threshold, None);
        }
        // A model that is not the built-in one keeps its cuts, and Wolf its
        // threshold.
        let mut config = scanner_config(serde_json::json!({
            "cascade": {"modules": {"jailbreak": {"l1_model": {"builtin": "jailbreak"}}}},
            "wolf": {},
        }));
        apply_operating_point(&mut config).unwrap();
        assert_eq!(config.wolf.as_ref().unwrap().threshold, None);
    }

    #[test]
    fn the_shipped_operating_point_is_the_calibrated_cascade_config() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../research/l1-threat/scoreboard/cascade-config.json"
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let scanner = &doc["scanner"];
        assert_eq!(scanner["wolf"]["threshold"], WOLF_THRESHOLD);
        assert_eq!(scanner["tiger_guard"]["threshold"], TIGER_GUARD_THRESHOLD);
        for joint in WOLF_CUTS.iter().chain(&TIGER_GUARD_CUTS) {
            let model = &scanner["cascade"]["modules"][joint.module.as_str()]["l1_model"];
            assert_eq!(model["builtin"], joint.builtin);
            for &(language, detect, clear) in joint.languages {
                let cuts = &model["languages"][language];
                assert_eq!(cuts["detect_threshold"], detect, "{language}");
                assert_eq!(cuts["clear_threshold"], clear, "{language}");
            }
        }
    }
}
