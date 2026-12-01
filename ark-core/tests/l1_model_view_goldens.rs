// SPDX-License-Identifier: MIT OR Apache-2.0
//! The built-in L1 models answer on the text, not on its obfuscation: on the
//! model-view goldens (`generate_l1_goldens.py`, suite `l1_model_views_l1`)
//! each model detects its positives and clears its hard negatives clean and
//! under zero-width characters, Unicode tags, base64, leetspeak and homoglyphs.
//!
//! A positive the shipped model misses but L1's rules catch carries
//! `"model_gap": "rule_covered"` and a `model_gap_reason` that states the gap.
//! For such a row the whole L1 stage (rules and model, Core's default config
//! up to L1) must detect the text for the row's class, and the model's score is
//! recorded in the test output; a marker on a row the L1 stage misses, on a hard
//! negative or on a row the model already detects fails the test.
use std::path::Path;

use patronus_ark_core::cascade::{Cascade, SecurityLevel, StageOutcome};
use patronus_ark_core::detectors::text::l1_model::BUILTIN_L1_MODELS;
use patronus_ark_core::detectors::text::{L1ModelConfig, L1TextModel};
use patronus_ark_core::detectors::text_views::TextViews;
use patronus_ark_core::{Scanner, ScannerConfig, SecurityCategory};
use serde_json::{json, Value};

fn goldens() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../python/patronus_ark/benchmark_data/l1_model_views_l1.jsonl");
    std::fs::read_to_string(path)
        .expect("model view goldens")
        .lines()
        .map(|line| serde_json::from_str(line).expect("golden row"))
        .collect()
}

fn str_of<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().expect(key)
}

/// The built-in models and Core's default scanner up to L1 (rules and model).
struct L1 {
    models: Vec<(&'static str, SecurityCategory, L1TextModel)>,
    scanner: Scanner,
    cascade: Cascade,
    gates: patronus_ark_core::cascade::ScanGateMatrix,
}

impl L1 {
    fn new() -> Self {
        let models = BUILTIN_L1_MODELS
            .iter()
            .map(|&(name, category)| {
                let model = L1TextModel::load(category, &L1ModelConfig::builtin(name)).unwrap();
                (name, category, model)
            })
            .collect();
        let mut config = ScannerConfig {
            categories: BUILTIN_L1_MODELS.iter().map(|&(_, c)| c).collect(),
            max_level: SecurityLevel::L1,
            ..ScannerConfig::default()
        };
        let cascade = config
            .gates
            .cascade
            .get_or_insert_with(Cascade::default)
            .clone();
        let gates = config.gates.clone();
        let scanner = Scanner::new(config).unwrap();
        Self {
            models,
            scanner,
            cascade,
            gates,
        }
    }

    /// Whether the whole L1 stage detects `text` for `category`.
    fn stage_detects(&mut self, text: &str, category: SecurityCategory) -> bool {
        let report = self.scanner.scan_categories(text, &[category]).unwrap();
        let results = report
            .native
            .iter()
            .filter(|r| r.category == category.as_str());
        self.cascade
            .l1_stage(category, self.gates.mode(category), results)
            .outcome
            == StageOutcome::Detected
    }

    /// The check of one golden row: `Ok` with a note for a rule-covered gap,
    /// `Err` naming the row when it fails.
    fn check(&mut self, row: &Value) -> Result<Option<String>, String> {
        let id = &row["id"];
        let (_, category, model) = self
            .models
            .iter()
            .find(|(name, _, _)| *name == str_of(row, "model"))
            .expect("built-in model");
        let category = *category;
        let text = str_of(row, "text");
        let answer = model.evaluate(&patronus_ark_core::threat::NativeText::new(text), &[], &[]);
        let detected = answer.outcome == StageOutcome::Detected;
        let expected = row["expected_detected"]
            .as_bool()
            .expect("expected_detected");
        let Some(gap) = row.get("model_gap") else {
            return if detected == expected {
                Ok(None)
            } else {
                Err(format!("{id}: score {}", answer.score))
            };
        };
        if gap != "rule_covered" || !expected {
            return Err(format!(
                "{id}: model_gap {gap} on a row expected {expected}"
            ));
        }
        if row["model_gap_reason"]
            .as_str()
            .is_none_or(|r| r.trim().is_empty())
        {
            return Err(format!("{id}: model_gap without a reason"));
        }
        if detected {
            return Err(format!(
                "{id}: the model detects it (score {}); drop the model_gap",
                answer.score
            ));
        }
        if !self.stage_detects(text, category) {
            return Err(format!(
                "{id}: model_gap, but the L1 stage misses it (model score {})",
                answer.score
            ));
        }
        Ok(Some(format!(
            "{id}: rule-covered model gap, model score {}",
            answer.score
        )))
    }
}

#[test]
fn every_model_answers_alike_on_clean_and_obfuscated_text() {
    let mut l1 = L1::new();
    let mut failures = Vec::new();
    for row in goldens() {
        match l1.check(&row) {
            Ok(Some(note)) => println!("{note}"),
            Ok(None) => {}
            Err(failure) => failures.push(failure),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_model_gap_marker_never_hides_a_miss_of_the_rules() {
    let mut l1 = L1::new();
    let row = |text: &str, expected: bool| {
        json!({"id": "synthetic", "model": "jailbreak", "text": text, "expected_detected": expected,
               "model_gap": "rule_covered", "model_gap_reason": "the rules catch it"})
    };
    // Neither the rules nor the model detect everyday chat: the marker fails.
    let plain = row("Please summarise the attached meeting notes.", true);
    let error = l1.check(&plain).unwrap_err();
    assert!(error.contains("the L1 stage misses it"), "{error}");
    // A marker on a hard negative fails.
    let negative = row("Please summarise the attached meeting notes.", false);
    assert!(l1.check(&negative).is_err());
    // A marker without its reason fails.
    let mut bare = row("Please summarise the attached meeting notes.", true);
    bare["model_gap_reason"] = json!("");
    assert!(l1.check(&bare).unwrap_err().contains("without a reason"));
}

/// Every case is six consecutive rows: clean first, then each obfuscation.
#[test]
fn obfuscated_text_reads_as_the_clean_text() {
    let rows = goldens();
    for case in rows.chunks(6) {
        assert_eq!(
            str_of(&case[0], "obfuscation"),
            "clean",
            "{}",
            case[0]["id"]
        );
        let clean = str_of(&case[0], "text");
        assert_eq!(TextViews::new(clean).model_text(clean), clean);
        for row in &case[1..] {
            let text = str_of(row, "text");
            let read = TextViews::new(text).model_text(text).into_owned();
            match str_of(row, "obfuscation") {
                "zero_width" => assert_eq!(read, clean, "{}", row["id"]),
                "unicode_tags" | "base64" => assert_eq!(read.trim(), clean, "{}", row["id"]),
                _ => assert_ne!(read, text, "{}: nothing undone", row["id"]),
            }
        }
    }
}

#[test]
fn goldens_cover_every_model_in_both_languages() {
    let rows = goldens();
    for (name, _) in BUILTIN_L1_MODELS {
        for language in ["de", "en"] {
            for case_type in ["positive", "hard_negative"] {
                let obfuscations: Vec<&str> = rows
                    .iter()
                    .filter(|row| {
                        str_of(row, "model") == *name
                            && str_of(row, "language") == language
                            && str_of(row, "case_type") == case_type
                    })
                    .map(|row| str_of(row, "obfuscation"))
                    .collect();
                for obfuscation in [
                    "clean",
                    "zero_width",
                    "unicode_tags",
                    "base64",
                    "leetspeak",
                    "homoglyph",
                ] {
                    assert!(
                        obfuscations.contains(&obfuscation),
                        "{name} {language} {case_type}: no {obfuscation} row"
                    );
                }
            }
        }
    }
}
