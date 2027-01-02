// SPDX-License-Identifier: MIT OR Apache-2.0
pub(crate) mod alphabet;
pub mod anchor_gate;
mod anchor_syntax;
mod anchors;
pub mod context;
pub mod context_lexica;
pub mod dlp;
pub mod evidence;
pub mod facts_common;
pub mod injection;
pub mod lexical_anchors;
pub mod mcp;
pub mod obfuscation;
pub mod orca;
pub mod pii;
mod pooled_regex;
#[cfg(test)]
mod rule_derivation;
mod rule_regex;
pub mod rule_scorer;
mod rule_syntax;
pub mod score;
pub mod shell;
pub mod structure;
pub mod text;
pub mod text_views;
pub mod threat;
pub mod tool;
pub mod validators;
pub mod word_boundary;

use regex::Regex;
use std::{collections::HashMap, ops::Range};

use crate::{EvaluationResult, EvidenceSpan};

pub type NativeMatchValidator = fn(&str) -> bool;

/// A value that the document structure binds to a rule (K04).
pub struct StructuredValue {
    /// Byte range of the key that names the value.
    pub key: Range<usize>,
    pub value: Range<usize>,
    /// `json`, `kv`, `xml`, `csv` or `table`.
    pub carrier: &'static str,
}

/// Score of an accepted match in a scored mode, with the context that explains it.
pub struct MatchScore {
    pub score: f64,
    /// Added to the `matched_rules` entry as `context`.
    pub context: Option<serde_json::Value>,
}

pub struct NativeDetection {
    pub result: EvaluationResult,
    pub evidence_spans: Vec<EvidenceSpan>,
    pub details: HashMap<String, serde_json::Value>,
    /// The candidates of an `ark.injection.*` producer, handed typed to the
    /// injection L1 scorer ([`crate::injection_l1::category_results`]), which
    /// alone turns the merged ones into output; empty for other producers.
    pub l1_candidates: Vec<injection::candidate::L1Candidate>,
}

impl NativeDetection {
    /// Drops the evidence spans that `mode`'s floor refuses
    /// ([`ScoreMode::admits`](crate::native::ScoreMode::admits)).
    pub(crate) fn retain_admitted(&mut self, mode: crate::native::ScoreMode) {
        self.evidence_spans.retain(|span| mode.admits(span.score));
    }

    /// [`Self::l1_candidates`] as the scorer would serialise them.
    #[cfg(test)]
    pub(crate) fn l1_candidates_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.l1_candidates).expect("L1 candidates serialise")
    }
}

/// Shared contract of the native (L1) detectors: a prepared text in, one
/// detection out. Implementors write `detect_prepared`; the rest follows.
pub trait NativeDetector: Sync {
    fn detect_prepared(&self, prepared: &crate::threat::NativeText<'_>) -> NativeDetection;

    fn detect(&self, text: &str) -> NativeDetection {
        self.detect_prepared(&crate::threat::NativeText::new(text))
    }

    fn evaluate(&self, text: &str) -> EvaluationResult {
        self.detect(text).result
    }

    fn evaluate_batch(&self, texts: &[String]) -> Vec<EvaluationResult> {
        use rayon::prelude::*;
        texts.par_iter().map(|text| self.evaluate(text)).collect()
    }
}

/// Texts from this size on search their rules in parallel (H06): below it the
/// fork-join costs more than the scans it spreads.
pub const PARALLEL_RULES_MIN_BYTES: usize = 32 * 1024;

/// The accepted matches of one rule, in match order: per match its
/// `matched_rules` entry and evidence span.
pub type RuleFindings = Vec<(serde_json::Value, EvidenceSpan)>;

/// Shared detection contract for native regex scanners that return exact evidence.
///
/// Rules are addressed by index; [`Self::rule_ids`] fixes their number and
/// order. A pipeline may compile a rule's automata on first use, so that
/// rules its gates keep off cost no memory.
pub trait NativeRegexDetector: Sync {
    /// The regex of rule `index`.
    fn regex(&self, index: usize) -> &Regex;
    fn anchor_gates(&self) -> &[anchor_gate::AnchorGate] {
        &[]
    }
    /// A regex that every text with a match of rule `index` matches.
    fn prefilter(&self, _index: usize) -> Option<&Regex> {
        None
    }
    /// One prefilter pass over `text` for all rules (K07): which rules may
    /// match, and where rules searched near their keywords look.
    fn rule_scan(&self, _text: &str) -> Option<dlp::prefilter::RuleScan> {
        None
    }
    /// The matches of rule `index`; by default `regex.captures_iter(text)`.
    fn rule_captures<'t>(
        &self,
        _index: usize,
        regex: &Regex,
        text: &'t str,
        _scan: Option<&dlp::prefilter::RuleScan>,
    ) -> Vec<regex::Captures<'t>> {
        regex.captures_iter(text).collect()
    }
    fn entity_groups(&self) -> &[&'static str];
    fn rule_ids(&self) -> &[&'static str] {
        self.entity_groups()
    }
    fn validators(&self) -> &[Option<NativeMatchValidator>];
    /// The capture group of rule `index` that holds its value; `None` is the
    /// whole match.
    fn capture_group(&self, _index: usize) -> Option<usize> {
        None
    }
    /// Capture group that holds the value of a match of rule `index`; `None`
    /// is the whole match. By default the rule's [`Self::capture_group`].
    fn value_group(&self, index: usize, _captures: &regex::Captures<'_>) -> Option<usize> {
        self.capture_group(index)
    }
    fn preserve_cross_label_overlaps(&self) -> bool {
        false
    }
    fn details(&self, _text: &str) -> HashMap<String, serde_json::Value> {
        HashMap::new()
    }
    fn finalize_spans(
        &self,
        _prepared: &crate::threat::NativeText<'_>,
        _spans: &mut Vec<EvidenceSpan>,
    ) {
    }

    /// Resolve overlaps between accepted matches. `candidates[i]` is the
    /// evidence of rule index `candidates[i].0` and of `matched_rules[i]`, in
    /// rule order. The default keeps, per label (or across labels unless
    /// [`Self::preserve_cross_label_overlaps`]), the first match of a range.
    fn resolve_overlaps(
        &self,
        _text: &str,
        candidates: Vec<(usize, EvidenceSpan)>,
        _matched_rules: &mut [serde_json::Value],
    ) -> Vec<EvidenceSpan> {
        first_match_per_range(
            candidates.into_iter().map(|(_, span)| span),
            self.preserve_cross_label_overlaps(),
        )
    }

    /// Rule metadata added to the `matched_rules` entry of a match of rule
    /// `index` with value `value`.
    fn match_details(
        &self,
        _index: usize,
        _value: &str,
    ) -> serde_json::Map<String, serde_json::Value> {
        serde_json::Map::new()
    }

    /// Reject contextually ambiguous matches before emitting evidence or rule details.
    fn allows_match(
        &self,
        _index: usize,
        _prepared: &crate::threat::NativeText<'_>,
        _captures: &regex::Captures<'_>,
    ) -> bool {
        true
    }

    /// Value regex of rule `index`, `(?P<value>…)\z`, for the values that the
    /// document structure binds to the rule (K04). `None` for a rule without
    /// structural values.
    fn structured_regex(&self, _index: usize) -> Option<&Regex> {
        None
    }

    /// The structural fields bound to rule `index`. A
    /// value counts only if the rule's value regex matches it in full; the validator
    /// and [`Self::allows_match`] decide as for a regex match.
    fn structured_values(
        &self,
        _index: usize,
        _prepared: &crate::threat::NativeText<'_>,
    ) -> Vec<StructuredValue> {
        Vec::new()
    }

    fn detect(&self, text: &str) -> NativeDetection {
        self.detect_with_rule_filter(text, |_| true)
    }

    fn detect_with_rule_filter<F>(&self, text: &str, allows_rule: F) -> NativeDetection
    where
        F: Fn(&str) -> bool,
    {
        self.detect_with_options(text, allows_rule, false)
    }

    fn detect_with_options<F>(&self, text: &str, allows_rule: F, explain: bool) -> NativeDetection
    where
        F: Fn(&str) -> bool,
    {
        self.detect_prepared_with_options(
            &crate::threat::NativeText::new(text),
            allows_rule,
            explain,
        )
    }

    /// Score of an accepted match in a scored mode. Unscored detection keeps `1.0`.
    fn match_score(
        &self,
        _index: usize,
        _prepared: &crate::threat::NativeText<'_>,
        _captures: &regex::Captures<'_>,
    ) -> MatchScore {
        MatchScore {
            score: 1.0,
            context: None,
        }
    }

    fn detect_prepared_with_options<F>(
        &self,
        prepared: &crate::threat::NativeText<'_>,
        allows_rule: F,
        explain: bool,
    ) -> NativeDetection
    where
        F: Fn(&str) -> bool,
    {
        self.detect_prepared_scored(prepared, allows_rule, explain, None)
    }

    /// The regex matches of rule `index`: `None` for a rule gated without
    /// structural values; a gated rule with structural values has none.
    fn rule_matches<'t>(
        &self,
        prepared: &'t crate::threat::NativeText<'_>,
        scan: Option<&dlp::prefilter::RuleScan>,
        index: usize,
    ) -> Option<Vec<regex::Captures<'t>>> {
        let text = prepared.text();
        let gated = scan.is_some_and(|scan| !scan.is_active(index))
            || self
                .anchor_gates()
                .get(index)
                .is_some_and(|gate| !prepared.admits(gate))
            || self
                .prefilter(index)
                .is_some_and(|filter| !filter.is_match(text));
        // Structural values carry their key outside the regex, so the anchor
        // gate and prefilter of the regex do not apply to them.
        if gated && self.structured_regex(index).is_none() {
            return None;
        }
        Some(if gated {
            Vec::new()
        } else {
            self.rule_captures(index, self.regex(index), text, scan)
        })
    }

    /// The accepted matches of every rule in rule order, for the rules
    /// `allowed`. Rules are searched and their matches validated and scored
    /// independently, so with `parallel` they run on the rayon pool; the result
    /// is the same either way.
    fn rule_findings(
        &self,
        prepared: &crate::threat::NativeText<'_>,
        allowed: &[bool],
        min_score: Option<f64>,
        parallel: bool,
    ) -> Vec<RuleFindings> {
        let scan = self.rule_scan(prepared.text());
        let findings = |index: usize| {
            if !allowed[index] {
                return Vec::new();
            }
            self.rule_matches(prepared, scan.as_ref(), index)
                .map(|matches| self.accepted_matches(prepared, index, matches, min_score))
                .unwrap_or_default()
        };
        let rules = 0..self.rule_ids().len();
        if parallel {
            use rayon::prelude::*;
            rules.into_par_iter().map(findings).collect()
        } else {
            rules.map(findings).collect()
        }
    }

    /// Validates and scores the regex matches of rule `index` and the values
    /// that the document structure binds to it.
    fn accepted_matches(
        &self,
        prepared: &crate::threat::NativeText<'_>,
        index: usize,
        regex_matches: Vec<regex::Captures<'_>>,
        min_score: Option<f64>,
    ) -> RuleFindings {
        let text = prepared.text();
        let regex = self.regex(index);
        let mut accepted = Vec::new();
        let structured = self.structured_regex(index);
        let regex_values: Vec<_> = regex_matches
            .iter()
            .filter_map(|captures| captures.get(self.value_group(index, captures).unwrap_or(0)))
            .map(|matched| matched.range())
            .collect();
        // A key names its whole value, so structural values come first and keep
        // their span against a shorter regex match of the same rule. A value the
        // regex finds as well keeps the regex evidence (its field name).
        let structural_matches = structured.into_iter().flat_map(|value_regex| {
            self.structured_values(index, prepared)
                .into_iter()
                .filter(|structured| !regex_values.contains(&structured.value))
                .filter_map(move |structured| {
                    let value = structured.value.clone();
                    let captures = value_regex.captures_at(&text[..value.end], value.start)?;
                    (captures.get(0)?.start() == value.start)
                        .then_some((captures, Some(structured)))
                })
        });
        let candidates = structural_matches
            .collect::<Vec<_>>()
            .into_iter()
            .chain(regex_matches.into_iter().map(|captures| (captures, None)));
        for (captures, structured) in candidates {
            let value_group = self.value_group(index, &captures);
            let Some(matched) = captures.get(value_group.unwrap_or(0)) else {
                continue;
            };
            if matched.is_empty()
                || self.validators()[index].is_some_and(|validator| !validator(matched.as_str()))
                || !self.allows_match(index, prepared, &captures)
            {
                continue;
            }
            let (score, context) = match min_score {
                None => (1.0, None),
                Some(threshold) => {
                    let scored = self.match_score(index, prepared, &captures);
                    if scored.score < threshold {
                        continue;
                    }
                    (scored.score, scored.context)
                }
            };
            let evidence = match &structured {
                None => evidence::L1Match::from_captures(regex, &captures, value_group),
                Some(structured) => evidence::L1Match::at(
                    matched.range(),
                    vec![
                        evidence::L1Component::new("structure_key", structured.key.clone()),
                        evidence::L1Component::new("value", matched.range()),
                    ],
                ),
            };
            let mut rule = serde_json::json!({
                "rule_id": self.rule_ids()[index],
                "start_byte": matched.start(), "end_byte": matched.end(),
                "components": evidence.components,
            });
            if let Some(structured) = &structured {
                rule["structure"] = structured.carrier.into();
            }
            if min_score.is_some() {
                rule["score"] = serde_json::json!(score);
            }
            if let Some(context) = context {
                rule["context"] = context;
            }
            if let Some(rule) = rule.as_object_mut() {
                rule.extend(self.match_details(index, matched.as_str()));
            }
            accepted.push((
                rule,
                EvidenceSpan {
                    label: self.entity_groups()[index].to_string(),
                    text: matched.as_str().to_string(),
                    score,
                    start_byte: matched.start(),
                    end_byte: matched.end(),
                    start_char: 0,
                    end_char: 0,
                },
            ));
        }
        accepted
    }

    /// `min_score: None` is the unscored contract: every finding scores `1.0`.
    /// With `Some(threshold)`, findings carry `match_score`, matches below the
    /// threshold are dropped, and `matched_rules` entries record the score and
    /// its context.
    fn detect_prepared_scored<F>(
        &self,
        prepared: &crate::threat::NativeText<'_>,
        allows_rule: F,
        explain: bool,
        min_score: Option<f64>,
    ) -> NativeDetection
    where
        F: Fn(&str) -> bool,
    {
        let text = prepared.text();
        let mut details = if explain {
            self.details(text)
        } else {
            HashMap::new()
        };
        let mut matched_rules = Vec::new();
        let mut class_name = None;
        let mut evidence_spans = Vec::new();
        let allowed: Vec<bool> = self.rule_ids().iter().map(|id| allows_rule(id)).collect();
        let findings = self.rule_findings(
            prepared,
            &allowed,
            min_score,
            text.len() >= PARALLEL_RULES_MIN_BYTES,
        );
        for (index, findings) in findings.into_iter().enumerate() {
            for (rule, span) in findings {
                class_name.get_or_insert(self.entity_groups()[index]);
                matched_rules.push(rule);
                evidence_spans.push((index, span));
            }
        }

        let mut non_overlapping_spans = if evidence_spans.is_empty() {
            Vec::new()
        } else {
            self.resolve_overlaps(text, evidence_spans, &mut matched_rules)
        };
        if !matched_rules.is_empty() {
            details.insert(
                "matched_rules".into(),
                serde_json::Value::Array(matched_rules),
            );
        }
        let Some(class_name) = class_name else {
            return NativeDetection {
                l1_candidates: Vec::new(),
                result: safe_result(),
                evidence_spans: Vec::new(),
                details,
            };
        };
        self.finalize_spans(prepared, &mut non_overlapping_spans);
        non_overlapping_spans.sort_by_key(|span| (span.start_byte, span.end_byte));
        if non_overlapping_spans.is_empty() {
            return NativeDetection {
                l1_candidates: Vec::new(),
                result: safe_result(),
                evidence_spans: Vec::new(),
                details,
            };
        }
        let final_class_name = if non_overlapping_spans
            .iter()
            .any(|span| span.label == class_name)
        {
            class_name.to_string()
        } else {
            non_overlapping_spans[0].label.clone()
        };
        populate_char_offsets(text, &mut non_overlapping_spans);
        // Unscored findings all score 1.0, so this stays 1.0 without a mode.
        let confidence = non_overlapping_spans
            .iter()
            .map(|span| span.score)
            .fold(0.0, f64::max);
        NativeDetection {
            l1_candidates: Vec::new(),
            result: EvaluationResult {
                class_name: final_class_name,
                confidence,
                level: "L1".to_string(),
            },
            evidence_spans: non_overlapping_spans,
            details,
        }
    }
}

/// The first span of every range in input order: per label when
/// `per_label`, else across all labels.
pub fn first_match_per_range(
    spans: impl IntoIterator<Item = EvidenceSpan>,
    per_label: bool,
) -> Vec<EvidenceSpan> {
    let mut kept = Vec::new();
    let mut intervals = HashMap::<String, std::collections::BTreeMap<usize, usize>>::new();
    for span in spans {
        let group = if per_label {
            span.label.clone()
        } else {
            String::new()
        };
        let intervals = intervals.entry(group).or_default();
        let overlaps_existing = intervals
            .range(..span.end_byte)
            .next_back()
            .is_some_and(|(_, &end)| end > span.start_byte);
        if !overlaps_existing {
            intervals.insert(span.start_byte, span.end_byte);
            kept.push(span);
        }
    }
    kept
}

pub fn populate_char_offsets(text: &str, spans: &mut [EvidenceSpan]) {
    let ranges = spans
        .iter()
        .map(|span| (span.start_byte, span.end_byte))
        .collect::<Vec<_>>();
    for (span, (start, end)) in spans.iter_mut().zip(evidence::char_offsets(text, &ranges)) {
        span.start_char = start;
        span.end_char = end;
    }
}

pub fn safe_result() -> EvaluationResult {
    EvaluationResult {
        class_name: "safe".to_string(),
        confidence: 1.0,
        level: "L1".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDetector {
        regexes: Vec<Regex>,
        capture_group: Option<usize>,
        rule_ids: Vec<&'static str>,
    }

    impl TestDetector {
        fn new(pattern: &str, capture_group: Option<usize>) -> Self {
            Self {
                regexes: vec![Regex::new(pattern).unwrap()],
                capture_group,
                rule_ids: vec!["test.rule"],
            }
        }
    }

    impl NativeRegexDetector for TestDetector {
        fn regex(&self, index: usize) -> &Regex {
            &self.regexes[index]
        }

        fn entity_groups(&self) -> &[&'static str] {
            &["TEST_ID"]
        }

        fn rule_ids(&self) -> &[&'static str] {
            &self.rule_ids
        }

        fn validators(&self) -> &[Option<NativeMatchValidator>] {
            &[None]
        }

        fn capture_group(&self, _index: usize) -> Option<usize> {
            self.capture_group
        }
    }

    #[test]
    fn default_detector_emits_the_complete_match() {
        let detector = TestDetector::new(r"Kundennummer:\s*[[:alnum:]-]+", None);
        let detection = detector.detect("Vor Kundennummer: ABC-42 nach");

        assert_eq!(detection.evidence_spans.len(), 1);
        assert_eq!(detection.evidence_spans[0].text, "Kundennummer: ABC-42");
    }

    #[test]
    fn capture_detector_emits_only_value_with_utf8_offsets() {
        let detector = TestDetector::new(r"Kundennummer:\s*(\S+)", Some(1));
        let text = "Grüße – Kundennummer: ÄBC-42 danach";
        let detection = detector.detect(text);
        let value = text.find("ÄBC-42").unwrap();
        let span = &detection.evidence_spans[0];

        assert_eq!(span.text, "ÄBC-42");
        assert_eq!(
            (span.start_byte, span.end_byte),
            (value, value + "ÄBC-42".len())
        );
        assert_eq!(span.start_char, text[..value].chars().count());
        assert_eq!(
            span.end_char,
            text[..value + "ÄBC-42".len()].chars().count()
        );
    }

    #[test]
    fn opted_in_detector_preserves_overlaps_between_different_labels() {
        struct OverlapDetector {
            regexes: Vec<Regex>,
        }

        impl NativeRegexDetector for OverlapDetector {
            fn regex(&self, index: usize) -> &Regex {
                &self.regexes[index]
            }

            fn entity_groups(&self) -> &[&'static str] {
                &["SOURCE_CODE", "CREDENTIAL"]
            }

            fn validators(&self) -> &[Option<NativeMatchValidator>] {
                &[None, None]
            }

            fn preserve_cross_label_overlaps(&self) -> bool {
                true
            }
        }

        let patterns = [r"(?s)```.*?```", r"sk-test-[A-Za-z0-9]+"];
        let detector = OverlapDetector {
            regexes: patterns
                .iter()
                .map(|pattern| Regex::new(pattern).unwrap())
                .collect(),
        };
        let detection = detector.detect("```python\ntoken = \"sk-test-abc123\"\n```");

        assert_eq!(detection.evidence_spans.len(), 2);
        assert_eq!(detection.evidence_spans[0].label, "SOURCE_CODE");
        assert_eq!(detection.evidence_spans[1].label, "CREDENTIAL");
    }

    #[test]
    fn rule_filter_skips_only_the_disabled_pattern() {
        let detector = TestDetector::new(r"Kundennummer:\s*(\S+)", Some(1));

        let detection = detector
            .detect_with_rule_filter("Kundennummer: ABC-42", |rule_id| rule_id != "test.rule");

        assert_eq!(detection.result.class_name, "safe");
        assert!(detection.evidence_spans.is_empty());
    }
}
