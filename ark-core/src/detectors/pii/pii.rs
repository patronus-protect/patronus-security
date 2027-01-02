// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::{
    detectors::{
        MatchScore, NativeDetection, NativeMatchValidator, NativeRegexDetector, StructuredValue,
    },
    EvaluationResult,
};

use super::context_anchors::PII_ANCHOR_PATTERNS;
use super::word_shape::{WordShape, WordShapes};
use super::{
    at, au, be, ca, ch, common, context, crypto, de, device, driver_license, es, fin, fr,
    identifiers, ie, india, intl, it, kr, licence_plate, nl, nordic, overlap, pl, pt, sg, tr, uk,
    us, validators, vat, za,
};
use crate::detectors::anchor_gate::AnchorGate;
use crate::detectors::anchors;
use crate::detectors::context::Evidence;
use crate::detectors::dlp::prefilter::{required_value_run, RuleScan, ValueClass, ValueRun};
use crate::detectors::obfuscation::{Deobfuscated, Level};
use crate::detectors::pooled_regex::PooledRegex;
use crate::detectors::score::{self, Category, ScoredPattern, ValidatorStrength};
use crate::detectors::word_boundary::{self, without_unicode_word_boundaries, BoundarySearch};
use crate::native::ScoreMode;
use crate::EvidenceSpan;
use regex::Regex;
use std::ops::Range;
use std::sync::OnceLock;

/// The payment-card rule, which also couples CVVs and expiry dates to a card.
const CARD_RULE: &str = "pii_credit_card";

/// A single PII heuristic pattern.
pub struct PiiPattern {
    /// Stable public rule id used by `ScanGateMatrix::rules`.
    pub name: &'static str,
    /// Regex pattern string.
    pub pattern: &'static str,
    /// Entity group label used in `NerResult` and `PlaceholderEncoder`.
    pub entity_group: &'static str,
    /// Optional validator called after a regex match to reduce false positives.
    pub validator: Option<fn(&str) -> bool>,
    /// What `validator` proves: checksum, format only, or nothing (no validator).
    pub strength: ValidatorStrength,
    /// Score-model points (1–100) for the regex form alone; see [`score`].
    pub base_score: u8,
    /// For anchor-bound patterns, emit only the named `value` capture.
    pub captured_value: bool,
    /// Emit only when the context engine finds a support term of the label near
    /// the value and no nearer counter-context term, in every mode (K03).
    pub requires_context: bool,
    /// Emit only in the scored modes `balanced` and `recall`; `strict` never runs
    /// the rule (K05). Reserved for unbound checksum rules: the bare form of a
    /// value that strict reports only after its field name. Five format rules
    /// are here because their issuing rules stand in for a check digit: the
    /// grouped US SSN (B-SSN: separators and SSA ranges), the UK NINO (issued
    /// prefixes and suffixes, one letter case), the UK driving licence
    /// (surname, birth date and initials, B-UK), the slashed German
    /// Steuernummer (the groups of the Länder, Q-DE) and the German commercial
    /// register number (the `HRA`/`HRB` prefix, B-DEFMT). The regional phone rule
    /// (F01) is here so that `strict` stays unchanged; its numbering plan and a
    /// phone term stand in for a check digit.
    pub scored_only: bool,
}

impl ScoredPattern for PiiPattern {
    fn base_score(&self) -> u8 {
        self.base_score
    }

    fn strength(&self) -> ValidatorStrength {
        self.strength
    }

    fn binds_field(&self) -> bool {
        self.captured_value
    }
}

/// All PII rules in evaluation order. The rules live in regional modules; the
/// order stays here because it is behaviour: the first match sets `class_name`
/// and an earlier rule keeps its span against later same-label overlaps.
pub static PII_PATTERNS: &[PiiPattern] = &[
    common::EMAIL,
    common::IPV4,
    common::IPV6_FULL,
    common::IPV6_COMPRESSED,
    common::IPV6_LOOPBACK,
    common::PHONE_INTERNATIONAL,
    de::PHONE,
    de::PHONE_NATIONAL_CONTEXT,
    de::PHONE_NATIONAL_PROXIMITY,
    us::PHONE,
    common::PHONE_REGIONAL,
    common::MAC_ADDRESS,
    intl::IBAN_DE,
    intl::IBAN_GENERIC,
    intl::CREDIT_CARD,
    intl::CREDIT_CARD_CVV,
    intl::CREDIT_CARD_EXPIRY,
    intl::SWIFT_BIC_CONTEXT,
    identifiers::EMPLOYEE_ID,
    identifiers::EMPLOYEE_ID_OCR_FIELD,
    identifiers::EMPLOYEE_ID_PREFIXED,
    identifiers::CUSTOMER_ID,
    identifiers::PATIENT_ID,
    identifiers::STUDENT_ID,
    identifiers::APPLICANT_ID,
    identifiers::USERNAME,
    identifiers::DATE_OF_BIRTH,
    identifiers::DATE_OF_BIRTH_WRITTEN_DAY_FIRST,
    identifiers::DATE_OF_BIRTH_WRITTEN_MONTH_FIRST,
    identifiers::FINANCIAL_ACCOUNT_NUMBER,
    de::STEUER_ID,
    de::STEUER_ID_CONTEXT_FREE,
    de::STEUERNUMMER,
    de::RENTENVERSICHERUNG,
    de::HEALTH_INSURANCE_NUMBER,
    de::PHYSICIAN_NUMBER_LANR,
    de::PASSPORT_NUMBER,
    de::IDENTITY_CARD_NUMBER,
    driver_license::DE,
    driver_license::US,
    driver_license::IT,
    driver_license::UK,
    driver_license::UK_CONTEXT_FREE,
    licence_plate::DE,
    licence_plate::UK,
    licence_plate::UK_CONTEXT_FREE,
    licence_plate::NG,
    licence_plate::UK_PREFIX,
    licence_plate::UK_SUFFIX,
    licence_plate::IN,
    us::SSN,
    us::SSN_PROXIMITY,
    us::SSN_CONTEXT_FREE,
    uk::NINO,
    uk::NINO_CONTEXT_FREE,
    uk::NHS_NUMBER,
    uk::PASSPORT_NUMBER,
    intl::PASSPORT_NUMBER_TWO_LETTERS,
    intl::PASSPORT_NUMBER_FIELD,
    intl::PASSPORT_NUMBER_US,
    intl::PASSPORT_NUMBER_AT_CH,
    intl::IDENTITY_CARD_NUMBER_AT_CH,
    intl::IDENTITY_CARD_NUMBER_IT,
    intl::PASSPORT_NUMBER_ES,
    vat::VAT_ID_DE,
    vat::VAT_ID_AT,
    vat::VAT_ID_CH,
    vat::VAT_ID_FR,
    vat::VAT_ID_NL,
    vat::VAT_ID_BE,
    vat::VAT_ID_IT,
    vat::VAT_ID_IT_PROXIMITY,
    vat::VAT_ID_ES,
    vat::VAT_ID_ES_PROXIMITY,
    vat::VAT_ID_LU,
    vat::VAT_ID_LV,
    vat::VAT_ID_MT,
    vat::VAT_ID_PL,
    vat::VAT_ID_PL_PROXIMITY,
    vat::VAT_ID_PT,
    vat::VAT_ID_RO,
    vat::VAT_ID_SE,
    vat::VAT_ID_SI,
    vat::VAT_ID_SK,
    vat::VAT_ID_NO,
    vat::VAT_ID_GB,
    de::PASSPORT_NUMBER_CONTEXT_FREE,
    de::PASSPORT_NUMBER_LEGACY,
    de::IDENTITY_CARD_NUMBER_CONTEXT_FREE,
    de::IDENTITY_CARD_NUMBER_LEGACY,
    vat::VAT_ID_BG,
    vat::VAT_ID_CY,
    vat::VAT_ID_CZ,
    vat::VAT_ID_DK,
    vat::VAT_ID_EE,
    vat::VAT_ID_EL,
    vat::VAT_ID_FI,
    vat::VAT_ID_HR,
    vat::VAT_ID_HU,
    vat::VAT_ID_IE,
    vat::VAT_ID_LT,
    au::ABN,
    au::ABN_CONTEXT_FREE,
    au::ACN,
    au::TFN,
    au::MEDICARE,
    au::MEDICARE_CONTEXT_FREE,
    sg::NRIC_FIN,
    sg::NRIC_FIN_CONTEXT_FREE,
    sg::UEN,
    sg::UEN_CONTEXT_FREE,
    de::RENTENVERSICHERUNG_CONTEXT_FREE,
    de::HEALTH_INSURANCE_NUMBER_CONTEXT_FREE,
    de::PHYSICIAN_NUMBER_LANR_PROXIMITY,
    de::FACILITY_NUMBER_BSNR,
    nordic::PERSONNUMMER,
    nordic::PERSONNUMMER_CONTEXT_FREE,
    nordic::CPR,
    nordic::CPR_CONTEXT_FREE,
    nordic::FODSELSNUMMER,
    nordic::FODSELSNUMMER_CONTEXT_FREE,
    nordic::HETU,
    nordic::HETU_CONTEXT_FREE,
    de::STEUERNUMMER_CONTEXT_FREE,
    us::ABA_ROUTING_NUMBER,
    us::ABA_ROUTING_NUMBER_CONTEXT_FREE,
    uk::BBAN,
    fr::NIR,
    fr::NIR_CONTEXT_FREE,
    fr::SIREN,
    fr::SIRET,
    fr::SIRET_CONTEXT_FREE,
    nl::BSN,
    nl::BSN_CONTEXT_FREE,
    be::NATIONAL_NUMBER,
    be::NATIONAL_NUMBER_CONTEXT_FREE,
    nordic::ORGANISATIONSNUMMER,
    nordic::ORGANISATIONSNUMMER_CONTEXT_FREE,
    ca::SIN,
    ca::SIN_CONTEXT_FREE,
    tr::NATIONAL_ID,
    za::ID_NUMBER,
    za::ID_NUMBER_CONTEXT_FREE,
    at::SOCIAL_SECURITY_NUMBER,
    at::SOCIAL_SECURITY_NUMBER_CONTEXT_FREE,
    ch::AHV_NUMBER,
    ch::AHV_NUMBER_CONTEXT_FREE,
    pt::NIF,
    ie::PPSN,
    kr::RESIDENT_REGISTRATION_NUMBER,
    kr::RESIDENT_REGISTRATION_NUMBER_CONTEXT_FREE,
    kr::FOREIGNER_REGISTRATION_NUMBER,
    kr::FOREIGNER_REGISTRATION_NUMBER_CONTEXT_FREE,
    kr::BUSINESS_REGISTRATION_NUMBER,
    kr::BUSINESS_REGISTRATION_NUMBER_CONTEXT_FREE,
    es::NIF,
    es::NIF_CONTEXT_FREE,
    es::NIE,
    es::NIE_CONTEXT_FREE,
    it::FISCAL_CODE,
    it::FISCAL_CODE_CONTEXT_FREE,
    pl::PESEL,
    pl::REGON,
    india::AADHAAR,
    india::AADHAAR_CONTEXT_FREE,
    india::GSTIN,
    india::GSTIN_CONTEXT_FREE,
    india::PAN,
    india::VOTER_ID,
    us::DEA_NUMBER,
    us::NPI,
    us::NPI_CONTEXT_FREE,
    de::COMMERCIAL_REGISTER,
    de::COMMERCIAL_REGISTER_CONTEXT_FREE,
    device::IMEI,
    device::MEID,
    device::ICCID,
    device::IMSI,
    fin::VIN,
    fin::VIN_FORMAT,
    fin::ISIN,
    fin::LEI,
    fin::PZN,
    crypto::BTC,
    crypto::LTC,
    crypto::ETH,
    crypto::ETH_UNCHECKED,
    // Opt-in bare forms (D-BARE) last: every default rule keeps its span against them.
    de::STEUER_ID_BARE,
    de::STEUERNUMMER_BARE,
    de::PHYSICIAN_NUMBER_LANR_BARE,
    de::FACILITY_NUMBER_BSNR_BARE,
    driver_license::DE_BARE,
    us::SSN_BARE,
    us::ABA_ROUTING_NUMBER_BARE,
    intl::PASSPORT_NUMBER_US_BARE,
    intl::PASSPORT_NUMBER_TWO_LETTERS_BARE,
    intl::PASSPORT_NUMBER_IN_BARE,
    ca::SIN_BARE,
    india::AADHAAR_BARE,
    us::NPI_BARE,
    pl::PESEL_BARE,
    au::ACN_BARE,
    kr::BUSINESS_REGISTRATION_NUMBER_BARE,
    india::PAN_BARE,
    india::VOTER_ID_BARE,
    licence_plate::NG_BARE,
    licence_plate::NG_LOWERCASE_BARE,
    licence_plate::UK_PREFIX_BARE,
    licence_plate::UK_SUFFIX_BARE,
    licence_plate::IN_BARE,
    // Opt-in compatibility forms (T38): values the default rules reject by decision.
    common::IPV4_LOCAL_COMPAT,
    common::IPV6_LOCAL_COMPAT,
    us::SSN_UNASSIGNED_COMPAT,
];

/// Whether `rule_id` is an opt-in bare form (D-BARE) or compatibility form
/// (`*_compat`, T38): off unless the `rules` gate enables it, see
/// [`crate::native::default_rule_enabled`]; enabled, both report a value that
/// stands alone as a word of prose.
pub fn is_bare_rule(rule_id: &str) -> bool {
    rule_id.starts_with("pii_") && (rule_id.ends_with("_bare") || rule_id.ends_with("_compat"))
}

pub struct PiiPipeline {
    /// Per rule, its automata, compiled on first use: a rule that the gates
    /// keep off costs no memory ([`Self::prepare`]).
    rules: Vec<OnceLock<CompiledRule>>,
    anchor_gates: Vec<AnchorGate>,
    /// Per rule without a lexical anchor or word boundary: a run of value
    /// characters that every match contains (H03).
    value_runs: Vec<Option<ValueRun>>,
    /// Per rule that matches one whole ASCII word run: its length and kinds (H06-4).
    word_shapes: Vec<Option<WordShape>>,
    rule_ids: Vec<&'static str>,
    entity_groups: Vec<&'static str>,
    validators: Vec<Option<NativeMatchValidator>>,
    anchor_regexes: Vec<BoundarySearch>,
}

/// The automata of one PII rule.
struct CompiledRule {
    regex: Regex,
    /// For a rule with a Unicode word boundary: the rule without it, the
    /// candidate search, and the rule's own regex for anchored probes (H03).
    relaxed: Option<(Regex, PooledRegex)>,
    /// The `value` group: field-bound rules capture their value after the
    /// field name, the IPv6 rules after what opens the address (B-IP).
    capture_group: Option<usize>,
    /// For a field-bound rule: its structural value and key regexes (K04).
    structured: Option<(Regex, Regex)>,
}

impl CompiledRule {
    fn new(pattern: &PiiPattern) -> Self {
        let regex = Regex::new(pattern.pattern).unwrap();
        let relaxed = without_unicode_word_boundaries(pattern.pattern).map(|relaxed| {
            (
                Regex::new(&relaxed).expect("a pattern without assertions stays valid"),
                PooledRegex::new(pattern.pattern),
            )
        });
        let capture_group = regex.capture_names().position(|name| name == Some("value"));
        debug_assert!(!pattern.captured_value || capture_group == Some(1));
        Self {
            regex,
            relaxed,
            capture_group,
            structured: pattern
                .captured_value
                .then(|| structured_regexes_of(pattern.pattern)),
        }
    }
}

impl Default for PiiPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl PiiPipeline {
    /// Sets up every rule; each rule's automata are compiled on first use
    /// ([`Self::prepare`]).
    pub fn new() -> Self {
        let anchor_gates: Vec<_> = PII_PATTERNS
            .iter()
            .map(|p| AnchorGate::regex(p.pattern, false))
            .collect();
        let value_runs = PII_PATTERNS
            .iter()
            .zip(&anchor_gates)
            .map(|(p, gate)| {
                (gate.is_unconditional() && without_unicode_word_boundaries(p.pattern).is_none())
                    .then(|| value_run(p.pattern))
                    .flatten()
            })
            .collect();
        PiiPipeline {
            rules: PII_PATTERNS.iter().map(|_| OnceLock::new()).collect(),
            anchor_gates,
            value_runs,
            word_shapes: PII_PATTERNS
                .iter()
                .map(|p| WordShape::of(p.pattern))
                .collect(),
            rule_ids: PII_PATTERNS.iter().map(|p| p.name).collect(),
            entity_groups: PII_PATTERNS.iter().map(|p| p.entity_group).collect(),
            validators: PII_PATTERNS.iter().map(|p| p.validator).collect(),
            anchor_regexes: PII_ANCHOR_PATTERNS
                .iter()
                .map(|anchor| BoundarySearch::new(anchor.pattern))
                .collect(),
        }
    }

    /// The automata of rule `index`, compiled on first use.
    fn rule(&self, index: usize) -> &CompiledRule {
        self.rules[index].get_or_init(|| CompiledRule::new(&PII_PATTERNS[index]))
    }

    /// Compiles the rules that a scan in `mode` runs under `allows_rule`, so
    /// that no scan under these gates compiles one; a rule other gates enable
    /// later is compiled on its first scan. `strict` never runs the
    /// scored-only rules. The card rule always runs: it couples CVVs and
    /// expiry dates to a card.
    pub fn prepare(&self, allows_rule: impl Fn(&str) -> bool + Sync, mode: ScoreMode) {
        use rayon::prelude::*;
        let strict = mode.min_score().is_none();
        PII_PATTERNS
            .par_iter()
            .enumerate()
            .filter(|(_, pattern)| {
                pattern.name == CARD_RULE
                    || (allows_rule(pattern.name) && !(strict && pattern.scored_only))
            })
            .for_each(|(index, _)| _ = self.rule(index));
    }

    /// Whether rule `index` is compiled; see [`Self::prepare`].
    #[cfg(test)]
    fn compiled(&self, index: usize) -> bool {
        self.rules[index].get().is_some()
    }

    /// The index of the card rule.
    fn card_index(&self) -> usize {
        self.rule_ids
            .iter()
            .position(|id| *id == CARD_RULE)
            .expect("PII credit-card rule must be present")
    }

    pub fn evaluate(&self, text: &str) -> EvaluationResult {
        self.detect(text).result
    }

    pub fn evaluate_batch(&self, texts: &[String]) -> Vec<EvaluationResult> {
        use rayon::prelude::*;
        texts.par_iter().map(|text| self.evaluate(text)).collect()
    }

    /// Detect with an explicit output mode. `ScoreMode::Strict` is identical to
    /// the trait's `detect_prepared_with_options`.
    pub fn detect_prepared_with_mode<F>(
        &self,
        prepared: &crate::threat::NativeText<'_>,
        allows_rule: F,
        explain: bool,
        mode: ScoreMode,
    ) -> NativeDetection
    where
        F: Fn(&str) -> bool,
    {
        let strict = mode.min_score().is_none();
        let allows = |rule_id: &str| {
            allows_rule(rule_id)
                && !(strict
                    && PII_PATTERNS
                        .iter()
                        .any(|pattern| pattern.name == rule_id && pattern.scored_only))
        };
        let detection = self.detect_prepared_scored(prepared, allows, explain, mode.min_score());
        // K06: values behind zero-width, full-width or defanged characters (in
        // `recall` also spelled-out separators and spaced digits) are found in a
        // normalized view and mapped back to the original text.
        let level = if mode == ScoreMode::Recall {
            Level::SpelledOut
        } else {
            Level::Invisible
        };
        let mut detection = match Deobfuscated::new(prepared.text(), level) {
            None => detection,
            Some(view) => {
                let normalized = self.detect_prepared_scored(
                    &crate::threat::NativeText::new(&view.text),
                    allows,
                    false,
                    mode.min_score(),
                );
                merge_deobfuscated(prepared.text(), detection, normalized, &view, mode)
            }
        };
        // K07: in the scored modes one value yields one competing label; strict
        // keeps both and marks the card or account inside an IBAN as secondary
        // evidence (decision T07), but drops any other competing label inside
        // an IBAN (a phone number formed by its last groups).
        if strict {
            overlap::drop_inside_iban(&mut detection);
            overlap::mark_secondary(&mut detection);
        } else {
            overlap::resolve(prepared.text(), &mut detection);
        }
        overlap::drop_overlapped_bare(&mut detection);
        detection
    }

    /// Context of a match: the field the rule binds (its own field name or a
    /// structural key), else the structural key of the value, else two-sided
    /// proximity.
    fn context(
        &self,
        index: usize,
        prepared: &crate::threat::NativeText<'_>,
        captures: &regex::Captures<'_>,
    ) -> Evidence {
        let pattern = &PII_PATTERNS[index];
        let text = prepared.text();
        let value = captures
            .get(self.rule(index).capture_group.unwrap_or(0))
            .unwrap();
        let value = self.context_range(index, text, value.range());
        let structure =
            context::structure_evidence(prepared.structure(), value.clone(), pattern.entity_group);
        if pattern.captured_value {
            // A regex match includes its field name; a structural match is the value
            // alone, and its key is the field.
            let structural = captures.get(0).unwrap().start() == value.start;
            return structure
                .filter(|evidence| structural && evidence.context.supports())
                .unwrap_or_else(|| Evidence::field_at(structural));
        }
        structure.unwrap_or_else(|| {
            context::evidence(text, (value.start, value.end), pattern.entity_group)
        })
    }

    /// Range whose context a match of rule `index` at `value` takes: the value,
    /// or for a later Nigerian plate of a list the list from its first plate.
    fn context_range(&self, index: usize, text: &str, value: Range<usize>) -> Range<usize> {
        if self.rule_ids[index] == "pii_vehicle_registration_ng" {
            context::plate_list_start(text, value.start)..value.end
        } else {
            value
        }
    }
}

/// Adds the findings of the normalized view whose original span contains an
/// undone obfuscation (K06); every other finding of the view is already in
/// `detection`. Such a finding replaces the same-label findings it contains and
/// yields to any other same-label overlap. Its `matched_rules` entry carries
/// original offsets and `obfuscation`; findings that only the `recall` level
/// reveals take the normalisation points of PII ([`Category::normalisation_points`]).
fn merge_deobfuscated(
    text: &str,
    mut detection: NativeDetection,
    normalized: NativeDetection,
    view: &Deobfuscated,
    mode: ScoreMode,
) -> NativeDetection {
    // (normalized range, original range, label, obfuscation kinds, spelled out)
    let mut added = Vec::new();
    for span in normalized.evidence_spans {
        let range = view.original(span.start_byte..span.end_byte);
        let kinds = view.kinds(range.clone());
        if kinds.is_empty() {
            continue;
        }
        let mut score = span.score;
        let spelled_out = kinds.iter().any(|kind| kind.level() == Level::SpelledOut);
        if spelled_out {
            score = score::normalised_score(span.score, Category::Pii);
            if !mode.admits(score) {
                continue;
            }
        }
        let overlaps = |other: &EvidenceSpan| {
            other.label == span.label
                && other.start_byte < range.end
                && range.start < other.end_byte
        };
        // A plain finding on the same span (spaced card digits) or one that the
        // normalized finding does not contain wins.
        if detection.evidence_spans.iter().any(|other| {
            overlaps(other)
                && ((other.start_byte..other.end_byte) == range
                    || !(range.start <= other.start_byte && other.end_byte <= range.end))
        }) {
            continue;
        }
        detection.evidence_spans.retain(|other| !overlaps(other));
        detection.evidence_spans.push(EvidenceSpan {
            label: span.label.clone(),
            text: text[range.clone()].to_string(),
            score,
            start_byte: range.start,
            end_byte: range.end,
            start_char: 0,
            end_char: 0,
        });
        added.push((
            span.start_byte..span.end_byte,
            range,
            span.label,
            kinds,
            spelled_out,
        ));
    }
    if added.is_empty() {
        return detection;
    }

    let rules = normalized
        .details
        .get("matched_rules")
        .and_then(|rules| rules.as_array())
        .into_iter()
        .flatten()
        .filter_map(|rule| {
            let start = rule["start_byte"].as_u64()? as usize;
            let end = rule["end_byte"].as_u64()? as usize;
            let label = PII_PATTERNS
                .iter()
                .find(|pattern| rule["rule_id"] == pattern.name)?
                .entity_group;
            let (_, original, _, kinds, spelled_out) =
                added.iter().find(|(range, _, added_label, ..)| {
                    *range == (start..end) && added_label == label
                })?;
            let mut rule = rule.clone();
            rule["start_byte"] = original.start.into();
            rule["end_byte"] = original.end.into();
            for component in rule["components"].as_array_mut().into_iter().flatten() {
                let start = component["start_byte"].as_u64().unwrap_or_default() as usize;
                let end = component["end_byte"].as_u64().unwrap_or_default() as usize;
                if start < end {
                    let range = view.original(start..end);
                    component["start_byte"] = range.start.into();
                    component["end_byte"] = range.end.into();
                }
            }
            rule["obfuscation"] = kinds.iter().map(|kind| kind.as_str()).collect();
            // Each rule keeps its own score (pii_iban_de 0.90, pii_iban_generic 0.80 on
            // the same value); only the recall normalisation points apply to it.
            if let Some(own) = rule["score"].as_f64().filter(|_| *spelled_out) {
                rule["score"] = serde_json::json!(score::normalised_score(own, Category::Pii));
            }
            Some(rule)
        })
        .collect::<Vec<_>>();
    let matched_rules = detection
        .details
        .entry("matched_rules".into())
        .or_insert_with(|| serde_json::json!([]));
    if let Some(matched_rules) = matched_rules.as_array_mut() {
        matched_rules.extend(rules);
    }

    let spans = &mut detection.evidence_spans;
    spans.sort_by_key(|span| (span.start_byte, span.end_byte));
    crate::detectors::populate_char_offsets(text, spans);
    let result = &mut detection.result;
    if !spans.iter().any(|span| span.label == result.class_name) {
        result.class_name = spans[0].label.clone();
    }
    result.confidence = spans.iter().map(|span| span.score).fold(0.0, f64::max);
    detection
}

/// Whether the field part `key` of a rule accepts the normalized structural key
/// `name` (`customer id`), or the key without spaces for compounds that the rule
/// names in one word (`matrikelNummer`, `kunden_nummer`).
fn key_accepts(key: &Regex, name: &str) -> bool {
    key.is_match(&format!("{name}: "))
        || (name.contains(' ') && key.is_match(&format!("{}: ", name.replace(' ', ""))))
}

/// Structural regexes of a field-bound rule (K04): the value regex
/// `(?P<value>…)\z` that a structural value must match in full, with the rule's
/// leading flags, and the key regex: the rule's field part before the value,
/// which must accept `"{key}: "` for a normalized key. A key thus binds a rule
/// only if the rule accepts it as field name; the wider lexicon only scores.
fn structured_regexes_of(pattern: &str) -> (Regex, Regex) {
    let flags = pattern
        .strip_prefix("(?")
        .and_then(|rest| rest.split_once(')'))
        .filter(|(flags, _)| flags.bytes().all(|byte| byte.is_ascii_alphabetic()))
        .map_or(String::new(), |(flags, _)| format!("(?{flags})"));
    let start = pattern
        .find("(?P<value>")
        .expect("field-bound PII rules capture a named value");
    let (mut depth, mut escaped, mut class) = (0usize, false, false);
    let mut end = None;
    for (offset, byte) in pattern.as_bytes()[start..].iter().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'[' if !class => class = true,
            b']' if class => class = false,
            b'(' if !class => depth += 1,
            b')' if !class => {
                depth -= 1;
                if depth == 0 {
                    end = Some(start + offset + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let value = &pattern[start..end.expect("balanced value group")];
    (
        Regex::new(&format!("{flags}{value}\\z")).unwrap(),
        Regex::new(&format!("\\A(?:{})\\z", &pattern[..start])).unwrap(),
    )
}

impl PiiPipeline {
    /// Key of the structural field that holds exactly `value` and binds rule `index`.
    fn structural_key(
        &self,
        index: usize,
        prepared: &crate::threat::NativeText<'_>,
        value: std::ops::Range<usize>,
    ) -> Option<std::ops::Range<usize>> {
        let (_, key) = self.rule(index).structured.as_ref()?;
        let fields = prepared.structure();
        fields
            .at(value)
            .find(|field| {
                field
                    .names
                    .iter()
                    .any(|&name| key_accepts(key, &fields.names()[name]))
            })
            .map(|field| field.key.clone())
    }
}

impl PiiPipeline {
    /// The leftmost match of rule `index` from `at`, as `regex.captures_at`.
    /// A rule with a Unicode word boundary is searched on the lazy DFA as in
    /// [`word_boundary::leftmost_start`] (H03).
    fn captures_at<'t>(
        &self,
        index: usize,
        regex: &Regex,
        text: &'t str,
        at: usize,
    ) -> Option<regex::Captures<'t>> {
        let start = match &self.rule(index).relaxed {
            Some((relaxed, anchored)) => {
                let relaxed = |at| relaxed.find_at(text, at).map(|found| found.start());
                word_boundary::leftmost_start(relaxed, anchored, text, at)?
            }
            None => at,
        };
        regex.captures_at(text, start)
    }
}

/// The run of value characters that every match of `pattern` contains: the
/// longest run of digits, else of ASCII letters and digits, if it has at least
/// two characters.
fn value_run(pattern: &str) -> Option<ValueRun> {
    [ValueClass::Digit, ValueClass::Alphanumeric]
        .into_iter()
        .map(|class| ValueRun {
            class,
            min_len: required_value_run(pattern, class),
        })
        .find(|run| run.min_len >= 2)
}

/// Whether the national number of `rule_id` at `start` is the body of a VAT ID
/// after its country prefix: a Portuguese NIF after `PT ` (B16), a Spanish NIF
/// or NIE and a bare CIF after `ES ` or `ES-` (B01), and eight digits and a letter after `CY `
/// or `CY-`, a Cypriot VAT ID (B02) (B-ESIT), a bare NIP after `PL ` or `PL-`
/// (B16, A13), and a bare passport form after `ES ` or `ES-`, a Spanish CIF (T37).
fn vat_body(rule_id: &str, text: &str, start: usize) -> bool {
    let prefixes: &[&str] = match rule_id {
        "pii_nif_pt" => &["PT "],
        "pii_passport_number_us_bare" | "pii_passport_number_in_bare" => &["ES ", "ES-"],
        "pii_nif_es" | "pii_nif_es_context_free" => &["ES ", "ES-", "CY ", "CY-"],
        "pii_nie_es" | "pii_nie_es_context_free" | "pii_vat_id_es_proximity" => &["ES ", "ES-"],
        "pii_vat_id_pl_proximity" => &["PL ", "PL-"],
        _ => return false,
    };
    prefixes
        .iter()
        .any(|prefix| text[..start].ends_with(prefix))
}

impl NativeRegexDetector for PiiPipeline {
    /// A grouped IBAN of the generic rule ends at the registry length of its
    /// country: a following word or block of four (`BE68 5390 0754 7034 und`)
    /// is cut off before the validator sees the match, and the scan resumes
    /// there, so an IBAN right after it is found too (B-IBAN).
    fn rule_captures<'t>(
        &self,
        index: usize,
        regex: &Regex,
        text: &'t str,
        _scan: Option<&RuleScan>,
    ) -> Vec<regex::Captures<'t>> {
        let next = |at| self.captures_at(index, regex, text, at);
        let mut found = Vec::new();
        let mut at = 0;
        if self.rule_ids[index] != "pii_iban_generic" {
            while let Some(captures) = next(at) {
                let whole = captures.get(0).unwrap();
                // As `captures_iter`; PII rules never match the empty string.
                debug_assert!(!whole.is_empty());
                at = whole.end().max(whole.start() + 1);
                found.push(captures);
                if at > text.len() {
                    break;
                }
            }
            return found;
        }
        while let Some(captures) = next(at) {
            let whole = captures.get(0).unwrap();
            match validators::iban_end(whole.as_str()) {
                Some(end) if end < whole.len() => {
                    at = whole.start() + end;
                    found.extend(
                        regex.captures_at(&text[..at], whole.start()).filter(|cut| {
                            cut.get(0).is_some_and(|cut| cut.start() == whole.start())
                        }),
                    );
                }
                _ => {
                    at = whole.end();
                    found.push(captures);
                }
            }
        }
        found
    }

    fn allows_match(
        &self,
        index: usize,
        prepared: &crate::threat::NativeText<'_>,
        captures: &regex::Captures<'_>,
    ) -> bool {
        let pattern = &PII_PATTERNS[index];
        let text = prepared.text();
        // An opt-in bare form (D-BARE) stands alone as a word of prose, outside a
        // field that names another value and without a nearer counter-context or
        // foreign number term (T34). A compatibility IPv6 address (T38) is its
        // `value` group and, like the default IPv6 rules, continues no chain; it is
        // no subscript in code, and the bare `::` also ends its line.
        if is_bare_rule(self.rule_ids[index]) {
            let value = captures
                .get(self.rule(index).capture_group.unwrap_or(0))
                .unwrap()
                .range();
            if vat_body(self.rule_ids[index], text, value.start)
                || (self.rule_ids[index] == "pii_ipv6_local_compat"
                    && (!context::ipv6_position(text, value.end)
                        || context::subscript(text, value.clone())
                        || (&text[value.clone()] == "::"
                            && !context::unspecified_ends_line(text, value.clone()))))
                || !context::stands_alone(text, value.clone())
                || !context::delimited_as_prose(text, value.clone())
                || context::foreign_field(
                    prepared.structure(),
                    text,
                    value.clone(),
                    pattern.entity_group,
                )
            {
                return false;
            }
            let own = self.context(index, prepared, captures);
            return own.context != score::Context::Counter
                && !context::foreign_number_term(text, value, &own);
        }
        // The bare NIP checks this after its structural key (below).
        if pattern.scored_only
            && self.rule_ids[index] != "pii_vat_id_pl_proximity"
            && !context::stands_alone(text, captures.get(0).unwrap().range())
        {
            return false;
        }
        if pattern.requires_context {
            // Context-bound rules emit the whole match; it is the value. A
            // structural key decides before proximity.
            let value = self.context_range(index, text, captures.get(0).unwrap().range());
            let supported = context::structure_evidence(
                prepared.structure(),
                value.clone(),
                pattern.entity_group,
            )
            .map_or_else(
                || context::supports(text, (value.start, value.end), pattern.entity_group),
                |evidence| evidence.context.supports(),
            );
            if !supported {
                return false;
            }
        }
        // The field name of a field-bound match: before the value in the match, or
        // the structural key that bound it (K04).
        let field = pattern.captured_value.then(|| {
            let (whole, value) = (captures.get(0).unwrap(), captures.name("value").unwrap());
            if whole.start() < value.start() {
                whole.start()..value.start()
            } else {
                self.structural_key(index, prepared, value.range())
                    .unwrap_or(value.start()..value.start())
            }
        });
        match self.rule_ids[index] {
            "pii_phone_international" | "pii_phone_de" => {
                context::opens_phone_number(text, captures.get(0).unwrap().start())
            }
            // The numbering plan only after the context gate (F01): parsing is costly.
            "pii_phone_regional" => validators::in_phone_region(captures.get(0).unwrap().as_str()),
            "pii_credit_card" => context::card_position(text, captures.get(0).unwrap().range()),
            // A term near the value does not make a fragment of a longer number
            // (`401127789-0`) an SSN, an NHS, a passport, an AU/SG or a Nordic number.
            "pii_ssn_us_proximity"
            | "pii_nhs_number_uk"
            | "pii_passport_number_uk"
            | "pii_passport_number_two_letters"
            | "pii_passport_number_us"
            | "pii_passport_number_at_ch"
            | "pii_identity_card_number_at_ch"
            | "pii_identity_card_number_it"
            | "pii_passport_number_es" => {
                context::stands_alone(text, captures.get(0).unwrap().range())
            }
            "pii_passport_number_field" => {
                context::stands_alone(text, captures.name("value").unwrap().range())
            }
            // A cell whose key names the label is the whole value, also between
            // numeric cells (`tfn,age\n876543210,42`).
            rule_id @ ("pii_abn_au"
            | "pii_acn_au"
            | "pii_tfn_au"
            | "pii_medicare_au"
            | "pii_nric_fin_sg"
            | "pii_uen_sg"
            | "pii_facility_number_bsnr_de"
            | "pii_personnummer_se"
            | "pii_cpr_dk"
            | "pii_fodselsnummer_no"
            | "pii_hetu_fi"
            | "pii_aba_routing_number_us"
            | "pii_bban_gb"
            | "pii_nir_fr"
            | "pii_siren_fr"
            | "pii_siret_fr"
            | "pii_bsn_nl"
            | "pii_national_number_be"
            | "pii_organisationsnummer_se"
            | "pii_sin_ca"
            | "pii_national_id_tr"
            | "pii_id_number_za"
            | "pii_social_security_number_at"
            | "pii_ahv_number_ch"
            | "pii_nif_pt"
            | "pii_ppsn_ie"
            | "pii_rrn_kr"
            | "pii_frn_kr"
            | "pii_brn_kr"
            | "pii_nif_es"
            | "pii_nie_es"
            | "pii_fiscal_code_it"
            | "pii_pesel_pl"
            | "pii_regon_pl"
            | "pii_aadhaar_in"
            | "pii_gstin_in"
            | "pii_pan_in"
            | "pii_voter_id_in"
            | "pii_dea_number_us"
            | "pii_npi_us"
            | "pii_imei"
            | "pii_meid"
            | "pii_iccid"
            | "pii_imsi"
            | "pii_vin"
            | "pii_vin_format"
            | "pii_isin"
            | "pii_lei") => {
                let value = captures.get(0).unwrap().range();
                if vat_body(rule_id, text, value.start) {
                    return false;
                }
                context::structure_evidence(
                    prepared.structure(),
                    value.clone(),
                    pattern.entity_group,
                )
                .is_some_and(|evidence| evidence.context.supports())
                    || context::stands_alone(text, value)
            }
            // A structural key decides alone; in text the short term followed
            // by blanks only lists the product of a medication line (K04).
            "pii_pzn_de" => {
                let value = captures.get(0).unwrap().range();
                context::structure_evidence(
                    prepared.structure(),
                    value.clone(),
                    pattern.entity_group,
                )
                .is_some_and(|evidence| evidence.context.supports())
                    || (context::stands_alone(text, value.clone())
                        && !context::listed_after_pzn(text, value.start))
            }
            rule_id @ ("pii_nif_es_context_free"
            | "pii_nie_es_context_free"
            | "pii_vat_id_es_proximity") => {
                !vat_body(rule_id, text, captures.get(0).unwrap().start())
            }
            // Ten valid digits near a generic VAT term are as often the VAT ID of
            // another country (`SK 928 762 01 99`) or another number (an NPI): the
            // deciding term or key of a bare NIP is a NIP term. A cell under a NIP
            // key is the whole value, also between numeric cells
            // (`nip,employees\n5260250995,42`); in prose the digits stand alone.
            rule_id @ "pii_vat_id_pl_proximity" => {
                let value = captures.get(0).unwrap().range();
                if vat_body(rule_id, text, value.start) {
                    return false;
                }
                match context::structure_evidence(
                    prepared.structure(),
                    value.clone(),
                    pattern.entity_group,
                ) {
                    Some(evidence) => evidence.anchor == Some("pii.pl_nip"),
                    None => {
                        context::stands_alone(text, value.clone())
                            && context::evidence(
                                text,
                                (value.start, value.end),
                                pattern.entity_group,
                            )
                            .anchor
                                == Some("pii.pl_nip")
                    }
                }
            }
            "pii_passport_number_de_context_free"
            | "pii_identity_card_number_de_context_free"
            | "pii_health_insurance_number_de_context_free"
            | "pii_steuernummer_de_context_free"
            | "pii_commercial_register_de_context_free" => !context::foreign_field(
                prepared.structure(),
                text,
                captures.get(0).unwrap().range(),
                pattern.entity_group,
            ),
            "pii_passport_number_de_legacy" | "pii_identity_card_number_de_legacy" => {
                // A key that names another value overrides a document term
                // found by proximity; a document term inside the key keeps it.
                let value = captures.get(0).unwrap().range();
                let fields = prepared.structure();
                !context::foreign_field(fields, text, value.clone(), pattern.entity_group)
                    || context::key_holds_term(fields, text, value, pattern.entity_group)
            }
            "pii_financial_account_number" => {
                !context::permanent_account_number(text, field.unwrap())
            }
            "pii_email" => !context::url_userinfo(text, captures.get(0).unwrap().start()),
            "pii_username" => {
                !context::continues_as_name(text, captures.name("value").unwrap().range())
            }
            "pii_ipv4" => {
                let value = captures.get(0).unwrap().range();
                context::ipv4_position(text, value.start) && !context::numbers_version(text, value)
            }
            "pii_ipv6_full" | "pii_ipv6_compressed" | "pii_ipv6_loopback" => {
                context::ipv6_position(text, captures.name("value").unwrap().end())
            }
            "pii_swift_bic_context" => {
                let value = captures.name("value").unwrap();
                let structural = captures.get(0).unwrap().start() == value.start();
                // Lowercase values remain valid in explicit assignments (and as
                // structural values). In prose, require conventional uppercase
                // codes, not "Swift code is powerful".
                structural
                    || text[field.unwrap()].contains([':', '#', '='])
                    || !value.as_str().bytes().any(|byte| byte.is_ascii_lowercase())
            }
            "pii_credit_card_expiry" => context::payment_expiry(
                text,
                captures.get(0).unwrap().start(),
                &self.rule(self.card_index()).regex,
            ),
            "pii_employee_id" | "pii_employee_id_ocr_field" => {
                let field = field.unwrap();
                let field_text = &text[field.clone()];
                let generic_field = self.rule_ids[index] == "pii_employee_id_ocr_field"
                    || field_text.to_lowercase().starts_with("kennung");
                // The OCR regex consumes a leading newline/pipe. That separator
                // must remain a context boundary rather than exposing the prior field.
                let field_start = field.start
                    + field_text
                        .find(|ch: char| !ch.is_whitespace() && ch != '|')
                        .unwrap_or(0);
                !generic_field
                    || context::employee_identifier(
                        text,
                        field_start,
                        captures.name("value").unwrap().as_str(),
                    )
            }
            _ => true,
        }
    }

    /// Unfiltered detection runs the default rules: the opt-in bare forms stay off.
    fn detect(&self, text: &str) -> NativeDetection {
        self.detect_with_rule_filter(text, crate::native::default_rule_enabled)
    }

    /// The trait's unscored detection is `strict`: scored-only rules stay off.
    fn detect_prepared_with_options<F>(
        &self,
        prepared: &crate::threat::NativeText<'_>,
        allows_rule: F,
        explain: bool,
    ) -> NativeDetection
    where
        F: Fn(&str) -> bool,
    {
        self.detect_prepared_with_mode(prepared, allows_rule, explain, ScoreMode::Strict)
    }

    fn anchor_gates(&self) -> &[AnchorGate] {
        &self.anchor_gates
    }

    /// The value runs of the rules without a lexical anchor or word boundary:
    /// the longest run of each class is measured once per text. The word
    /// shapes of the text are recorded once as well and gate the rules that
    /// match one whole word run.
    fn rule_scan(&self, text: &str) -> Option<RuleScan> {
        let mut longest = [None; 2];
        let mut longest_run = |class: ValueClass| {
            let slot = &mut longest[usize::from(class == ValueClass::Alphanumeric)];
            *slot.get_or_insert_with(|| class.longest_run(text))
        };
        let shapes = WordShapes::of(text);
        Some(RuleScan::from_active(
            self.value_runs
                .iter()
                .zip(&self.word_shapes)
                .map(|(run, shape)| {
                    run.is_none_or(|run| longest_run(run.class) >= run.min_len)
                        && shape.is_none_or(|shape| shapes.contain(shape))
                })
                .collect(),
        ))
    }
    fn prefilter(&self, index: usize) -> Option<&Regex> {
        self.rule(index)
            .relaxed
            .as_ref()
            .map(|(relaxed, _)| relaxed)
    }
    fn regex(&self, index: usize) -> &Regex {
        &self.rule(index).regex
    }

    fn entity_groups(&self) -> &[&'static str] {
        &self.entity_groups
    }

    fn rule_ids(&self) -> &[&'static str] {
        &self.rule_ids
    }

    fn validators(&self) -> &[Option<fn(&str) -> bool>] {
        &self.validators
    }

    fn capture_group(&self, index: usize) -> Option<usize> {
        self.rule(index).capture_group
    }

    fn structured_regex(&self, index: usize) -> Option<&Regex> {
        self.rule(index).structured.as_ref().map(|(value, _)| value)
    }

    fn structured_values(
        &self,
        index: usize,
        prepared: &crate::threat::NativeText<'_>,
    ) -> Vec<StructuredValue> {
        let fields = prepared.structure();
        if fields.is_empty() {
            return Vec::new();
        }
        let Some((_, key)) = &self.rule(index).structured else {
            return Vec::new();
        };
        let names: Vec<bool> = fields
            .names()
            .iter()
            .map(|name| key_accepts(key, name))
            .collect();
        fields
            .iter()
            .filter(|field| field.names.iter().any(|&name| names[name]))
            .map(|field| StructuredValue {
                key: field.key.clone(),
                value: field.value.clone(),
                carrier: field.carrier.as_str(),
            })
            .collect()
    }

    fn preserve_cross_label_overlaps(&self) -> bool {
        true
    }

    fn match_score(
        &self,
        index: usize,
        prepared: &crate::threat::NativeText<'_>,
        captures: &regex::Captures<'_>,
    ) -> MatchScore {
        let evidence = self.context(index, prepared, captures);
        MatchScore {
            score: score::score(&PII_PATTERNS[index], evidence.context),
            context: Some(evidence.to_json()),
        }
    }

    fn finalize_spans(
        &self,
        prepared: &crate::threat::NativeText<'_>,
        spans: &mut Vec<crate::EvidenceSpan>,
    ) {
        let text = prepared.text();
        let rule_index = |name: &str| {
            self.rule_ids
                .iter()
                .position(|rule_id| *rule_id == name)
                .expect("PII payment-card rules must be present")
        };
        let card = &self.rule(self.card_index()).regex;
        let has_payment_card = context::has_payment_card(text, 0..text.len(), card);
        // A table column headed `cvc`/`cvv` types its values; a CVV field elsewhere
        // (`CVV: 123`, a `cvv` key) still needs a reported card or a card term in
        // its clause (`Credit Card Security Code: 279`, Q-FIN).
        let column_cvvs: Vec<_> = if spans.iter().any(|span| span.label == "CREDITCARD_CVV") {
            self.structured_values(rule_index("pii_credit_card_cvv"), prepared)
                .into_iter()
                .filter(|structured| matches!(structured.carrier, "csv" | "table"))
                .map(|structured| structured.value)
                .collect()
        } else {
            Vec::new()
        };
        spans.retain(|span| {
            let coupled_cvv = span.label == "CREDITCARD_CVV"
                && (has_payment_card
                    || column_cvvs.contains(&(span.start_byte..span.end_byte))
                    || context::card_term_without_number(text, span.start_byte, card));
            // Only a coupled CVV and an IP address of the compatibility rules
            // (`::`, `::1`, T38) are shorter than four bytes.
            (span.end_byte - span.start_byte >= 4 || coupled_cvv || span.label == "IP_ADDRESS")
                && (span.label != "CREDITCARD_CVV" || coupled_cvv)
        });
    }

    fn details(&self, text: &str) -> std::collections::HashMap<String, serde_json::Value> {
        anchors::details(text, &self.anchor_regexes, PII_ANCHOR_PATTERNS)
    }
}

#[cfg(test)]
mod prefilter_tests {
    use super::*;
    #[test]
    fn anchor_and_rule_searches_find_what_their_regexes_find() {
        PII_ANCHOR_PATTERNS
            .iter()
            .map(|anchor| anchor.pattern)
            .chain(PII_PATTERNS.iter().map(|pattern| pattern.pattern))
            .for_each(word_boundary::assert_finds_as_regex);
    }

    #[test]
    fn pii_prefilters_preserve_bilingual_results_and_captures() {
        let optimized = PiiPipeline::new();
        let mut reference = PiiPipeline::new();
        for (rule, pattern) in reference.rules.iter_mut().zip(PII_PATTERNS) {
            let mut compiled = CompiledRule::new(pattern);
            compiled.relaxed = None;
            *rule = OnceLock::from(compiled);
        }
        reference.value_runs.iter_mut().for_each(|run| *run = None);
        reference
            .word_shapes
            .iter_mut()
            .for_each(|shape| *shape = None);
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/l1_bilingual_rules.json"
        ))
        .unwrap();
        for case in cases
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["category"] == "pii")
        {
            for language in ["de", "en"] {
                for prefix in ["", "Grüße İ – ", "ö", "_"] {
                    for suffix in ["", "ü", "."] {
                        let text = format!("{prefix}{}{suffix}", case[language].as_str().unwrap());
                        let a = optimized.detect(&text);
                        let b = reference.detect(&text);
                        assert_eq!(a.result.class_name, b.result.class_name, "{text}");
                        assert_eq!(a.details, b.details, "{text}");
                        assert_eq!(
                            serde_json::to_value(&a.evidence_spans).unwrap(),
                            serde_json::to_value(&b.evidence_spans).unwrap(),
                            "{text}"
                        );
                        for index in 0..PII_PATTERNS.len() {
                            if let Some(pre) = optimized.prefilter(index) {
                                let re = optimized.regex(index);
                                assert!(!re.is_match(&text) || pre.is_match(&text), "{text}");
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod parallel_tests {
    use super::*;
    use crate::detectors::PARALLEL_RULES_MIN_BYTES;

    #[test]
    fn parallel_rule_findings_match_the_sequential_ones() {
        let pipeline = PiiPipeline::new();
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/l1_bilingual_rules.json"
        ))
        .unwrap();
        let mut text = String::new();
        while text.len() < PARALLEL_RULES_MIN_BYTES {
            for case in cases.as_array().unwrap() {
                for language in ["de", "en"] {
                    text.push_str(case[language].as_str().unwrap());
                    text.push_str("\n\n");
                }
            }
        }
        let prepared = crate::threat::NativeText::new(&text);
        let allowed = vec![true; PII_PATTERNS.len()];
        // Both modes, so the scored entries (`score`, `context`) are compared too.
        let findings = |min_score, parallel| {
            pipeline
                .rule_findings(&prepared, &allowed, min_score, parallel)
                .into_iter()
                .map(|findings| serde_json::to_value(findings).unwrap())
                .collect::<Vec<_>>()
        };
        for min_score in [None, Some(0.0)] {
            let sequential = findings(min_score, false);
            assert!(sequential
                .iter()
                .any(|findings| !findings.as_array().unwrap().is_empty()));
            assert_eq!(findings(min_score, true), sequential);
        }
        let detection = pipeline.detect(&text);
        assert!(!detection.evidence_spans.is_empty());
        assert_eq!(
            serde_json::to_value(&detection.evidence_spans).unwrap(),
            serde_json::to_value(&pipeline.detect(&text).evidence_spans).unwrap()
        );
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    #[test]
    fn every_rule_has_an_anchor_gate_or_prefilter() {
        let pipeline = PiiPipeline::new();
        let ungated: Vec<_> = PII_PATTERNS
            .iter()
            .enumerate()
            .filter(|(index, _)| {
                pipeline.anchor_gates[*index].is_unconditional()
                    && pipeline.prefilter(*index).is_none()
                    && pipeline.value_runs[*index].is_none()
            })
            .map(|(_, pattern)| pattern.name)
            .collect();
        assert!(ungated.is_empty(), "ungated PII rules: {ungated:?}");
    }

    /// A rule gated by its word shape has no match where the shape is missing
    /// (H06-4): checked on the PII goldens and the bilingual fixture.
    #[test]
    fn word_shapes_never_gate_a_rule_that_matches() {
        let pipeline = PiiPipeline::new();
        let goldens = include_str!("../../../../python/patronus_ark/benchmark_data/pii_l1.jsonl");
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/l1_bilingual_rules.json"
        ))
        .unwrap();
        let mut texts: Vec<String> = goldens
            .lines()
            .map(|line| {
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                row["text"].as_str().unwrap().to_owned()
            })
            .collect();
        for case in fixture.as_array().unwrap() {
            for language in ["de", "en"] {
                texts.push(case[language].as_str().unwrap().to_owned());
            }
        }
        let shaped: Vec<_> = pipeline
            .word_shapes
            .iter()
            .enumerate()
            .filter_map(|(index, shape)| Some((index, (*shape)?)))
            .collect();
        assert!(shaped.len() >= 30, "{} shaped PII rules", shaped.len());
        let mut matched = 0;
        for text in &texts {
            let shapes = WordShapes::of(text);
            for &(index, shape) in &shaped {
                if pipeline.regex(index).is_match(text) {
                    matched += 1;
                    assert!(
                        shapes.contain(shape),
                        "{}: {text}",
                        PII_PATTERNS[index].name
                    );
                }
            }
        }
        assert!(matched > 100, "{matched} matches of shaped rules");
    }
}

#[cfg(test)]
mod prepare_tests {
    use super::*;

    /// Only the rules a scan under the gates runs are compiled: the default
    /// gates keep the bare and compatibility forms off, `strict` the
    /// scored-only rules. A rule that later gates enable compiles on its
    /// first scan and finds what a fully compiled pipeline finds.
    #[test]
    fn prepare_compiles_only_the_rules_the_gates_run() {
        let pipeline = PiiPipeline::new();
        assert!((0..PII_PATTERNS.len()).all(|index| !pipeline.compiled(index)));
        pipeline.prepare(crate::native::default_rule_enabled, ScoreMode::Strict);
        for (index, pattern) in PII_PATTERNS.iter().enumerate() {
            let runs =
                pattern.name == CARD_RULE || (!is_bare_rule(pattern.name) && !pattern.scored_only);
            assert_eq!(pipeline.compiled(index), runs, "{}", pattern.name);
        }
        let bare = PII_PATTERNS
            .iter()
            .position(|pattern| pattern.name == "pii_ssn_us_bare")
            .unwrap();
        assert!(!pipeline.compiled(bare));
        let text = "my number 078-05-1120 here";
        let all = |_: &str| true;
        let expected = PiiPipeline::new();
        expected.prepare(all, ScoreMode::Recall);
        for mode in [ScoreMode::Strict, ScoreMode::Recall] {
            let prepared = crate::threat::NativeText::new(text);
            let lazy = pipeline.detect_prepared_with_mode(&prepared, all, true, mode);
            let full = expected.detect_prepared_with_mode(&prepared, all, true, mode);
            assert_eq!(lazy.evidence_spans, full.evidence_spans, "{mode}");
            assert_eq!(lazy.details, full.details, "{mode}");
        }
        assert!(pipeline.compiled(bare));
    }
}
