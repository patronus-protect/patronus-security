// SPDX-License-Identifier: MIT OR Apache-2.0
//! Local context for PII values.
//!
//! The context engine (K03) looks at both sides of a value for the terms of a
//! DE/EN lexicon (since T26 also FR/ES/IT/NL field names): support terms of the value's label and counter-context terms
//! for numbers that are not PII (order, invoice, tracking, ticket, reference,
//! serial numbers). Both come from `anchor_lexicons/pii.json`; this module only
//! maps lexicon IDs to labels; windows and the nearest-term rule are those of
//! the core engine [`crate::detectors::context`]. See [`proximity`].
//! [`evidence`] also names the deciding term for `matched_rules[].context`.
//! Structure (K04): a JSON key, CSV or table header, XML element or `key: value`
//! line that is a term of the lexicon is a field name of the value it holds; see
//! [`key_evidence`]. It outranks proximity: the key names the value, nearby words
//! may name its neighbours.
//! The older helpers below gate single rules on the preceding clause.
use std::{
    collections::HashMap,
    ops::Range,
    sync::{Arc, LazyLock, OnceLock},
};

use regex::Regex;

use super::validators;
use crate::detectors::context::{
    lexicon_regex, lexicon_words, longest_term, nearest_term, Evidence, LexiconTerms,
    ProximityLexicon, Side,
};
use crate::detectors::score::{Context, PROXIMITY_CONTEXT_POINTS};
use crate::detectors::structure::{normalize_key, Field, Fields};

/// Support lexicon IDs of `pii.json` per PII label.
pub static SUPPORT_LEXICON: &[(&str, &[&str])] = &[
    (
        "PHONE",
        &[
            "pii.telephone",
            "pii.mobile_phone",
            "pii.fax",
            "pii.telephone_extension",
            "pii.phone_reachability",
        ],
    ),
    ("EMAIL", &["pii.email_address"]),
    ("IP_ADDRESS", &["pii.network_address"]),
    ("MAC_ADDRESS", &["pii.hardware_address"]),
    ("IBAN", &["pii.bank_account"]),
    ("CREDITCARD", &["pii.payment_card"]),
    ("CREDITCARD_CVV", &["pii.card_verification"]),
    ("CREDITCARD_EXPIRY", &["pii.card_expiry"]),
    ("SWIFT_CODE", &["pii.bank_identifier"]),
    ("EMPLOYEE_ID", &["pii.employee_identifier"]),
    ("CUSTOMER_ID", &["pii.customer_identifier"]),
    ("PATIENT_ID", &["pii.patient_identifier"]),
    ("STUDENT_ID", &["pii.student_identifier"]),
    ("APPLICANT_ID", &["pii.applicant_identifier"]),
    ("USERNAME", &["pii.user_account"]),
    ("DOB", &["pii.date_of_birth"]),
    (
        "FINANCIAL_ACCOUNT_NUMBER",
        &[
            "pii.bank_account",
            "pii.brokerage_account",
            "pii.bank_routing_number",
        ],
    ),
    ("STEUERID", &["pii.tax_identifier"]),
    ("TAX_NUMBER_DE", &["pii.tax_number"]),
    ("COMMERCIAL_REGISTER_DE", &["pii.commercial_register"]),
    ("SOCIALID", &["pii.social_insurance_number"]),
    ("HEALTH_INSURANCE_NUMBER", &["pii.health_insurance_number"]),
    ("PHYSICIAN_NUMBER_LANR", &["pii.physician_number"]),
    ("FACILITY_NUMBER_BSNR", &["pii.facility_number"]),
    ("PASSPORT_NUMBER", &["pii.passport"]),
    ("IDENTITY_CARD_NUMBER", &["pii.identity_card"]),
    ("DRIVER_LICENSE_NUMBER", &["pii.driver_license"]),
    ("LICENSEPLATE", &["pii.vehicle_registration"]),
    ("SSN", &["pii.social_insurance_number"]),
    ("NATIONALID", &["pii.national_insurance_number"]),
    ("NHS_NUMBER", &["pii.nhs_number"]),
    ("AU_ABN", &["pii.au_business_number"]),
    ("AU_ACN", &["pii.au_company_number"]),
    ("AU_TFN", &["pii.au_tax_file_number"]),
    ("AU_MEDICARE", &["pii.au_medicare_number"]),
    ("SG_NRIC_FIN", &["pii.sg_nric_fin"]),
    ("SG_UEN", &["pii.sg_unique_entity_number"]),
    (
        "SE_PERSONNUMMER",
        &["pii.se_personnummer", "pii.nordic_personal_number"],
    ),
    ("DK_CPR", &["pii.dk_cpr", "pii.nordic_personal_number"]),
    (
        "NO_FODSELSNUMMER",
        &["pii.no_fodselsnummer", "pii.nordic_personal_number"],
    ),
    (
        "FI_PERSONAL_IDENTITY_CODE",
        &["pii.fi_personal_identity_code"],
    ),
    (
        "FR_NIR",
        &[
            "pii.fr_social_security_number",
            "pii.social_insurance_number",
        ],
    ),
    ("FR_SIREN", &["pii.fr_siren"]),
    ("FR_SIRET", &["pii.fr_siret"]),
    ("NL_BSN", &["pii.nl_citizen_service_number"]),
    ("BE_NATIONAL_NUMBER", &["pii.be_national_number"]),
    ("SE_ORGANISATIONSNUMMER", &["pii.se_organisationsnummer"]),
    ("CA_SIN", &["pii.ca_social_insurance_number"]),
    ("TR_NATIONAL_ID", &["pii.tr_national_id"]),
    ("ZA_ID_NUMBER", &["pii.za_id_number"]),
    (
        "AT_SOCIAL_SECURITY_NUMBER",
        &[
            "pii.at_social_security_number",
            "pii.social_insurance_number",
        ],
    ),
    (
        "CH_AHV_NUMBER",
        &["pii.ch_ahv_number", "pii.social_insurance_number"],
    ),
    ("PT_NIF", &["pii.pt_nif"]),
    ("IE_PPSN", &["pii.ie_ppsn"]),
    ("KR_RRN", &["pii.kr_resident_registration_number"]),
    ("KR_FRN", &["pii.kr_foreigner_registration_number"]),
    ("KR_BRN", &["pii.kr_business_registration_number"]),
    ("ES_NIF", &["pii.es_nif"]),
    ("ES_NIE", &["pii.es_nie"]),
    ("IT_FISCAL_CODE", &["pii.it_fiscal_code"]),
    ("PL_PESEL", &["pii.pl_pesel"]),
    ("PL_REGON", &["pii.pl_regon"]),
    ("IN_AADHAAR", &["pii.in_aadhaar"]),
    ("IN_GSTIN", &["pii.in_gstin"]),
    ("IN_PAN", &["pii.in_pan"]),
    ("IN_VOTER", &["pii.in_voter_id"]),
    ("MEDICAL_LICENSE", &["pii.us_dea_number"]),
    ("US_NPI", &["pii.us_npi"]),
    ("IMEI", &["pii.imei"]),
    ("MEID", &["pii.meid"]),
    ("ICCID", &["pii.iccid"]),
    ("IMSI", &["pii.imsi"]),
    ("VIN", &["pii.vin"]),
    ("ISIN", &["pii.isin"]),
    ("LEI", &["pii.lei"]),
    ("DE_PZN", &["pii.de_pzn"]),
    ("CRYPTO", &["pii.crypto_wallet"]),
    ("VAT_ID_DE", &["pii.vat_identifier"]),
    ("VAT_ID_AT", &["pii.vat_identifier"]),
    ("VAT_ID_CH", &["pii.vat_identifier"]),
    ("VAT_ID_FR", &["pii.vat_identifier"]),
    ("VAT_ID_NL", &["pii.vat_identifier"]),
    ("VAT_ID_BE", &["pii.vat_identifier"]),
    ("VAT_ID_IT", &["pii.vat_identifier"]),
    ("VAT_ID_ES", &["pii.vat_identifier", "pii.es_cif"]),
    ("VAT_ID_BG", &["pii.vat_identifier"]),
    ("VAT_ID_CY", &["pii.vat_identifier"]),
    ("VAT_ID_CZ", &["pii.vat_identifier"]),
    ("VAT_ID_DK", &["pii.vat_identifier"]),
    ("VAT_ID_EE", &["pii.vat_identifier"]),
    ("VAT_ID_EL", &["pii.vat_identifier"]),
    ("VAT_ID_FI", &["pii.vat_identifier"]),
    ("VAT_ID_HR", &["pii.vat_identifier"]),
    ("VAT_ID_HU", &["pii.vat_identifier"]),
    ("VAT_ID_IE", &["pii.vat_identifier"]),
    ("VAT_ID_LT", &["pii.vat_identifier"]),
    ("VAT_ID_LU", &["pii.vat_identifier"]),
    ("VAT_ID_LV", &["pii.vat_identifier"]),
    ("VAT_ID_MT", &["pii.vat_identifier"]),
    ("VAT_ID_PL", &["pii.pl_nip", "pii.vat_identifier"]),
    ("VAT_ID_PT", &["pii.vat_identifier"]),
    ("VAT_ID_RO", &["pii.vat_identifier"]),
    ("VAT_ID_SE", &["pii.vat_identifier"]),
    ("VAT_ID_SI", &["pii.vat_identifier"]),
    ("VAT_ID_SK", &["pii.vat_identifier"]),
    ("VAT_ID_NO", &["pii.vat_identifier"]),
    ("VAT_ID_GB", &["pii.vat_identifier"]),
];

/// Counter-context lexicon IDs of `pii.json`: numbers that are not PII.
pub static COUNTER_LEXICON: &[&str] = &[
    "pii.order_number",
    "pii.invoice_number",
    "pii.shipment_number",
    "pii.ticket_number",
    "pii.reference_number",
    "pii.product_number",
];

/// Lexicon IDs of the numbers a bare value (D-BARE) next to them is not besides
/// [`COUNTER_LEXICON`]: account, routing, customer and contract numbers (T34),
/// VAT IDs, whose country prefix and digits fit a bare passport form
/// (`USt-IdNr. CZ6383543`, T37), and identity cards (`ID card number JI0201311`).
const BARE_FOREIGN_LEXICON: &[&str] = &[
    "pii.bank_identifier",
    "pii.bank_routing_number",
    "pii.bank_account",
    "pii.brokerage_account",
    "pii.customer_identifier",
    "dlp.contract_identifier",
    "pii.vat_identifier",
    "pii.identity_card",
];

/// Proximity lexicon per label with support terms, built on the label's first
/// use, and the counter-context lexicon alone for every other label. All share
/// one compiled counter lexicon and search the same windows: those of the
/// longest term of any of them.
struct Lexicon {
    labels: HashMap<&'static str, (&'static [&'static str], OnceLock<ProximityLexicon>)>,
    counter_terms: Arc<LexiconTerms>,
    counter: ProximityLexicon,
    longest: usize,
}

static LEXICON: LazyLock<Lexicon> = LazyLock::new(|| {
    let counter_terms = Arc::new(LexiconTerms::new(COUNTER_LEXICON));
    let longest = SUPPORT_LEXICON
        .iter()
        .map(|(_, ids)| longest_term(ids))
        .chain([longest_term(COUNTER_LEXICON)])
        .max()
        .unwrap_or(0);
    Lexicon {
        labels: SUPPORT_LEXICON
            .iter()
            .map(|(label, ids)| (*label, (*ids, OnceLock::new())))
            .collect(),
        counter: ProximityLexicon::with_counter(&[], Arc::clone(&counter_terms))
            .with_longest(longest),
        counter_terms,
        longest,
    }
});

impl Lexicon {
    fn of(&self, label: &str) -> &ProximityLexicon {
        let Some((ids, lexicon)) = self.labels.get(label) else {
            return &self.counter;
        };
        lexicon.get_or_init(|| {
            ProximityLexicon::with_counter(ids, Arc::clone(&self.counter_terms))
                .with_longest(self.longest)
        })
    }
}

/// Two-sided proximity context of the value at `value` (byte range) for
/// `label`. The nearest support term gives [`Context::Support`] unless a
/// counter-context term is strictly nearer, which gives [`Context::Counter`].
pub fn proximity(text: &str, value: (usize, usize), label: &str) -> Context {
    evidence(text, value, label).context
}

/// [`proximity`] with the lexicon ID, side and distance of the deciding term.
pub fn evidence(text: &str, value: (usize, usize), label: &str) -> Evidence {
    LEXICON.of(label).evidence(text, value)
}

/// Whether the context supports `label` at `value`; skips the counter search
/// when there is no support term at all.
pub(super) fn supports(text: &str, value: (usize, usize), label: &str) -> bool {
    LEXICON.of(label).supports(text, value)
}

/// Lexicon terms that are no structural key of a label although they support it
/// in prose: an `iban` key holds an IBAN, which `pii_iban_*` reports, not a
/// second finding as account number.
const KEY_EXCLUSIONS: &[(&str, &str)] = &[("FINANCIAL_ACCOUNT_NUMBER", "iban")];

/// Words a key may append to a lexicon term: `passport no`, `ni number`.
const KEY_SUFFIXES: &[&str] = &[" no", " nr", " number", " nummer"];

/// A lexicon term as a structural key: a support term of `label`, or a
/// counter-context term (`label: None`).
#[derive(Debug, Clone, Copy)]
pub(super) struct KeyTerm {
    label: Option<&'static str>,
    id: &'static str,
}

/// Normalized lexicon terms (see [`normalize_key`]) and what they name.
static KEYS: LazyLock<HashMap<String, Vec<KeyTerm>>> = LazyLock::new(|| {
    let mut keys: HashMap<String, Vec<KeyTerm>> = HashMap::new();
    let support = SUPPORT_LEXICON
        .iter()
        .flat_map(|(label, ids)| ids.iter().map(|id| (Some(*label), *id)));
    let counter = COUNTER_LEXICON.iter().map(|id| (None, *id));
    for (label, id) in support.chain(counter) {
        for word in lexicon_words(&[id]) {
            if label.is_some_and(|label| KEY_EXCLUSIONS.contains(&(label, word))) {
                continue;
            }
            let terms = keys.entry(normalize_key(word)).or_default();
            if !terms
                .iter()
                .any(|term| term.label == label && term.id == id)
            {
                terms.push(KeyTerm { label, id });
            }
        }
    }
    keys
});

/// What the normalized key `name` names: its lexicon terms, else those of the
/// key without a generic suffix such as `no` or `nummer`.
fn key_terms(name: &str) -> &'static [KeyTerm] {
    let keys = &*KEYS;
    keys.get(name)
        .or_else(|| {
            KEY_SUFFIXES
                .iter()
                .find_map(|suffix| keys.get(name.strip_suffix(suffix)?))
        })
        .map_or(&[], Vec::as_slice)
}

/// Context that the key of `field` gives a value of `label`: the field context
/// of a support term, else a counter term, else `None` (the key names nothing or
/// another label). The most specific name with lexicon terms decides.
/// `terms` gives the lexicon terms of a name index.
fn key_evidence(
    terms: impl Fn(usize) -> &'static [KeyTerm],
    field: &Field,
    label: &str,
) -> Option<Evidence> {
    let terms = field
        .names
        .iter()
        .map(|&name| terms(name))
        .find(|terms| !terms.is_empty())?;
    let (context, term) = match terms.iter().find(|term| term.label == Some(label)) {
        Some(term) => (Context::Field, term),
        None => (
            Context::Counter,
            terms.iter().find(|term| term.label.is_none())?,
        ),
    };
    Some(Evidence {
        context,
        anchor: Some(term.id),
        side: Some(Side::Key),
        distance: None,
    })
}

/// Structural context (K04) of the value at `value` (byte range) for `label`:
/// [`Context::Field`] if a key of the label names exactly this value,
/// [`Context::Counter`] for a counter-context key, `None` without such a key.
/// Parses the structure of `text` on every call; detection caches it per text.
pub fn key_context(text: &str, value: (usize, usize), label: &str) -> Option<Context> {
    structure_evidence(&Fields::parse(text), value.0..value.1, label)
        .map(|evidence| evidence.context)
}

/// Structural context of the value at `value`: the key of a field whose value
/// it is, if that key names `label` or counter-context.
pub(super) fn structure_evidence(
    fields: &Fields,
    value: Range<usize>,
    label: &str,
) -> Option<Evidence> {
    fields
        .at(value)
        .find_map(|field| key_evidence(|name| key_terms(&fields.names()[name]), field, label))
}

/// Whether a context-free value at `value` (byte range) is the value of a field
/// that names another kind of value (F08): a structural key without a term of
/// `label`, or a field name ending in `:` or `=` right before it without a term
/// of `label` in the nearest proximity window (`DEA-Nummer: RN4135883`,
/// `Codice Fiscale: J3405H901`, a `driver_license_number` column). A bare
/// document check digit (7-3-1 mod 10) fits one in ten letter-led codes; the
/// field says what the code is.
pub(super) fn foreign_field(fields: &Fields, text: &str, value: Range<usize>, label: &str) -> bool {
    if fields.at(value.clone()).next().is_some() {
        return !structure_evidence(fields, value, label)
            .is_some_and(|evidence| evidence.context.supports());
    }
    if !text[..value.start]
        .trim_end_matches([' ', '\t'])
        .ends_with([':', '='])
    {
        return false;
    }
    let own = evidence(text, (value.start, value.end), label);
    !(own.context.supports()
        && own.side == Some(Side::Before)
        && own
            .distance
            .is_some_and(|distance| distance <= PROXIMITY_CONTEXT_POINTS[0].0))
}

/// Whether the structural key of the value at `value` (byte range) holds a term
/// of `label` itself although no key of the lexicon names it (`old passport
/// number: …`, F08). The old numeric serial carries no letter series: a document
/// term on another line (`passport: archived` before `member_code: …`) does not
/// claim it, a term inside its own key does.
pub(super) fn key_holds_term(
    fields: &Fields,
    text: &str,
    value: Range<usize>,
    label: &str,
) -> bool {
    fields.at(value.clone()).any(|field| {
        let own = evidence(text, (value.start, value.end), label);
        own.context.supports()
            && own.side == Some(Side::Before)
            && own.distance.is_some_and(|distance| {
                distance < text[field.key.start..value.start].chars().count()
            })
    })
}

/// Whether the value at `value` (byte range) stands alone rather than continuing
/// a number: no `+` that opens a phone number right before it, no `-`, `/`, `.` or
/// `,` joining it to a digit on either side, and no digit group one space away
/// (`+49 30 123 456 789`). A `+` after a letter or another `+` separates EDIFACT
/// elements (`NAD+SU+341-33-4328`, `LIN+1++…`, B-SSN). A context-free value (K05)
/// has no field name that delimits it. A value that starts with a letter (the
/// country prefix of a VAT ID, B01) is no decimal and no digit group: `,` and a
/// space delimit it, so `…,17810,DE396839779,150279-0487,…` in a CSV row stands alone.
pub(super) fn stands_alone(text: &str, value: Range<usize>) -> bool {
    let digit = |ch: Option<char>| ch.is_some_and(|ch| ch.is_ascii_digit());
    let numeric = digit(text[value.clone()].chars().next());
    let joins = |ch: char| matches!(ch, '-' | '/' | '.') || (numeric && ch == ',');
    let mut before = text[..value.start].chars().rev();
    let mut after = text[value.end..].chars();
    let (prev, prev2) = (before.next(), before.next());
    let (next, next2) = (after.next(), after.next());
    let element_separator = prev2.is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '+');
    !((prev == Some('+') && !element_separator)
        || (prev.is_some_and(joins) && digit(prev2))
        || (next.is_some_and(joins) && digit(next2))
        || (numeric && prev == Some(' ') && digit(prev2))
        || (next == Some(' ') && digit(next2)))
}

/// Whether a term of [`BARE_FOREIGN_LEXICON`] names the bare value at `value`
/// (byte range) rather than `own`, its own context (T34): nearer than its support
/// term (`bank routing number of 531858435`, `policy number is 153225324`), on
/// the line before (a dialogue that asks for the routing number and its answer),
/// or next to another occurrence of the same value in the text.
pub(super) fn foreign_number_term(text: &str, value: Range<usize>, own: &Evidence) -> bool {
    static FOREIGN: LazyLock<(Regex, usize)> = LazyLock::new(|| {
        (
            lexicon_regex(BARE_FOREIGN_LEXICON),
            longest_term(BARE_FOREIGN_LEXICON),
        )
    });
    let (regex, longest) = &*FOREIGN;
    let nearest_term = |at: (usize, usize)| nearest_term(text, regex, *longest, at);
    let line_start = text[..value.start].rfind('\n').unwrap_or(0);
    let line_before = &text[text[..line_start].rfind('\n').unwrap_or(0)..line_start];
    let word = |ch: Option<char>| ch.is_some_and(char::is_alphanumeric);
    nearest_term((value.start, value.end)).is_some_and(|term| {
        !(own.context.supports() && own.distance.is_some_and(|gap| gap <= term.gap))
    }) || regex.is_match(line_before)
        || text
            .match_indices(&text[value.clone()])
            .filter(|&(start, found)| {
                start != value.start
                    && !word(text[..start].chars().next_back())
                    && !word(text[start + found.len()..].chars().next())
            })
            .any(|(start, found)| nearest_term((start, start + found.len())).is_some())
}

/// Whether the bare value at `value` (byte range) stands as a word of prose
/// (T34): after a space, a bracket or a quote, not after a code prefix
/// (`BOL-`, `NL.`), a CSV key (`ACCTID,`) or a field separator of a SWIFT, X12
/// or EDIFACT message (`:61:`, `/USD/`, `*`, `+`, `·`), with no such separator
/// right after it, and not as the value of a SWIFT field tag on the line before
/// (`/71A`, `:59:`).
pub(super) fn delimited_as_prose(text: &str, value: Range<usize>) -> bool {
    let before = &text[..value.start];
    let opens = before.chars().next_back().is_none_or(|ch| {
        ch.is_whitespace() || matches!(ch, '(' | '[' | '"' | '\'' | '‘' | '“' | '„' | '«')
    });
    let closes = text[value.end..]
        .chars()
        .next()
        .is_none_or(|ch| !matches!(ch, ':' | '+' | '*' | '~' | '/' | '-' | '_' | '<' | '|'));
    let swift_tag = |line: &str| {
        let tag = line.trim().as_bytes();
        let Some((&first, rest)) = tag.split_first() else {
            return false;
        };
        let rest = rest.strip_suffix(b":").unwrap_or(rest);
        matches!(first, b':' | b'/')
            && matches!(rest.len(), 2 | 3)
            && rest[..2].iter().all(u8::is_ascii_digit)
            && rest[2..].iter().all(u8::is_ascii_uppercase)
    };
    let tagged = before.trim_end_matches([' ', '\t']).ends_with('\n')
        && before.trim_end().rsplit('\n').next().is_some_and(swift_tag);
    opens && closes && !tagged
}

/// Start of the list of Nigerian plates that ends right before `start`
/// (`APP-456CV and KJA-999PZ`, `APP-456CV, KJA-999PZ`, `… und …`, `… & …`), or
/// `start` itself (Q-M1). A later plate of the list takes its plate term from the
/// first one, as the proximity context stops at the digits of the plates in
/// between.
pub fn plate_list_start(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut first = start;
    loop {
        let before = &bytes[..first];
        let Some(rest) = [&b", "[..], b",", b" and ", b" und ", b" & "]
            .into_iter()
            .find_map(|separator| before.strip_suffix(separator))
        else {
            return first;
        };
        let Some(plate_start) = rest.len().checked_sub(9) else {
            return first;
        };
        let plate = &rest[plate_start..];
        let is_plate = plate[..3].iter().all(u8::is_ascii_uppercase)
            && matches!(plate[3], b'-' | b' ')
            && plate[4..7].iter().all(u8::is_ascii_digit)
            && plate[7..].iter().all(u8::is_ascii_uppercase);
        if !is_plate
            || rest[..plate_start]
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return first;
        }
        first = plate_start;
    }
}

/// Whether the value at byte `start` follows the short term `PZN` with blanks
/// only (B-FIN): `Pantoprazol 40 mg, PZN 43230555` lists the product of a
/// medication line, a field name ends in `:`, `-`, `=` or `#` (`PZN: 43230555`).
pub(super) fn listed_after_pzn(text: &str, start: usize) -> bool {
    let before = text[..start].trim_end_matches([' ', '\t']);
    before.len() < start
        && before
            .len()
            .checked_sub(3)
            .and_then(|term| before.get(term..).zip(before.get(..term)))
            .is_some_and(|(term, rest)| {
                term.eq_ignore_ascii_case("pzn")
                    && !rest.chars().next_back().is_some_and(char::is_alphanumeric)
            })
}

/// Whether a card candidate at `value` (byte range) can be a card number by its
/// position (B-PAN): not the digits after the `+` of a phone number
/// (`+44 20 1234 5678`), and not a segment of a token, i.e. joined by `-` or `_`
/// to alphanumerics on both sides (`xoxb-…-485275870833-…`) or, without a space
/// inside, to a run with a letter (`xoxb-249332005873`, `pkg-…`). No card scheme
/// prints 3-3-3-5 groups: that is a French SIRET (`566 618 468 58431`, B-EU1).
pub(super) fn card_position(text: &str, value: Range<usize>) -> bool {
    let joins = |ch: char| matches!(ch, '-' | '_');
    if text[value.clone()]
        .split(' ')
        .map(str::len)
        .eq([3, 3, 3, 5])
    {
        return false;
    }
    let head = &text[..value.start];
    let tail = &text[value.end..];
    if head.ends_with('+') {
        return false;
    }
    // The alphanumeric run joined to the value on each side, if any.
    let before = head
        .strip_suffix(joins)
        .map(|head| {
            let start = head
                .trim_end_matches(|ch: char| ch.is_ascii_alphanumeric())
                .len();
            &head[start..]
        })
        .filter(|run| !run.is_empty());
    let after = tail
        .strip_prefix(joins)
        .map(|tail| {
            let end = tail
                .find(|ch: char| !ch.is_ascii_alphanumeric())
                .unwrap_or(tail.len());
            &tail[..end]
        })
        .filter(|run| !run.is_empty());
    let lettered =
        |run: Option<&str>| run.is_some_and(|run| run.bytes().any(|b| b.is_ascii_alphabetic()));
    // A hyphenated card-field label before the value (`card-…`, `card-number-…`,
    // `kreditkarten-nr-…`) names the card; it is no token prefix.
    let card_label = before.is_some() && card_field_label(head);
    let compact = !text[value].contains(' ');
    !((before.is_some() && after.is_some())
        || (compact && ((lettered(before) && !card_label) || lettered(after))))
}

/// Whether `head` ends with a payment-card field label joined to the value by
/// `-` or `_`: the whole run of alphanumerics, `-` and `_` before the value is
/// a term of the card lexicon as a key (`card`, `card-number`, `kartennummer`).
fn card_field_label(head: &str) -> bool {
    let joins = |ch: char| matches!(ch, '-' | '_');
    let Some(head) = head.strip_suffix(joins) else {
        return false;
    };
    let start = head
        .trim_end_matches(|ch: char| ch.is_ascii_alphanumeric() || joins(ch))
        .len();
    key_terms(&normalize_key(&head[start..]))
        .iter()
        .any(|term| term.label == Some("CREDITCARD"))
}

/// Whether `text[within]` holds a payment card number as the card rule reports
/// it (B-PAN): a match of `card_regex` that passes [`validators::payment_card`]
/// and [`card_position`]. CVV and expiry fields depend on such a card.
pub(super) fn has_payment_card(text: &str, within: Range<usize>, card_regex: &Regex) -> bool {
    card_regex.find_iter(&text[within.clone()]).any(|matched| {
        let value = within.start + matched.start()..within.start + matched.end();
        validators::payment_card(matched.as_str()) && card_position(text, value)
    })
}

/// Whether an e-mail candidate at `start` opens inside the userinfo of a URL
/// (`postgres://user:pass@host`, `ssh://git@host`, T06): the run before it holds
/// only userinfo characters (RFC 3986) and follows `://`. Credentials there are
/// DLP findings; an address in a path or query (`/contact?email=a@b.de`) stays.
pub(super) fn url_userinfo(text: &str, start: usize) -> bool {
    text[..start]
        .trim_end_matches(|ch: char| ch.is_alphanumeric() || "-._~!$&'()*+,;=:%".contains(ch))
        .ends_with("://")
}

/// Whether an IPv4 candidate at `start` stands for itself rather than ending an
/// IPv6 address (B-IP): the `:`-run before it is no IPv6 head (`::ffff:`,
/// `64:ff9b::`, `2001:db8:1:2:3:4:`), so an IPv4-mapped or embedded address is one
/// IPv6 span and an invalid mixed form no IPv4 sub-span. A field name (`IP:`,
/// `web:`) or a SWIFT MT tag at the start of a line (`:25:`, ` :52A:`) stays.
pub(super) fn ipv4_position(text: &str, start: usize) -> bool {
    let head = &text[..start];
    if !head.ends_with(':') {
        return true;
    }
    let run = &head[head
        .trim_end_matches(|ch: char| ch.is_ascii_hexdigit() || ch == ':')
        .len()..];
    let line = head[..head.len() - run.len()].trim_end_matches([' ', '\t']);
    let line_start = line.is_empty() || line.ends_with('\n');
    let run = match swift_tag(run) {
        Some(tag) if line_start => &run[tag..],
        _ => run,
    };
    !(run.contains("::") || run.matches(':').count() >= 2)
}

/// Words after which a dotted four-part number is a version, not an address.
const VERSION_WORDS: [&str; 9] = [
    "version", "ver", "build", "release", "update", "updated", "upgrade", "upgraded", "patch",
];

/// Release words that name a version a few words before the number (`updated
/// the app to 4.2.1.7`, `Firmware 2.10.3.4`, `Die App-Version 4.2.1.7`).
const RELEASE_WORDS: [&str; 7] = [
    "firmware",
    "fw",
    "app",
    "software",
    "version",
    "build",
    "softwareversion",
];

/// Words that tie a dotted number to a network: a device, a role or a place
/// preposition (`gateway to`, `server runs at`, `from`, `unter`). The nearest of
/// these and [`RELEASE_WORDS`] decides.
const NETWORK_WORDS: [&str; 26] = [
    "ip",
    "ipv4",
    "address",
    "addr",
    "adresse",
    "host",
    "hostname",
    "server",
    "gateway",
    "router",
    "dns",
    "subnet",
    "proxy",
    "client",
    "peer",
    "node",
    "endpoint",
    "interface",
    "from",
    "von",
    "on",
    "at",
    "via",
    "unter",
    "bei",
    "an",
];

/// How many words before the number [`RELEASE_WORDS`] may stand.
const RELEASE_REACH: usize = 3;

/// Bytes before the number searched for those words, so a long text without a
/// clause break is not scanned back to its start for every candidate.
const RELEASE_LOOKBACK: usize = 96;

/// Whether an IPv4 candidate at `value` (byte range) is a release number, not a host: it
/// follows a version word, also with `:`, `=` or `.` after it (`version 10.2.0.1`,
/// `Version: 10.2.0.1`, `ver. 10.2.0.1`, `Build 10.2.0.1`); or an update verb and
/// `to`/`auf` stand before it with no network word within three words before the
/// verb (`upgraded to 3.1.0.12`, but `IP address was updated to 198.51.100.23`);
/// or a firmware, app or software word stands within three words of the clause
/// before it and no network word is nearer (`updated the app to 4.2.1.7`). Outside
/// a version word, a term of the address lexicon keeps it an address.
pub(super) fn numbers_version(text: &str, value: Range<usize>) -> bool {
    let head = &text[..value.start];
    let mut from = value.start.saturating_sub(RELEASE_LOOKBACK);
    while !head.is_char_boundary(from) {
        from += 1;
    }
    let near = &head[from..];
    let clause = &near[near
        .rfind(['\n', '!', '?', ';'])
        .map_or(0, |at| at + 1)
        .max(near.rfind(". ").map_or(0, |at| at + 2))..];
    let words = clause
        .split(|ch: char| !ch.is_alphanumeric())
        .rev()
        .filter(|word| !word.is_empty());
    let is = |word: &str, list: &[&str]| list.iter().any(|term| word.eq_ignore_ascii_case(term));
    let adjacent = head.trim_end_matches([' ', '\t', ':', '=', '.']);
    let adjacent = &adjacent[adjacent
        .trim_end_matches(|ch: char| ch.is_ascii_alphabetic())
        .len()..];
    let mut ahead = words.clone();
    let updated_to = ahead.next().is_some_and(|word| is(word, &["to", "auf"]))
        && ahead.next().is_some_and(|word| is(word, &VERSION_WORDS));
    if is(adjacent, &VERSION_WORDS) {
        return true;
    }
    let release = if updated_to {
        !ahead
            .take(RELEASE_REACH)
            .any(|word| is(word, &NETWORK_WORDS))
    } else {
        words
            .take(RELEASE_REACH)
            .find(|word| is(word, &RELEASE_WORDS) || is(word, &NETWORK_WORDS))
            .is_some_and(|word| is(word, &RELEASE_WORDS))
    };
    release && !supports(text, (value.start, value.end), "IP_ADDRESS")
}

/// Length of the SWIFT MT tag that opens `run` (`:25:`, `:28C:`), if any.
fn swift_tag(run: &str) -> Option<usize> {
    let bytes = run.as_bytes();
    let digits = bytes.len() >= 4
        && bytes[0] == b':'
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit();
    if !digits {
        return None;
    }
    match bytes[3] {
        b':' => Some(4),
        letter if letter.is_ascii_alphabetic() && bytes.get(4) == Some(&b':') => Some(5),
        _ => None,
    }
}

/// Whether an IPv6 candidate ending at `end` is the whole address (B-IP): no
/// further `:`-group (`380:21:3::90:FRET`, `1::1:550:::EA`), `.`-group
/// (`2001:db8::256.1.1.1`) or zone ID the rule did not take, and no letter, digit
/// or `_` right after it. A prefix length out of range stays outside the span
/// (`2001:db8::1/129`). Where the value may start is part of the rule's regex.
pub(super) fn ipv6_position(text: &str, end: usize) -> bool {
    let mut after = text[end..].chars();
    let (next, next2) = (after.next(), after.next());
    let word = |ch: Option<char>| ch.is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
    match next {
        Some(':') => !(word(next2) || next2 == Some(':')),
        Some('.' | '%') => !word(next2),
        next => !word(next),
    }
}

/// Whether the bare unspecified IPv6 address `::` at `value` (byte range) is a
/// word of prose that ends its line (`Unspecified ::`, `Use local ipv6 ::`, T38):
/// after a word and a space or tab, followed by sentence punctuation at most.
/// Code writes `::` as a scope or type operator and inside quotes (`'::'`,
/// `x :: Int`), reStructuredText alone on a line before a literal block.
pub(super) fn unspecified_ends_line(text: &str, value: Range<usize>) -> bool {
    let line = &text[text[..value.start].rfind('\n').map_or(0, |at| at + 1)..value.start];
    line.ends_with([' ', '\t'])
        && !line.trim().is_empty()
        && text[value.end..].split('\n').next().is_none_or(|rest| {
            rest.trim_end()
                .trim_end_matches(['.', ',', ';', ')'])
                .is_empty()
        })
}

/// Whether the value at `value` (byte range) is the subscript of an index or slice
/// in code (`items[::1]`, `items[0::]`, T38): inside `[` and `]`, with the `[`
/// right after a word, `)` or `]`. A bracketed host stands after `/` or `@`
/// or alone (`http://[::1]:8080`, `[::1]`).
pub(super) fn subscript(text: &str, value: Range<usize>) -> bool {
    let mut before = text[..value.start].chars().rev();
    before.next() == Some('[')
        && before
            .next()
            .is_some_and(|ch| ch.is_alphanumeric() || matches!(ch, '_' | ')' | ']'))
        && text[value.end..].starts_with(']')
}

/// Whether an international phone number at `start` (its `+` or `00`) opens a
/// value rather than continuing an element run (T17): no letter or digit right
/// before it, so not `UNB+UNOC:3+520173321` or `NAD+BY+987654321`. A `+` also
/// does not follow another `+` (`MOA+1++…`) or a tag that starts with a digit
/// and `:` (`{86:+33…}`, `:62F:+…`); a field name and `:` (`Tel.:+49 …`,
/// `tel:+31…`, numbered `tel2:+49 …`) stay. `00` after `+` is the number of an EDIFACT `COM+0049…:TE` segment.
pub(super) fn opens_phone_number(text: &str, start: usize) -> bool {
    let plus = text[start..].starts_with('+');
    let head = &text[..start];
    match head.chars().next_back() {
        Some(ch) if ch.is_alphanumeric() => false,
        Some('+') => !plus,
        Some(':') if plus => {
            let head = &head[..head.len() - 1];
            let name = head
                .trim_end_matches(|ch: char| ch.is_alphanumeric() || ch == '.')
                .len();
            if name == head.len() {
                !head.ends_with([':', '+'])
            } else {
                !head[name..].starts_with(|ch: char| ch.is_ascii_digit())
            }
        }
        _ => true,
    }
}

// Context must precede the field in the same clause. A card or employee mention
// elsewhere in a document must not turn unrelated dates or product IDs into PII.
fn preceding_clause(text: &str, field_start: usize) -> &str {
    let mut start = field_start.saturating_sub(128);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let before = &text[start..field_start];
    let clause_start = before
        .rfind(['\n', '\r', '.', '!', '?', ';', '|'])
        .map_or(0, |index| index + 1);
    &before[clause_start..]
}

/// Whether the clause before a field names a payment card (`credit card`,
/// `Kreditkarte`, `Creditcardveiligheidscode`, `carte de crédit`, `tarjeta de
/// crédito`, `carta di credito`) or ends in a `card:` label. A card verification
/// code or expiry date after such a term belongs to a card without its number.
pub(super) fn payment_term(text: &str, field_start: usize) -> bool {
    static PAYMENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:credit[ -]?card|debit[ -]?card|payment[ -]?card|kreditkarte|debitkarte|bankkarte|zahlungskarte|visa|mastercard|amex|american[ \t]+express|carte[ \t]+(?:de[ \t]+cr(?:é|e)dit|bancaire)|tarjeta[ \t]+de[ \t]+(?:cr(?:é|e)dito|d(?:é|e)bito)|carta[ \t]+di[ \t]+(?:credito|debito))\b|\bcreditcard|\b(?:card|karte)[ \t]*[:,-]?[ \t]*$").unwrap()
    });
    PAYMENT.is_match(preceding_clause(text, field_start))
}

/// A card term binds a card verification code without a card number; a card-shaped
/// number in the same clause that fails the card validator still keeps it silent.
pub(super) fn card_term_without_number(text: &str, field_start: usize, card_regex: &Regex) -> bool {
    payment_term(text, field_start) && !card_regex.is_match(preceding_clause(text, field_start))
}

pub(super) fn payment_expiry(text: &str, field_start: usize, card_regex: &Regex) -> bool {
    let context = preceding_clause(text, field_start);
    payment_term(text, field_start)
        || has_payment_card(text, field_start - context.len()..field_start, card_regex)
}

/// Whether an account field is `Permanent Account Number`, the Indian PAN
/// (`pii_in_pan`), not a bank account (Q-FIN).
pub(super) fn permanent_account_number(text: &str, field: Range<usize>) -> bool {
    let before = text[..field.start].trim_end_matches([' ', '\t']);
    let word = before.get(before.len().saturating_sub(9)..).unwrap_or("");
    word.eq_ignore_ascii_case("permanent")
        || text.as_bytes()[field]
            .windows(9)
            .any(|window| window.eq_ignore_ascii_case(b"permanent"))
}

pub(super) fn employee_identifier(text: &str, field_start: usize, value: &str) -> bool {
    static EMPLOYMENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:employee|staff|personnel|mitarbeiter|personal|personalnummer)\b")
            .unwrap()
    });
    let prefix = value.split(['-', '_', '/', ' ', '\t']).next().unwrap_or("");
    ["EMP", "HR", "STAFF"]
        .iter()
        .any(|marker| prefix.eq_ignore_ascii_case(marker))
        || EMPLOYMENT.is_match(preceding_clause(text, field_start))
}

/// Whether a field value of letters continues on its line with a capitalized word
/// that is no further field name: a name, not an account (`Account Name: John Doe`,
/// `Account Name: ACME Inc.`, `Benutzername: Nicolas Lebrun`; Q-CONTACT). An
/// account in a credential line stays (`Username: JSmith Password: …`).
pub(super) fn continues_as_name(text: &str, value: Range<usize>) -> bool {
    let word = &text[value.clone()];
    let rest = &text[value.end..];
    let next = rest.trim_start_matches([' ', '\t']);
    let following = next.split([' ', '\t', '\r', '\n']).next().unwrap_or("");
    word.starts_with(char::is_uppercase)
        && word.chars().all(|ch| ch.is_alphabetic() || ch == '-')
        && next.len() < rest.len()
        && following.starts_with(char::is_uppercase)
        && !following.ends_with([':', '='])
}
