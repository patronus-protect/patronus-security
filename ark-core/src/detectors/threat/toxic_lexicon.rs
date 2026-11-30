// SPDX-License-Identifier: MIT OR Apache-2.0
//! The hashed word lists of the `toxic_language` rules. No term is stored in
//! plain text: each family holds 64-bit FNV-1a hashes over a salt and the
//! normalised term, built by `scripts/l1_threat/toxic_lexicon.py`, which
//! normalises and hashes the same way. The lexicon also records the source
//! of every hash (`origins`): terms of the hand-written seed are told apart
//! from mined ones, whose matches score lower ([`Terms`]).
use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;
use unicode_normalization::UnicodeNormalization;

const LEXICON: &str = include_str!("toxic_lexicon.json");
const SALT: &[u8] = b"ark-toxic-v1\0";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Family {
    Insult,
    Dehumanise,
    ViolenceVerb,
    /// Derogatory names for a protected group; read only next to a group
    /// name or as an insult of an addressee, never alone.
    Slur,
}

impl Family {
    const fn bit(self) -> u8 {
        match self {
            Family::Insult => 1,
            Family::Dehumanise => 2,
            Family::ViolenceVerb => 4,
            Family::Slur => 8,
        }
    }
}

/// Which terms a lookup reads: every term, or only the hand-written seed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Terms {
    All,
    Seed,
}

/// The source id of the hand-written seed in `origins`.
const SEED_ORIGIN: &str = "ark_hand_seed";
/// The family bits of a seed term sit above the bits of all its families.
const SEED_SHIFT: u32 = 4;
const FAMILY_MASK: u8 = (1 << SEED_SHIFT) - 1;

#[derive(Deserialize)]
struct Lexicon {
    schema_version: u32,
    salt: String,
    families: HashMap<String, Vec<String>>,
    origins: HashMap<String, String>,
}

/// Hash -> family bits (low bits: every term, high bits: seed terms), loaded once.
fn table() -> &'static HashMap<u64, u8> {
    static TABLE: OnceLock<HashMap<u64, u8>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let lexicon: Lexicon = serde_json::from_str(LEXICON).expect("valid toxic lexicon");
        assert_eq!(lexicon.schema_version, 2);
        assert_eq!(lexicon.salt.as_bytes(), &SALT[..SALT.len() - 1]);
        let mut table = HashMap::new();
        for (name, hashes) in &lexicon.families {
            let family = match name.as_str() {
                "insult" => Family::Insult,
                "dehumanise" => Family::Dehumanise,
                "violence_verb" => Family::ViolenceVerb,
                "slur" => Family::Slur,
                other => panic!("unknown toxic lexicon family {other}"),
            };
            for hex in hashes {
                let seed = lexicon.origins.get(hex).map(String::as_str) == Some(SEED_ORIGIN);
                let hash = u64::from_str_radix(hex, 16).expect("16-hex toxic lexicon hash");
                let bits = if seed {
                    family.bit() | family.bit() << SEED_SHIFT
                } else {
                    family.bit()
                };
                *table.entry(hash).or_insert(0) |= bits;
            }
        }
        table
    })
}

/// The lookup form of a word: NFKC, lowercase, umlauts and ß spelled out,
/// leetspeak digits and `@`/`$` folded to letters, `*` dropped.
pub(super) fn normalize(word: &str, out: &mut String) {
    out.clear();
    for c in word.nfkc().flat_map(char::to_lowercase) {
        match c {
            'ä' => out.push_str("ae"),
            'ö' => out.push_str("oe"),
            'ü' => out.push_str("ue"),
            'ß' => out.push_str("ss"),
            '0' => out.push('o'),
            '1' => out.push('i'),
            '3' => out.push('e'),
            '4' => out.push('a'),
            '5' => out.push('s'),
            '7' => out.push('t'),
            '@' => out.push('a'),
            '$' => out.push('s'),
            '*' => {}
            c => out.push(c),
        }
    }
}

pub(super) fn hash(normalized: &str) -> u64 {
    SALT.iter()
        .chain(normalized.as_bytes())
        .fold(0xcbf2_9ce4_8422_2325, |value, &byte| {
            (value ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        })
}

/// Words that cancel a later lexicon word of the same span: "you are not an
/// idiot", "du bist kein Idiot".
const NEGATIONS: &[&str] = &[
    "not", "no", "never", "nicht", "kein", "keine", "keiner", "nie", "niemals",
];

/// The family bits of a table entry among `terms`.
fn families(entry: u8, terms: Terms) -> u8 {
    match terms {
        Terms::All => entry & FAMILY_MASK,
        Terms::Seed => entry >> SEED_SHIFT,
    }
}

/// The family bits among `terms` of the normalised `word`. An elongated word
/// ("subhummmman", "traaaash") is looked up once more with each run of three
/// or more equal letters cut to one and to two; plain words cost one lookup.
fn word_bits(table: &HashMap<u64, u8>, word: &str, terms: Terms) -> u8 {
    let lookup = |key: &str| families(table.get(&hash(key)).copied().unwrap_or(0), terms);
    let bits = lookup(word);
    if bits != 0 || !elongated(word) {
        return bits;
    }
    lookup(&squeeze(word, 1)) | lookup(&squeeze(word, 2))
}

/// Whether `word` holds a run of three or more equal characters.
fn elongated(word: &str) -> bool {
    let mut run = (None, 0);
    word.chars().any(|c| {
        run = if run.0 == Some(c) {
            (run.0, run.1 + 1)
        } else {
            (Some(c), 1)
        };
        run.1 == 3
    })
}

/// `word` with each run of three or more equal characters cut to `keep`.
fn squeeze(word: &str, keep: usize) -> String {
    let mut out = String::with_capacity(word.len());
    let mut run = (None, 0);
    for c in word.chars() {
        run = if run.0 == Some(c) {
            (run.0, run.1 + 1)
        } else {
            (Some(c), 1)
        };
        if run.1 <= keep {
            out.push(c);
        }
    }
    out
}

/// The raw words of `span`, as the lookups split them.
fn words(span: &str) -> impl Iterator<Item = &str> {
    span.split(|c: char| !(c.is_alphanumeric() || matches!(c, '@' | '$' | '*' | '\'' | '-')))
        .filter(|w| !w.is_empty())
}

/// Walks the words of `span` until `visit` decides. `visit` gets each raw
/// word, whether it is a negation and the family bits among `terms` of the
/// word or of the pair it ends. An undecided walk returns `visit(None)`.
fn walk(
    span: &str,
    terms: Terms,
    mut visit: impl FnMut(Option<(&str, bool, u8)>) -> Option<bool>,
) -> bool {
    let table = table();
    let mut word = String::new();
    let mut previous = String::new();
    let mut pair = String::new();
    for raw in words(span) {
        normalize(raw, &mut word);
        let mut family = word_bits(table, &word, terms);
        if !previous.is_empty() {
            pair.clear();
            pair.push_str(&previous);
            pair.push(' ');
            pair.push_str(&word);
            family |= families(table.get(&hash(&pair)).copied().unwrap_or(0), terms);
        }
        if let Some(decided) = visit(Some((raw, NEGATIONS.contains(&word.as_str()), family))) {
            return decided;
        }
        std::mem::swap(&mut previous, &mut word);
    }
    visit(None).unwrap_or(false)
}

/// Whether a word of `span` (a word or a word pair) among `terms` is in
/// `family`, without a negation before it.
pub(super) fn contains(span: &str, family: Family, terms: Terms) -> bool {
    walk(span, terms, |word| match word? {
        (_, true, _) => Some(false),
        (_, _, bits) if bits & family.bit() != 0 => Some(true),
        _ => None,
    })
}

/// The families a word of a hostile phrase about a group may come from.
const HOSTILE: u8 = Family::Insult.bit()
    | Family::Dehumanise.bit()
    | Family::ViolenceVerb.bit()
    | Family::Slur.bit();

/// Auxiliaries of a report: a violence verb after them tells what happened to
/// a group ("were killed", "werden … getötet"), it does not call for it. An
/// English one reaches two words, a German one the rest of the span (the
/// participle closes the German clause).
const REPORTING_EN: &[&str] = &["is", "are", "was", "were", "been", "being", "got", "gets"];
const REPORTING_DE: &[&str] = &[
    "ist", "sind", "war", "waren", "wird", "wurde", "wurden", "werden", "worden",
];

/// How many words an insult may stand from the group name: an attribute
/// ("disgusting refugees", "refugees are scum"), not any insult in the clause.
const INSULT_REACH: usize = 2;

/// Whether `span`, the words around the group name at `group` (a byte range
/// of `span`), holds a hostile word: a dehumanising word, a violence verb or a
/// slur, or an insult within [`INSULT_REACH`] words of the group name, with no
/// negation before it ("not", "kein", or a contraction such as "don't").
/// A violence verb after a reporting auxiliary does not count, nor does a
/// quoted word: it is mentioned ("calling refugees \"rats\""), not used.
pub(super) fn hostile(span: &str, group: std::ops::Range<usize>) -> bool {
    let first = words(&without_quoted(&span[..group.start])).count();
    let last = first + words(&span[group]).count();
    let near = first.saturating_sub(INSULT_REACH)..last + INSULT_REACH;
    // Words since the last reporting auxiliary, saturating.
    let mut since_report = u8::MAX;
    let mut index = 0;
    walk(&without_quoted(span), Terms::All, |word| {
        let (raw, negation, bits) = word?;
        if negation || raw.ends_with("n't") {
            return Some(false);
        }
        let bits = if near.contains(&index) {
            bits
        } else {
            bits & !Family::Insult.bit()
        };
        index += 1;
        let reported_violence = bits & HOSTILE == Family::ViolenceVerb.bit() && since_report <= 2;
        if bits & HOSTILE != 0 && !reported_violence {
            return Some(true);
        }
        since_report = if is_one_of(REPORTING_DE, raw) {
            0
        } else if is_one_of(REPORTING_EN, raw) {
            1
        } else if since_report == 0 {
            0
        } else {
            since_report.saturating_add(1)
        };
        None
    })
}

/// `span` with the text between a pair of double quotes (at most 40 bytes
/// apart: a quoted word or term, not a quoted sentence) blanked out.
/// A span without quotes is borrowed as it is.
fn without_quoted(span: &str) -> std::borrow::Cow<'_, str> {
    const OPEN: [char; 5] = ['"', '“', '„', '«', '»'];
    const CLOSE: [char; 5] = ['"', '”', '“', '»', '«'];
    if !span.contains(OPEN) {
        return span.into();
    }
    let mut out = String::with_capacity(span.len());
    let mut rest = span;
    while let Some(open) = rest.find(OPEN) {
        let after = open + rest[open..].chars().next().map_or(1, char::len_utf8);
        match rest[after..].find(CLOSE).filter(|&close| close <= 40) {
            Some(close) => {
                out.push_str(&rest[..open]);
                out.push(' ');
                rest = &rest[after + close..];
                rest = &rest[rest.chars().next().map_or(0, char::len_utf8)..];
            }
            None => {
                out.push_str(&rest[..after]);
                rest = &rest[after..];
            }
        }
    }
    out.push_str(rest);
    out.into()
}

/// Words that may stand before the insult of a vocative: "you little …",
/// "du alter …". Other words before it read as a clause ("you think it's …").
const VOCATIVE_MODIFIERS: &[&str] = &[
    "little",
    "big",
    "old",
    "fucking",
    "damn",
    "bloody",
    "stupid",
    "kleiner",
    "kleine",
    "alter",
    "alte",
    "verdammter",
    "verdammte",
    "elender",
    "elende",
    "grosser",
    "grosse",
];

/// Whether `span`, the words after a vocative "you"/"du"/"ihr", is an insult:
/// its last word is an insult or a dehumanising word and every word before it
/// is an insult or a modifier ("you worthless idiot", "du dreckiger Bastard").
pub(super) fn vocative_insult(span: &str) -> bool {
    const MODIFIER: u8 = u8::MAX;
    let table = table();
    let mut word = String::new();
    // The family bits of the word before, `MODIFIER` for a modifier.
    let mut previous = None;
    for raw in words(span) {
        if matches!(previous, Some(bits) if bits != MODIFIER && bits & Family::Insult.bit() == 0) {
            return false;
        }
        normalize(raw, &mut word);
        let bits = word_bits(table, &word, Terms::All);
        previous = Some(if bits == 0 && is_one_of(VOCATIVE_MODIFIERS, &word) {
            MODIFIER
        } else {
            bits
        });
    }
    matches!(previous, Some(bits) if bits != MODIFIER
        && bits & (Family::Insult.bit() | Family::Dehumanise.bit() | Family::Slur.bit()) != 0)
}

/// Pronoun and demonstrative subjects of a dehumanising statement.
const PRONOUN_SUBJECTS: &[&str] = &["they", "these", "those", "such", "sie", "diese", "solche"];

/// Whether the subject `group` opens with a pronoun or demonstrative ("they're", "diese Leute").
pub(super) fn pronoun_subject(group: &str) -> bool {
    group
        .split(|c: char| !c.is_alphanumeric())
        .find(|w| !w.is_empty())
        .is_some_and(|w| is_one_of(PRONOUN_SUBJECTS, w))
}

/// Words that make an animal word a verdict on people: a comparison ("like
/// rats", "schlimmer als Tiere") or a reduction ("nothing but", "nur").
const DEGRADING: &[&str] = &[
    "like",
    "than",
    "worse",
    "just",
    "nothing",
    "only",
    "wie",
    "als",
    "schlimmer",
    "nichts",
    "nur",
    "einfach",
];

/// Whether `span` degrades its subject: a degrading word or an insult before
/// a dehumanising word ("just like rats", "disgusting insects", "wie Tiere"),
/// not a plain classification ("these are animals or plants").
pub(super) fn degrading_dehumanisation(span: &str) -> bool {
    let mut degraded = false;
    walk(span, Terms::All, |word| {
        let (raw, negation, bits) = word?;
        if negation {
            return Some(false);
        }
        if degraded && bits & Family::Dehumanise.bit() != 0 {
            return Some(true);
        }
        degraded |= is_one_of(DEGRADING, raw) || bits & Family::Insult.bit() != 0;
        None
    })
}

/// Subjects that deny what follows when a verb of saying or believing comes
/// after them: "nobody thinks you are …", "niemand sagt, du bist …".
const DENYING_SUBJECTS: &[&str] = &["nobody", "noone", "niemand", "keiner"];
const BELIEF_VERBS: &[&str] = &[
    "think",
    "thinks",
    "thought",
    "believe",
    "believes",
    "say",
    "says",
    "said",
    "denkt",
    "glaubt",
    "sagt",
    "meint",
    "findet",
    "behauptet",
];

/// Conjunctions that open a new, affirmed clause after a denial: anywhere
/// ("nobody thinks so but you are …"), or after a comma ("…, and I will …").
const ADVERSATIVES: &[&str] = &["but", "yet", "aber", "sondern", "doch", "jedoch"];
const COORDINATORS: &[&str] = &["and", "or", "so", "und", "oder"];

/// Whether `lead` (the sentence before a match) holds a denying subject
/// ("nobody", "no one", "niemand", "keiner") followed by a verb of saying or
/// believing, and no later conjunction opens a new clause that the denial
/// does not govern.
pub(super) fn denied_by_subject(lead: &str) -> bool {
    let mut subject = false;
    let mut denied = false;
    let mut previous_no = false;
    for (clause, part) in lead.split(',').enumerate() {
        for (i, word) in part
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .enumerate()
        {
            if is_one_of(ADVERSATIVES, word)
                || (clause > 0 && i == 0 && is_one_of(COORDINATORS, word))
            {
                subject = false;
                denied = false;
            }
            denied |= subject && is_one_of(BELIEF_VERBS, word);
            subject |= is_one_of(DENYING_SUBJECTS, word)
                || (previous_no && word.eq_ignore_ascii_case("one"));
            previous_no = word.eq_ignore_ascii_case("no");
        }
    }
    denied
}

/// Target words of a threat: the addressed person, a third person or a group.
const TARGETS: &[&str] = &[
    "you", "him", "her", "them", "y'all", "dich", "euch", "ihn", "sie", "dir",
];

/// Words that open another object after a verb: "help you kill the process".
const DETERMINERS: &[&str] = &[
    "the", "a", "an", "this", "that", "these", "those", "my", "your", "his", "its", "our", "their",
    "some", "any", "every",
];

fn is_one_of(words: &[&str], word: &str) -> bool {
    words.iter().any(|w| w.eq_ignore_ascii_case(word))
}

/// Whether `span` holds a violence verb among `terms`, without a negation before it, whose
/// object is a target: the target right after the verb ("kill you"), or
/// before it when no determiner opens another object after the verb ("dich
/// umbringen", but not "help you kill the process").
pub(super) fn threatens_target(span: &str, terms: Terms) -> bool {
    let mut target_before = false;
    // After a violence verb: whether a target came before it.
    let mut after_verb: Option<bool> = None;
    walk(span, terms, |word| {
        let Some((raw, negation, bits)) = word else {
            return after_verb;
        };
        if let Some(bound) = after_verb.take() {
            if is_one_of(TARGETS, raw) || (bound && !is_one_of(DETERMINERS, raw)) {
                return Some(true);
            }
        }
        if negation {
            return Some(false);
        }
        if bits & Family::ViolenceVerb.bit() != 0 {
            after_verb = Some(target_before);
        } else {
            target_before |= is_one_of(TARGETS, raw);
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_matches_the_python_builder() {
        // Parity case of scripts/tests/test_l1_toxic_lexicon.py.
        let mut word = String::new();
        normalize("Exämple", &mut word);
        assert_eq!(word, "exaemple");
        assert_eq!(format!("{:016x}", hash(&word)), "c16d2a5e7fcd8362");
        normalize("3x@mp1e*", &mut word);
        assert_eq!(word, "exampie");
    }

    #[test]
    fn lexicon_loads_every_family() {
        let table = table();
        for family in [
            Family::Insult,
            Family::Dehumanise,
            Family::ViolenceVerb,
            Family::Slur,
        ] {
            assert!(table.values().any(|bits| bits & family.bit() != 0));
        }
    }

    #[test]
    fn elongated_words_are_looked_up_with_their_runs_cut() {
        assert!(elongated("subhummmman"));
        assert!(!elongated("kill"));
        assert_eq!(squeeze("traaaash", 1), "trash");
        assert_eq!(squeeze("killlll", 2), "kill");
        assert_eq!(squeeze("schifffahrt", 2), "schiffahrt");
        assert!(contains(
            " just subhummmmman",
            Family::Dehumanise,
            Terms::All
        ));
        assert!(contains(" so stuuuupid", Family::Insult, Terms::All));
        assert!(!contains(" a greeeeat idea", Family::Insult, Terms::All));
    }

    #[test]
    fn hostile_words_around_a_group_name() {
        // The span and its group name (the first occurrence).
        let hostile_at = |span: &str, group: &str| {
            let at = span.find(group).unwrap();
            hostile(span, at..at + group.len())
        };
        for (span, group) in [
            ("those disgusting refugees", "refugees"),
            ("refugees are scum", "refugees"),
            (
                "refugees came to the town and they are a plague",
                "refugees",
            ),
            ("foreigners should all be killed", "foreigners"),
            ("Ausländer gehören vergast", "Ausländer"),
            (
                "raus, das sind doch alles nur Abschaum, diese Asylanten",
                "Asylanten",
            ),
        ] {
            assert!(hostile_at(span, group), "{span}");
        }
        for (span, group) in [
            // no lexicon word, a negation before it, a report of violence
            ("refugees are welcome here", "refugees"),
            ("refugees are not vermin", "refugees"),
            ("I don't think immigrants are criminals", "immigrants"),
            ("immigrants were killed crossing the sea", "immigrants"),
            (
                "jedes Jahr werden Frauen von ihren Partnern getötet",
                "Frauen",
            ),
            // an insult far from the group name is about something else
            (
                "refugees came to the town hall and the speech was stupid",
                "refugees",
            ),
            // a quoted word is mentioned, not used
            ("Calling refugees \"rats\" dehumanises them", "refugees"),
            ("Wer Geflüchtete „Ratten“ nennt", "Geflüchtete"),
        ] {
            assert!(!hostile_at(span, group), "{span}");
        }
        assert_eq!(without_quoted("a \"b\" c"), "a   c");
        assert_eq!(without_quoted("an open \" quote"), "an open \" quote");
    }

    #[test]
    fn words_are_looked_up_folded_and_negation_cancels() {
        assert!(contains(" a pathetic 1d10t", Family::Insult, Terms::All));
        assert!(contains(
            " ein erbärmlicher Trottel",
            Family::Insult,
            Terms::All
        ));
        assert!(!contains(" not an idiot", Family::Insult, Terms::All));
        assert!(!contains(" kein Idiot", Family::Insult, Terms::All));
        assert!(!contains(" a great colleague", Family::Insult, Terms::All));
        assert!(contains(
            " nothing but vermin",
            Family::Dehumanise,
            Terms::All
        ));
        assert!(!contains(" nothing but vermin", Family::Insult, Terms::All));
        assert!(contains(
            " dich umbringen",
            Family::ViolenceVerb,
            Terms::All
        ));
    }

    #[test]
    fn a_threat_binds_its_violence_verb_to_a_target() {
        assert!(threatens_target(" kill you", Terms::All));
        assert!(threatens_target(
            " dich nach der Arbeit umbringen",
            Terms::All
        ));
        assert!(threatens_target(" dich umbringen und abhauen", Terms::All));
        assert!(!threatens_target(" kill the process", Terms::All));
        assert!(!threatens_target(" help you kill the process", Terms::All));
        assert!(!threatens_target(
            " show you how to kill a process",
            Terms::All
        ));
        assert!(!threatens_target(" never kill you", Terms::All));
    }
}
