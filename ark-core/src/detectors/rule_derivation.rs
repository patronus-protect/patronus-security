// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reads the catalogue rules for the build script ([`super::rule_syntax`]);
//! the crate compiles it only to test what the build script stored.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use regex_syntax::hir::{Capture, Class, ClassBytes, ClassBytesRange, Hir, HirKind};
use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange, Look, Repetition};
use serde::Deserialize;

use super::anchor_syntax::{is_spacing, necessary_words, parse, word_sets_after, LiteralGate};
use super::rule_syntax::{
    Alphabet, Kind, LongestMatch, RuleSyntax, RuleTables, SymbolPattern, PAGE, RUN_KINDS,
};

/// The part of a rule catalogue that its tables depend on.
#[derive(Deserialize)]
struct Catalog {
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    #[serde(default)]
    pattern: Option<String>,
    // At least one literal must occur in every possible match of `pattern`.
    #[serde(default)]
    required_literals_any: Vec<String>,
    // A necessary condition only: the rule's regex still supplies every
    // capture. Preferred to broad literals that rarely reject a text.
    #[serde(default)]
    required_pattern: Option<String>,
}

/// The patterns of one rule.
pub(crate) struct Patterns {
    pub rule: String,
    pub prefilter: Option<String>,
    pub without_record: Option<String>,
}

impl Patterns {
    pub fn all(&self) -> impl Iterator<Item = &String> {
        [
            Some(&self.rule),
            self.prefilter.as_ref(),
            self.without_record.as_ref(),
        ]
        .into_iter()
        .flatten()
    }
}

/// The regex rules of the catalogues in `jsons`.
pub(crate) fn patterns<'a>(jsons: impl IntoIterator<Item = &'a str>) -> Vec<Patterns> {
    jsons
        .into_iter()
        .flat_map(|json| {
            serde_json::from_str::<Catalog>(json)
                .expect("a rule catalogue")
                .rules
        })
        .filter_map(|rule| {
            Some(Patterns {
                prefilter: literal_prefilter(&rule),
                without_record: without_record_branch(rule.pattern.as_ref()?),
                rule: rule.pattern?,
            })
        })
        .collect()
}

/// The tables of the catalogues in `jsons`.
pub(crate) fn derive<'a>(jsons: impl IntoIterator<Item = &'a str>) -> RuleTables {
    let patterns = patterns(jsons);
    let parsed: BTreeMap<&str, Hir> = patterns
        .iter()
        .flat_map(Patterns::all)
        .map(|pattern| (pattern.as_str(), parse(pattern)))
        .collect();
    let mut all = Kind::ALL.map(|_| Classes::new());
    for rule in parsed.values() {
        classes(rule, &mut all[Kind::of(rule) as usize]);
    }
    let mut kinds = Kind::ALL.into_iter();
    let alphabets = all
        .map(|classes| SampledAlphabet::new(kinds.next().expect("a kind per class set"), classes));
    let on_symbols = |pattern: &String| {
        let rule = &parsed[pattern.as_str()];
        let kind = Kind::of(rule);
        SymbolPattern {
            kind,
            pattern: alphabets[kind as usize].rewrite(rule).to_string(),
        }
    };
    let mut rules = BTreeMap::new();
    for rule in &patterns {
        let syntax = &parsed[rule.rule.as_str()];
        let words = necessary_words(syntax).unwrap_or_default();
        let stored = RuleSyntax {
            regex: on_symbols(&rule.rule),
            prefilter: rule.prefilter.as_ref().map(on_symbols),
            without_record: rule.without_record.as_ref().map(on_symbols),
            gate: LiteralGate::of(syntax),
            partners: word_sets_after(String::new(), std::slice::from_ref(syntax))
                .into_iter()
                .map(|mut set| {
                    set.sort();
                    set.dedup();
                    set
                })
                .filter(|set| set.iter().all(|word| !words.contains(word)))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            longest: longest_match(syntax).map(|(fixed, runs)| LongestMatch { fixed, runs }),
            words,
        };
        if let Some(other) = rules.get(&rule.rule) {
            assert_eq!(&stored, other, "rules with one pattern have one prefilter");
        }
        rules.insert(rule.rule.clone(), stored);
    }
    RuleTables {
        alphabets: alphabets.map(|sampled| sampled.alphabet).into(),
        rules,
    }
}

fn literal_prefilter(rule: &Rule) -> Option<String> {
    if let Some(pattern) = &rule.required_pattern {
        return Some(pattern.clone());
    }
    if rule.required_literals_any.is_empty() {
        return None;
    }
    // No word boundaries or context wildcards: the engine can search literal
    // alternatives efficiently, including on non-ASCII input. Keep the same
    // Unicode case folding as the final regex (e.g. s/ſ and k/K).
    // A space in a literal stands for the rule's `\s+` or `[\s\\]+`, so tabs,
    // line breaks, repeated spaces and YAML line continuations (a backslash
    // before the line break) between the words still pass.
    let pattern = rule
        .required_literals_any
        .iter()
        .map(|literal| {
            literal
                .split(' ')
                .map(regex_syntax::escape)
                .collect::<Vec<_>>()
                .join(r"[\s\\]+")
        })
        .collect::<Vec<_>>()
        .join("|");
    Some(pattern)
}

/// `pattern` without its `(?P<record>…)|` alternative, if it has one.
fn without_record_branch(pattern: &str) -> Option<String> {
    let start = pattern.find("(?P<record>")?;
    let mut depth = 0;
    let mut escaped = false;
    for (i, c) in pattern[start..].char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let end = start + i + 1;
                    assert!(
                        pattern[end..].starts_with('|'),
                        "the record branch is an alternative"
                    );
                    return Some(format!("{}{}", &pattern[..start], &pattern[end + 1..]));
                }
            }
            _ => {}
        }
    }
    unreachable!("balanced Threat regex")
}

/// The longest run of each kind, in bytes.
type Runs = [usize; RUN_KINDS];

/// Per run kind, the characters of its runs.
const RUN_TESTS: [fn(char) -> bool; RUN_KINDS] = [
    is_spacing,
    regex_syntax::is_word_character,
    |c| !regex_syntax::is_word_character(c),
    |c| regex_syntax::is_word_character(c) || is_spacing(c) || c == ',',
    |c| c != '\n',
];

/// The longest match of `hir` in bytes as `(fixed, runs)` of [`WordBound`];
/// `None` when a repetition of a class that holds a line feed is unbounded.
fn longest_match(hir: &Hir) -> Option<(usize, Runs)> {
    let add = |(f1, r1): (usize, Runs), (f2, r2): (usize, Runs)| {
        let mut runs = r1;
        for (run, other) in runs.iter_mut().zip(r2) {
            *run = run.saturating_add(other);
        }
        (f1.saturating_add(f2), runs)
    };
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Some((0, [0; RUN_KINDS])),
        HirKind::Literal(literal) => Some((literal.0.len(), [0; RUN_KINDS])),
        HirKind::Class(Class::Unicode(class)) => Some((
            class
                .ranges()
                .last()
                .map_or(0, |range| range.end().len_utf8()),
            [0; RUN_KINDS],
        )),
        HirKind::Class(Class::Bytes(_)) => Some((1, [0; RUN_KINDS])),
        HirKind::Capture(capture) => longest_match(&capture.sub),
        HirKind::Repetition(repeat) => match repeat.max {
            Some(max) => {
                let (fixed, runs) = longest_match(&repeat.sub)?;
                let max = max as usize;
                Some((
                    fixed.saturating_mul(max),
                    runs.map(|r| r.saturating_mul(max)),
                ))
            }
            None => {
                let mut runs = [0; RUN_KINDS];
                runs[run_kind(&repeat.sub)?] = 1;
                Some((0, runs))
            }
        },
        HirKind::Concat(parts) => parts.iter().try_fold((0, [0; RUN_KINDS]), |sum, part| {
            Some(add(sum, longest_match(part)?))
        }),
        HirKind::Alternation(branches) => {
            branches
                .iter()
                .try_fold((0, [0; RUN_KINDS]), |(fixed, runs), b| {
                    let (f, r) = longest_match(b)?;
                    let mut max = runs;
                    for (run, other) in max.iter_mut().zip(r) {
                        *run = (*run).max(other);
                    }
                    Some((fixed.max(f), max))
                })
        }
    }
}

/// The narrowest run kind whose characters hold every character that
/// `hir` can match (an unbounded repetition of it matches within one such
/// run), or `None` when no kind holds them all (a class with a line feed and
/// other punctuation, `[\s\S]`).
fn run_kind(hir: &Hir) -> Option<usize> {
    RUN_TESTS.iter().position(|&test| chars_all(hir, test))
}

/// Whether every character `hir` can match passes `test`.
fn chars_all(hir: &Hir, test: fn(char) -> bool) -> bool {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => true,
        HirKind::Literal(literal) => {
            std::str::from_utf8(&literal.0).is_ok_and(|text| text.chars().all(test))
        }
        // Stops at the first character that fails; only a class whose every
        // character passes (`\W`) reads all of its ranges, once per rule.
        HirKind::Class(Class::Unicode(class)) => class
            .ranges()
            .iter()
            .all(|range| (range.start()..=range.end()).all(test)),
        HirKind::Class(Class::Bytes(class)) => class.ranges().iter().all(|range| {
            (range.start()..=range.end()).all(|b| b.is_ascii() && test(char::from(b)))
        }),
        HirKind::Capture(capture) => chars_all(&capture.sub, test),
        HirKind::Repetition(repeat) => chars_all(&repeat.sub, test),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => {
            parts.iter().all(|part| chars_all(part, test))
        }
    }
}

impl Kind {
    /// The alphabet that `rule` reads.
    pub fn of(rule: &Hir) -> Self {
        let mut all = Classes::new();
        classes(rule, &mut all);
        let cased = all.iter().any(|class| {
            ('a'..='z').any(|c| holds(class, c) != holds(class, c.to_ascii_uppercase()))
        });
        let looks = rule.properties().look_set();
        assert!(
            !(looks.contains_word_ascii() && looks.contains_word_unicode()),
            "a rule uses one kind of word boundary"
        );
        match (looks.contains_word_ascii(), cased) {
            (false, false) => Self::Unicode,
            (true, false) => Self::Ascii,
            (false, true) => Self::UnicodeCased,
            (true, true) => Self::AsciiCased,
        }
    }

    /// The characters that a word boundary counts as word characters.
    fn word(self) -> ClassUnicode {
        let pattern = match self {
            Self::Unicode | Self::UnicodeCased => r"\w",
            Self::Ascii | Self::AsciiCased => "[0-9A-Za-z_]",
        };
        match regex_syntax::parse(pattern).map(Hir::into_kind) {
            Ok(HirKind::Class(Class::Unicode(class))) => class,
            _ => unreachable!("a class of characters"),
        }
    }
}

/// Whether a class of sorted ranges holds `c`.
fn holds(class: &[(u32, u32)], c: char) -> bool {
    let c = u32::from(c);
    let at = class.partition_point(|&(_, end)| end < c);
    class.get(at).is_some_and(|&(start, _)| start <= c)
}

/// Classes of characters, each as sorted ranges.
type Classes = BTreeSet<Vec<(u32, u32)>>;

/// Every class and literal character of `rule`.
fn classes(rule: &Hir, out: &mut Classes) {
    match rule.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(literal) => {
            for c in literal_text(&literal.0).chars() {
                out.insert(vec![(c.into(), c.into())]);
            }
        }
        HirKind::Class(class) => {
            out.insert(ranges(&unicode(class)));
        }
        HirKind::Repetition(repetition) => classes(&repetition.sub, out),
        HirKind::Capture(capture) => classes(&capture.sub, out),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => {
            parts.iter().for_each(|part| classes(part, out));
        }
    }
}

fn literal_text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("a rule spells text")
}

fn ranges(class: &ClassUnicode) -> Vec<(u32, u32)> {
    let range = |r: &ClassUnicodeRange| (r.start().into(), r.end().into());
    class.ranges().iter().map(range).collect()
}

/// The class as characters; `(?-u:…)` classes of a rule are ASCII.
fn unicode(class: &Class) -> ClassUnicode {
    match class {
        Class::Unicode(class) => class.clone(),
        Class::Bytes(class) => class.to_unicode_class().expect("an ASCII class"),
    }
}

/// An alphabet with one character of each symbol, to test a class.
struct SampledAlphabet {
    alphabet: Alphabet,
    samples: Vec<(char, u8)>,
}

impl SampledAlphabet {
    /// The alphabet of the rules with these `classes`.
    fn new(kind: Kind, mut all: Classes) -> Self {
        let newline = u32::from('\n');
        let word = ranges(&kind.word());
        all.extend([vec![(newline, newline)], word.clone()]);

        // Cut the code points where any class starts or ends, then split the
        // pieces apart class by class: pieces that end up in the same group
        // are in the same classes.
        let cuts: BTreeSet<u32> = all
            .iter()
            .flatten()
            .flat_map(|&(start, end)| [start, end + 1])
            .chain([0])
            .filter(|&cut| cut <= char::MAX.into())
            .collect();
        let starts: Vec<u32> = cuts.into_iter().collect();
        let mut group = vec![0usize; starts.len()];
        let mut groups = 1;
        for class in &all {
            let mut split = HashMap::new();
            for &(start, end) in class {
                let first = starts.partition_point(|&cut| cut < start);
                for piece in (first..starts.len()).take_while(|&piece| starts[piece] <= end) {
                    group[piece] = *split.entry(group[piece]).or_insert_with(|| {
                        groups += 1;
                        groups - 1
                    });
                }
            }
        }

        // A symbol is a word byte exactly if its characters are word
        // characters. A group with ASCII characters keeps the last of them (a
        // lowercase letter for a case-insensitive rule).
        let mut members: BTreeMap<usize, (char, Option<u8>)> = BTreeMap::new();
        for (piece, &start) in starts.iter().enumerate() {
            let end = starts
                .get(piece + 1)
                .map_or(char::MAX.into(), |next| next - 1);
            // The surrogates are no characters.
            let Some(sample) = (start..=end).find_map(char::from_u32) else {
                continue;
            };
            let ascii = (start < 128).then(|| end.min(127) as u8);
            let member = members.entry(group[piece]).or_insert((sample, None));
            member.1 = member.1.max(ascii);
        }
        let taken: BTreeSet<u8> = members.values().filter_map(|&(_, ascii)| ascii).collect();
        let is_word_byte = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
        let mut free: [Vec<u8>; 2] = [false, true].map(|word| {
            (0..=u8::MAX)
                .filter(|byte| is_word_byte(*byte) == word && !taken.contains(byte))
                .collect()
        });
        let symbol_of: HashMap<usize, u8> = members
            .iter()
            .map(|(&group, &(sample, ascii))| {
                let symbol = ascii.or_else(|| free[usize::from(holds(&word, sample))].pop());
                (
                    group,
                    symbol.expect("the rules of an alphabet tell few kinds of characters apart"),
                )
            })
            .collect();
        let samples = members
            .iter()
            .map(|(group, &(sample, _))| (sample, symbol_of[group]))
            .collect();

        let mut pages = Vec::new();
        let mut symbols = Vec::new();
        let mut known: HashMap<Vec<u8>, u16> = HashMap::new();
        let mut piece = 0;
        for first in (0..=u32::from(char::MAX)).step_by(PAGE) {
            let page: Vec<u8> = (first..first + PAGE as u32)
                .map(|code| {
                    while starts.get(piece + 1).is_some_and(|&next| next <= code) {
                        piece += 1;
                    }
                    symbol_of.get(&group[piece]).copied().unwrap_or_default()
                })
                .collect();
            let next = known.len() as u16;
            pages.push(*known.entry(page).or_insert_with_key(|page| {
                symbols.extend_from_slice(page);
                next
            }));
        }
        Self {
            alphabet: Alphabet { pages, symbols },
            samples,
        }
    }

    /// `rule`, one of this alphabet, on symbols.
    pub fn rewrite(&self, rule: &Hir) -> Hir {
        let all = |parts: &[Hir]| parts.iter().map(|part| self.rewrite(part)).collect();
        match rule.kind() {
            HirKind::Empty => Hir::empty(),
            HirKind::Literal(literal) => {
                Hir::literal(self.alphabet.spell(literal_text(&literal.0)))
            }
            HirKind::Class(class) => {
                let class = ranges(&unicode(class));
                let symbols = self.samples.iter().filter(|(c, _)| holds(&class, *c));
                Hir::class(Class::Bytes(ClassBytes::new(
                    symbols.map(|&(_, symbol)| ClassBytesRange::new(symbol, symbol)),
                )))
            }
            HirKind::Look(Look::WordUnicode | Look::WordAscii) => Hir::look(Look::WordAscii),
            HirKind::Look(look @ (Look::Start | Look::End | Look::StartLF | Look::EndLF)) => {
                Hir::look(*look)
            }
            HirKind::Look(look) => panic!("no rule uses {look:?}"),
            HirKind::Repetition(repetition) => Hir::repetition(Repetition {
                sub: Box::new(self.rewrite(&repetition.sub)),
                ..repetition.clone()
            }),
            HirKind::Capture(capture) => Hir::capture(Capture {
                sub: Box::new(self.rewrite(&capture.sub)),
                ..capture.clone()
            }),
            HirKind::Concat(parts) => Hir::concat(all(parts)),
            HirKind::Alternation(parts) => Hir::alternation(all(parts)),
        }
    }
}

/// The catalogues that the crate embeds.
#[cfg(test)]
pub(crate) fn embedded() -> impl Iterator<Item = &'static str> {
    use super::{injection::rule_catalog::CATALOG_JSONS, threat::RULES};
    [RULES]
        .into_iter()
        .chain(CATALOG_JSONS.iter().map(|&(_, json)| json))
}

#[cfg(test)]
mod tests {
    use super::super::alphabet::tables;
    use super::*;

    /// The build script read the rules that the crate embeds, and its patterns
    /// are read back as they were.
    #[test]
    fn the_stored_tables_are_those_of_the_embedded_rules() {
        assert_eq!(&derive(embedded()), tables());
        for rule in tables().rules.values() {
            for stored in [Some(&rule.regex), rule.prefilter.as_ref()]
                .into_iter()
                .flatten()
            {
                assert_eq!(stored.parse().to_string(), stored.pattern);
            }
        }
    }

    #[test]
    fn required_patterns_only_relax_positive_word_boundaries() {
        let rules =
            embedded().flat_map(|json| serde_json::from_str::<Catalog>(json).unwrap().rules);
        let mut checked = 0;
        for rule in rules {
            if let Some(required) = &rule.required_pattern {
                assert_eq!(required, &rule.pattern.unwrap().replace(r"\b", ""));
                checked += 1;
            }
        }
        assert_eq!(checked, 40);
    }

    #[test]
    fn record_branch_is_cut_from_its_alternation() {
        assert_eq!(
            without_record_branch(
                r"send (?P<source>(?:(?P<record>client\s(?:list|data))|secrets)) to"
            ),
            Some(r"send (?P<source>(?:secrets)) to".into())
        );
        assert_eq!(without_record_branch(r"send (?P<source>secrets)"), None);
    }

    #[test]
    fn word_runs_and_lines_bound_unbounded_repetitions() {
        let bound = |pattern: &str| {
            longest_match(&parse(pattern)).map(|(fixed, runs)| LongestMatch { fixed, runs })
        };
        // `\s+` counts one spacing run, `\w*` and `\d+` one word run, `\W+`
        // and `={3,}` one run of other characters, a repeated group of words
        // and spacing one phrase, `[^\n]*` and `.*` one line; the literals
        // count their longest spelling in bytes (each `s` may be a two-byte
        // long s).
        let spacing = bound(r"ignore\s+instructions").unwrap();
        assert_eq!((spacing.fixed, spacing.runs), (20, [1, 0, 0, 0, 0]));
        let word = bound(r"ignore\w*\s+\d+\s+instructions").unwrap();
        assert_eq!((word.fixed, word.runs), (20, [2, 2, 0, 0, 0]));
        let other = bound(r"={3,}\W+instructions").unwrap();
        assert_eq!((other.fixed, other.runs), (14, [0, 0, 2, 0, 0]));
        let phrase = bound(r"ignore\s+(?:(?:all|the)\s+|\w+,\s*)*instructions").unwrap();
        assert_eq!((phrase.fixed, phrase.runs), (20, [1, 0, 0, 1, 0]));
        let line = bound(r"ignore[^\n]*instructions.*").unwrap();
        assert_eq!((line.fixed, line.runs), (20, [0, 0, 0, 0, 2]));
        // A repetition that can cross a line feed has no bound.
        assert!(bound(r"(?s)ignore.*instructions").is_none());
        assert!(bound(r"ignore[\s\S]*instructions").is_none());
        let text = "ab_c  -\\ ignore\nzz";
        assert_eq!(
            super::super::anchor_gate::text_runs(text),
            [5, 6, 5, 18, 15]
        );
        // The one-pass runs agree with the run tests.
        for c in "aZ9_ \t\n-\\,.;ä€\u{a0}\u{2028}".chars() {
            let runs = super::super::anchor_gate::text_runs(&c.to_string());
            for (kind, test) in RUN_TESTS.iter().enumerate() {
                assert_eq!(runs[kind] > 0, test(c), "{c:?} {kind}");
            }
        }
    }
}
