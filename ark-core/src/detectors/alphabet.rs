// SPDX-License-Identifier: MIT OR Apache-2.0
//! The small alphabet of the catalogue rules (threat, injection).
//!
//! A Unicode class such as `\w` compiles to an automaton of about 55 KB, and a
//! bounded repetition (`\w{0,20}`) copies it. The rules tell few characters
//! apart, though: characters that every class and literal of every rule treats
//! alike are one symbol here, a single byte. A rule is rewritten to symbols
//! and searches the text as symbols, one byte per character. A class is then
//! one small state, case folding is done by the alphabet, and a Unicode word
//! boundary becomes an ASCII one, which the lazy DFA handles on any text.
//!
//! The rewritten rule finds exactly what the rule finds: symbols are computed
//! from the rules, so no rule can tell two characters of one symbol apart.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::OnceLock;

use regex_syntax::hir::{Capture, Class, ClassBytes, ClassBytesRange, Hir, HirKind};
use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange, Look, Repetition};

/// The alphabets. A symbol keeps whether its characters are word characters
/// (for `\b`) as the ASCII byte it uses, so rules that differ in what a word
/// character is have alphabets of their own, and so have the few rules that
/// tell upper from lower case: they would need more word bytes than there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// Rules with a Unicode word boundary or none.
    Unicode,
    /// Rules with an ASCII word boundary (`(?-u:\b)`).
    Ascii,
    /// Rules as [`Self::Unicode`] with a case-sensitive part (`(?-i:…)`).
    UnicodeCased,
    /// Rules as [`Self::Ascii`] with a case-sensitive part.
    AsciiCased,
}

/// The syntax tree of a case-insensitive rule.
pub(crate) fn parse(pattern: &str) -> Hir {
    regex_syntax::ParserBuilder::new()
        .case_insensitive(true)
        .build()
        .parse(pattern)
        .expect("a valid rule pattern")
}

impl Kind {
    pub const ALL: [Self; 4] = [
        Self::Unicode,
        Self::Ascii,
        Self::UnicodeCased,
        Self::AsciiCased,
    ];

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

    pub fn alphabet(self) -> &'static Alphabet {
        static ALPHABETS: OnceLock<[Alphabet; Kind::ALL.len()]> = OnceLock::new();
        &ALPHABETS.get_or_init(|| {
            let mut all = Self::ALL.map(|kind| (kind, Classes::new()));
            super::threat::rule_patterns()
                .chain(super::injection::rule_catalog::rule_patterns())
                .for_each(|pattern| {
                    let rule = parse(&pattern);
                    classes(&rule, &mut all[Self::of(&rule) as usize].1);
                });
            all.map(|(kind, classes)| Alphabet::new(kind, classes))
        })[self as usize]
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

const PAGE: usize = 256;

/// The symbol of every character.
#[derive(Debug)]
pub(crate) struct Alphabet {
    /// Per 256 code points the page of [`Self::symbols`] that holds them;
    /// equal pages are stored once.
    pages: Vec<u16>,
    symbols: Vec<u8>,
    /// One character of each symbol, to test a class.
    samples: Vec<(char, u8)>,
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

impl Alphabet {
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
            pages,
            symbols,
            samples,
        }
    }

    fn symbol(&self, c: char) -> u8 {
        let code = c as usize;
        self.symbols[usize::from(self.pages[code / PAGE]) * PAGE + code % PAGE]
    }

    /// `text` as symbols, one per character.
    fn spell(&self, text: &str) -> Vec<u8> {
        if text.is_ascii() {
            let ascii = &self.symbols[usize::from(self.pages[0]) * PAGE..][..PAGE];
            return text.bytes().map(|byte| ascii[usize::from(byte)]).collect();
        }
        text.chars().map(|c| self.symbol(c)).collect()
    }

    /// `rule`, one of this alphabet, on symbols.
    pub fn rewrite(&self, rule: &Hir) -> Hir {
        let all = |parts: &[Hir]| parts.iter().map(|part| self.rewrite(part)).collect();
        match rule.kind() {
            HirKind::Empty => Hir::empty(),
            HirKind::Literal(literal) => Hir::literal(self.spell(literal_text(&literal.0))),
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

/// The symbols of a text, spelled once for all rules.
#[derive(Default)]
pub(crate) struct Symbols {
    /// By [`Kind`].
    symbols: [OnceLock<Vec<u8>>; Kind::ALL.len()],
    /// Where each character starts and the length of the text; `None` for an
    /// ASCII text, where a symbol stands at its character's offset.
    starts: OnceLock<Option<Vec<u32>>>,
}

/// A text or a part of it, as the rules read it. Offsets are bytes of `text`.
#[derive(Clone, Copy)]
pub(crate) struct RuleText<'t> {
    pub text: &'t str,
    /// The offset of `text` in `whole`, in bytes and in symbols.
    base: (usize, usize),
    /// The number of symbols of `text`.
    len: usize,
    whole: &'t str,
    symbols: &'t Symbols,
}

impl<'t> RuleText<'t> {
    pub fn new(text: &'t str, symbols: &'t Symbols) -> Self {
        let mut whole = Self {
            text,
            base: (0, 0),
            len: 0,
            whole: text,
            symbols,
        };
        whole.len = whole.starts().map_or(text.len(), |starts| starts.len() - 1);
        whole
    }

    /// The part `range` of the text, read as a text of its own.
    pub fn part(self, range: Range<usize>) -> Self {
        let (start, end) = (self.symbol_at(range.start), self.symbol_at(range.end));
        Self {
            base: (self.base.0 + range.start, self.base.1 + start),
            len: end - start,
            text: &self.text[range],
            ..self
        }
    }

    fn starts(&self) -> Option<&'t [u32]> {
        let starts = self.symbols.starts.get_or_init(|| {
            let offset = |at: usize| u32::try_from(at).expect("a text below 4 GiB");
            (!self.whole.is_ascii()).then(|| {
                let starts = self.whole.char_indices().map(|(at, _)| offset(at));
                starts.chain([offset(self.whole.len())]).collect()
            })
        });
        starts.as_deref()
    }

    /// The symbols of the text in the alphabet `kind`.
    pub fn symbols(&self, kind: Kind) -> &'t [u8] {
        let symbols =
            self.symbols.symbols[kind as usize].get_or_init(|| kind.alphabet().spell(self.whole));
        &symbols[self.base.1..][..self.len]
    }

    /// The index in [`Self::symbols`] of the character at byte `at`.
    pub fn symbol_at(&self, at: usize) -> usize {
        if at == self.text.len() {
            return self.len;
        }
        self.starts().map_or(at, |starts| {
            let starts = &starts[self.base.1..][..self.len];
            starts.partition_point(|&start| (start as usize) < self.base.0 + at)
        })
    }

    /// The byte offset of the symbol at `index` in [`Self::symbols`].
    pub fn byte_at(&self, index: usize) -> usize {
        self.starts().map_or(index, |starts| {
            starts[self.base.1 + index] as usize - self.base.0
        })
    }
}
