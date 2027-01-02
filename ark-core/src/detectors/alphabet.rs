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
use std::ops::Range;
use std::sync::{LazyLock, OnceLock};

use regex_syntax::hir::Hir;

use super::rule_syntax::{Alphabet, Kind, RuleSyntax, RuleTables, SymbolPattern};

/// What the build script read from the rules.
pub(crate) fn tables() -> &'static RuleTables {
    static TABLES: LazyLock<RuleTables> = LazyLock::new(|| {
        serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/rule_tables.json")))
            .expect("the tables of the build script")
    });
    &TABLES
}

/// The stored syntax of the catalogue rule `pattern`.
pub(crate) fn rule_syntax(pattern: &str) -> &'static RuleSyntax {
    tables()
        .rules
        .get(pattern)
        .expect("the build script reads every rule")
}

impl Kind {
    pub fn alphabet(self) -> &'static Alphabet {
        &tables().alphabets[self as usize]
    }
}

impl SymbolPattern {
    pub fn parse(&self) -> Hir {
        regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(&self.pattern)
            .expect("a pattern of the build script")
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
