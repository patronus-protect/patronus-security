// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the build script stores for the catalogue rules (threat, injection).
//!
//! Reading it from the patterns costs most of a scanner's load time: a
//! case-insensitive Unicode pattern is large once it is parsed. The build
//! script writes a [`RuleTables`] (`rule_derivation`), a process only reads it
//! (`alphabet::tables`).
//!
//! The build script compiles this module, too, so it depends on
//! [`super::anchor_syntax`] only.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::anchor_syntax::LiteralGate;

/// Every alphabet and, by its pattern, every regex rule of the catalogues.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct RuleTables {
    /// By [`Kind`].
    pub alphabets: Vec<Alphabet>,
    pub rules: BTreeMap<String, RuleSyntax>,
}

/// A rule as its detectors use it.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct RuleSyntax {
    pub regex: SymbolPattern,
    /// A relaxed pattern that matches wherever the rule does: its required
    /// literals or its `required_pattern`.
    pub prefilter: Option<SymbolPattern>,
    /// The rule without its `record` source branch, if it has one.
    pub without_record: Option<SymbolPattern>,
    pub gate: LiteralGate,
    /// The rule's necessary words; empty without such a set.
    pub words: Vec<String>,
    /// The words of its other required parts, a set per part.
    pub partners: Vec<Vec<String>>,
    /// The longest match, if it has one.
    pub longest: Option<LongestMatch>,
}

/// A pattern on the symbols of an alphabet, in the syntax of byte regexes.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SymbolPattern {
    pub kind: Kind,
    pub pattern: String,
}

/// A match is at most `fixed + Σ runs[k] × r[k]` bytes long, `r` the longest
/// runs of the text.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub(crate) struct LongestMatch {
    pub fixed: usize,
    pub runs: [usize; RUN_KINDS],
}

/// The kinds of character runs an unbounded repetition is bounded by, in
/// the order the build script tries them: of spacing characters
/// (`is_spacing`), of word characters (`\w`), of other characters (`\W`), of
/// words, spacing and commas (a phrase), and of characters other than a line
/// feed (one line).
pub(crate) const RUN_KINDS: usize = 5;

/// The alphabets. A symbol keeps whether its characters are word characters
/// (for `\b`) as the ASCII byte it uses, so rules that differ in what a word
/// character is have alphabets of their own, and so have the few rules that
/// tell upper from lower case: they would need more word bytes than there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

impl Kind {
    pub const ALL: [Self; 4] = [
        Self::Unicode,
        Self::Ascii,
        Self::UnicodeCased,
        Self::AsciiCased,
    ];
}

pub(crate) const PAGE: usize = 256;

/// The symbol of every character.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Alphabet {
    /// Per 256 code points the page of [`Self::symbols`] that holds them;
    /// equal pages are stored once.
    pub pages: Vec<u16>,
    pub symbols: Vec<u8>,
}

impl Alphabet {
    fn symbol(&self, c: char) -> u8 {
        let code = c as usize;
        self.symbols[usize::from(self.pages[code / PAGE]) * PAGE + code % PAGE]
    }

    /// `text` as symbols, one per character.
    pub fn spell(&self, text: &str) -> Vec<u8> {
        if text.is_ascii() {
            let ascii = &self.symbols[usize::from(self.pages[0]) * PAGE..][..PAGE];
            return text.bytes().map(|byte| ascii[usize::from(byte)]).collect();
        }
        text.chars().map(|c| self.symbol(c)).collect()
    }
}
