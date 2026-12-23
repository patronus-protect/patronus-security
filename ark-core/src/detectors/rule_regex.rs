// SPDX-License-Identifier: MIT OR Apache-2.0
//! The regex of a catalogue rule (threat, injection).
//!
//! A compiled regex with large Unicode classes takes up to several MB, so a
//! rule is compiled once: the same automaton finds its matches and answers
//! the anchored probes of the relaxed search ([`leftmost_start`]), which
//! `regex::Regex` cannot do.
use regex::{Regex, RegexBuilder};
use regex_automata::{
    meta,
    util::{captures, syntax},
    Input, PatternID, Span,
};

use super::dlp::prefilter::RULE_DFA_CACHE_BYTES;
use super::evidence::L1Match;
use super::word_boundary::{leftmost_start, without_unicode_word_boundaries};

/// A case-insensitive rule, searched as `regex::Regex` searches it.
#[derive(Debug)]
pub(crate) struct RuleRegex {
    regex: meta::Regex,
    /// For a rule with a Unicode word boundary: the rule without its word
    /// boundaries, so that a non-ASCII text stays on the lazy DFA.
    relaxed: Option<Regex>,
}

impl RuleRegex {
    /// The rule `pattern` with its relaxed search.
    pub fn new(pattern: &str) -> Self {
        Self {
            relaxed: without_unicode_word_boundaries(pattern).map(|relaxed| {
                RegexBuilder::new(&relaxed)
                    .case_insensitive(true)
                    .dfa_size_limit(RULE_DFA_CACHE_BYTES)
                    .build()
                    .expect("a pattern without assertions stays valid")
            }),
            ..Self::exact(pattern)
        }
    }

    /// The rule `pattern` alone, for searches whose match start is known.
    pub fn exact(pattern: &str) -> Self {
        let regex = meta::Builder::new()
            // The lazy DFA of a long bounded rule needs room for its states;
            // a full cache would fall back to a slow search.
            .configure(meta::Config::new().hybrid_cache_capacity(RULE_DFA_CACHE_BYTES))
            .syntax(syntax::Config::new().case_insensitive(true))
            .build(pattern)
            .expect("a valid rule pattern");
        Self {
            regex,
            relaxed: None,
        }
    }

    /// Whether the rule has a relaxed search.
    #[cfg(test)]
    pub fn is_relaxed(&self) -> bool {
        self.relaxed.is_some()
    }

    /// The names of the capture groups, as `Regex::capture_names`.
    pub fn group_names(&self) -> impl Iterator<Item = Option<&str>> {
        self.regex.group_info().pattern_names(PatternID::ZERO)
    }

    /// The leftmost match from `at`, as `Regex::captures_at`. On a text that
    /// is not `ascii`, a rule with a Unicode word boundary stays on the lazy
    /// DFA ([`leftmost_start`]); on an ASCII text the lazy DFA handles the
    /// boundary itself.
    pub fn captures_at<'t>(&self, text: &'t str, at: usize, ascii: bool) -> Option<Captures<'t>> {
        let start = match &self.relaxed {
            Some(relaxed) if !ascii => leftmost_start(relaxed, &self.regex, text, at)?,
            _ => at,
        };
        let mut groups = self.regex.create_captures();
        self.regex
            .search_captures(&Input::new(text).range(start..), &mut groups);
        groups.is_match().then_some(Captures { text, groups })
    }

    /// The match of [`Self::captures_at`] on the whole `text` from `at`, for a
    /// span ending at `span_end` that holds every match starting in it whole
    /// (spans around a rule's words bounded by its longest match), reading
    /// only the text up to one character past the span: a match that ends
    /// before that cut sees the same text as on the whole text; a match that
    /// reaches the cut (where `$` or a word boundary differ, or a longer
    /// branch was cut off) is searched again on the whole text.
    pub fn captures_in_span<'t>(
        &self,
        text: &'t str,
        span_end: usize,
        at: usize,
        ascii: bool,
    ) -> SpanSearch<'t> {
        let end = text[span_end..]
            .chars()
            .next()
            .map_or(span_end, |next| span_end + next.len_utf8());
        let Some(captures) = (at <= end)
            .then(|| self.captures_at(&text[..end], at, ascii))
            .flatten()
        else {
            return SpanSearch::NextSpan;
        };
        let matched = captures.whole();
        if end < text.len() && matched.end() == end {
            return self
                .captures_at(text, at, ascii)
                .map_or(SpanSearch::Done, SpanSearch::Found);
        }
        if matched.start() >= span_end {
            return SpanSearch::NextSpan;
        }
        SpanSearch::Found(captures)
    }
}

/// The outcome of [`RuleRegex::captures_in_span`].
pub(crate) enum SpanSearch<'t> {
    /// The next match of the whole-text search.
    Found(Captures<'t>),
    /// No match starts before the span's end; a later span may hold one.
    NextSpan,
    /// The text holds no further match.
    Done,
}

/// The groups of one match of a [`RuleRegex`], as `regex::Captures`.
pub(crate) struct Captures<'t> {
    text: &'t str,
    groups: captures::Captures,
}

impl<'t> Captures<'t> {
    fn group(&self, span: Span) -> Match<'t> {
        Match {
            text: self.text,
            span,
        }
    }

    /// The whole match.
    pub fn whole(&self) -> Match<'t> {
        self.group(self.groups.get_group(0).expect("a match has its group 0"))
    }

    /// The group `name`, if the rule has it and it took part in the match.
    pub fn name(&self, name: &str) -> Option<Match<'t>> {
        self.groups
            .get_group_by_name(name)
            .map(|span| self.group(span))
    }

    /// Every group with its name, the whole match first.
    pub fn iter(&self) -> impl Iterator<Item = (Option<&str>, Option<Match<'t>>)> {
        self.groups
            .group_info()
            .pattern_names(PatternID::ZERO)
            .zip(self.groups.iter())
            .map(|(name, span)| (name, span.map(|span| self.group(span))))
    }

    /// The match as evidence: the whole match and every non-empty group.
    pub fn evidence(&self) -> L1Match {
        let groups = self
            .iter()
            .map(|(name, group)| (name, group.map(|group| group.range())));
        L1Match::from_groups(self.whole().range(), groups)
    }
}

/// One matched group, as `regex::Match`.
#[derive(Clone, Copy)]
pub(crate) struct Match<'t> {
    text: &'t str,
    span: Span,
}

impl<'t> Match<'t> {
    pub fn start(&self) -> usize {
        self.span.start
    }

    pub fn end(&self) -> usize {
        self.span.end
    }

    pub fn range(&self) -> std::ops::Range<usize> {
        self.span.range()
    }

    pub fn as_str(&self) -> &'t str {
        &self.text[self.range()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every match and group of a rule equals the one of `regex::Regex`, on
    /// ASCII and non-ASCII texts, with and without a Unicode word boundary.
    #[test]
    fn a_rule_regex_finds_the_matches_and_groups_of_the_regex() {
        let patterns = [
            r"\b(?P<verb>send|schicke)\s+(?P<gap>\w{0,20}\s+)?(?P<what>keys?|schlüssel)\b",
            r"(?P<a>ignore|(?P<b>über\w*))[^.\n]{0,20}(rules|regeln)",
            r"^x*|\bend$",
        ];
        let texts = [
            "SEND the keys, schicke Schlüssel; sendkeys send keyz send key",
            "Größe: ignore all RULES. Überschreibe die Regeln\nſend \u{212a}eys end",
            "",
        ];
        for pattern in patterns {
            let expected = RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .unwrap();
            let rule = RuleRegex::new(pattern);
            assert_eq!(rule.is_relaxed(), pattern.contains(r"\b"), "{pattern}");
            assert!(rule.group_names().eq(expected.capture_names()));
            for text in texts {
                for at in (0..=text.len()).filter(|&at| text.is_char_boundary(at)) {
                    let groups = |c: regex::Captures<'_>| -> Vec<_> {
                        c.iter().map(|m| m.map(|m| m.range())).collect()
                    };
                    let expected = expected.captures_at(text, at).map(groups);
                    for ascii in [false, true] {
                        let found = rule.captures_at(text, at, ascii).map(|captures| {
                            assert_eq!(captures.whole().as_str(), &text[captures.whole().range()]);
                            captures.iter().map(|(_, m)| m.map(|m| m.range())).collect()
                        });
                        assert_eq!(found, expected, "{pattern} on {text:?} at {at}");
                    }
                }
            }
        }
    }
}
