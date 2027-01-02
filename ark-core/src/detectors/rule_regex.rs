// SPDX-License-Identifier: MIT OR Apache-2.0
//! The regex of a catalogue rule (threat, injection) on the small alphabet
//! ([`super::alphabet`]).
use regex_automata::{util::captures, Input, PatternID, Span};

use super::alphabet::RuleText;
use super::evidence::L1Match;
use super::pooled_regex::PooledRegex;
use super::rule_syntax::{Kind, SymbolPattern};

/// A case-insensitive rule, searched as `regex::Regex` searches it.
#[derive(Debug)]
pub(crate) struct RuleRegex {
    regex: PooledRegex,
    kind: Kind,
}

impl RuleRegex {
    pub fn new(rule: &SymbolPattern) -> Self {
        Self {
            regex: PooledRegex::on_symbols(&rule.parse()),
            kind: rule.kind,
        }
    }

    /// The names of the capture groups, as `Regex::capture_names`.
    pub fn group_names(&self) -> impl Iterator<Item = Option<&str>> {
        self.regex
            .regex()
            .group_info()
            .pattern_names(PatternID::ZERO)
    }

    /// Whether the rule matches anywhere in `text`.
    pub fn is_match(&self, text: RuleText<'_>) -> bool {
        self.regex.is_match(Input::new(text.symbols(self.kind)))
    }

    /// The leftmost match from `at`, as `Regex::captures_at`.
    pub fn captures_at<'t>(&self, text: RuleText<'t>, at: usize) -> Option<Captures<'t>> {
        let start = text.symbol_at(at);
        let input = Input::new(text.symbols(self.kind)).range(start..);
        let groups = self.regex.captures(&input)?;
        Some(Captures { text, groups })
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
        text: RuleText<'t>,
        span_end: usize,
        at: usize,
    ) -> SpanSearch<'t> {
        let end = text.text[span_end..]
            .chars()
            .next()
            .map_or(span_end, |next| span_end + next.len_utf8());
        let Some(captures) = (at <= end)
            .then(|| self.captures_at(text.part(0..end), at))
            .flatten()
        else {
            return SpanSearch::NextSpan;
        };
        let matched = captures.whole();
        if end < text.text.len() && matched.end() == end {
            return self
                .captures_at(text, at)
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
    text: RuleText<'t>,
    groups: captures::Captures,
}

impl<'t> Captures<'t> {
    fn group(&self, span: Span) -> Match<'t> {
        Match {
            text: self.text.text,
            span: Span {
                start: self.text.byte_at(span.start),
                end: self.text.byte_at(span.end),
            },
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
    use crate::detectors::{alphabet::rule_syntax, rule_derivation};
    use crate::threat::NativeText;
    use regex::{Regex, RegexBuilder};

    /// The matches of `rule` in `text` from every match end on, each with all
    /// its groups, equal those of `regex`; returns their number.
    fn assert_finds_as_regex(rule: &RuleRegex, regex: &Regex, text: &str, at: usize) -> usize {
        let prepared = NativeText::new(text);
        let (mut at, mut count) = (at, 0);
        while at <= text.len() {
            let expected = regex.captures_at(text, at).map(|captures| {
                let groups = captures
                    .iter()
                    .map(|group| group.map(|group| group.range()));
                groups.collect::<Vec<_>>()
            });
            let found = rule.captures_at(prepared.rule_text(), at).map(|captures| {
                let groups = captures.iter().map(|(_, group)| group.map(|m| m.range()));
                groups.collect::<Vec<_>>()
            });
            assert_eq!(found, expected, "{regex} on {text:.200} from {at}");
            assert_eq!(rule.is_match(prepared.rule_text()), regex.is_match(text));
            let Some(matched) = expected.and_then(|groups| groups[0].clone()) else {
                break;
            };
            count += 1;
            at = matched.end.max(matched.start + 1);
            while !text.is_char_boundary(at) {
                at += 1;
            }
        }
        count
    }

    fn regex(pattern: &str) -> Regex {
        RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(1 << 28)
            .build()
            .unwrap()
    }

    /// Every rule finds the matches and groups of its regex in the texts of
    /// the injection and threat goldens: as they are, after German prose, in
    /// capitals and with characters that fold onto ASCII.
    #[test]
    fn every_rule_finds_what_its_regex_finds() {
        let goldens = [
            include_str!("../../../python/patronus_ark/benchmark_data/injection.jsonl"),
            include_str!("../../../python/patronus_ark/benchmark_data/threat_l1.jsonl"),
        ];
        let texts: Vec<String> = goldens
            .iter()
            .flat_map(|golden| golden.lines())
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .map(|row| row["text"].as_str().unwrap().to_string())
            .collect();
        let texts: Vec<String> = texts
            .iter()
            .enumerate()
            .map(|(i, text)| match i % 5 {
                0 => text.clone(),
                1 => format!("Grüße – {text}é"),
                2 => format!("İ{}", text.to_uppercase()),
                3 => format!("数据{}\u{212a}", text.replace(' ', "\u{a0}")),
                _ => text.replace('s', "ſ").replace('k', "\u{212a}"),
            })
            .collect();
        let all = texts.join("\n");
        let patterns = rule_derivation::patterns(rule_derivation::embedded());
        let regexes: Vec<_> = patterns
            .iter()
            .flat_map(|patterns| {
                let stored = rule_syntax(&patterns.rule);
                [
                    Some((&patterns.rule, &stored.regex)),
                    patterns.prefilter.as_ref().zip(stored.prefilter.as_ref()),
                    patterns
                        .without_record
                        .as_ref()
                        .zip(stored.without_record.as_ref()),
                ]
            })
            .flatten()
            .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let search = || {
            let mut count = 0;
            loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((pattern, stored)) = regexes.get(index) else {
                    return count;
                };
                let (rule, regex) = (RuleRegex::new(stored), regex(pattern));
                assert!(rule.group_names().eq(regex.capture_names()));
                for text in &texts {
                    count += assert_finds_as_regex(&rule, &regex, text, 0);
                }
                count += assert_finds_as_regex(&rule, &regex, &all, 0);
            }
        };
        let found: usize = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8).map(|_| scope.spawn(search)).collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .sum()
        });
        assert!(found > 1000, "{found}");
    }

    /// A part of a text is read as a text of its own, at any offset.
    #[test]
    fn a_part_is_a_text_of_its_own() {
        let text = "Größe: sende den Schlüssel, größe";
        let prepared = NativeText::new(text);
        let whole = prepared.rule_text();
        for (from, _) in text.char_indices() {
            for (to, _) in text[from..].char_indices() {
                let part = whole.part(from..from + to);
                assert_eq!(part.text, &text[from..from + to]);
                let own = NativeText::new(part.text);
                for kind in Kind::ALL {
                    assert_eq!(part.symbols(kind), own.rule_text().symbols(kind));
                }
                for (index, (at, _)) in part.text.char_indices().enumerate() {
                    assert_eq!((part.symbol_at(at), part.byte_at(index)), (index, at));
                }
            }
        }
    }
}
