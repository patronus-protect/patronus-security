// SPDX-License-Identifier: MIT OR Apache-2.0
//! Necessary lexical conditions only; the original matcher still decides.
use super::anchor_syntax::{is_spacing, LiteralGate};
use super::lexical_anchors::{AnchorPresence, LexicalAnchorScanner};
use super::rule_syntax::{LongestMatch, RuleSyntax, RUN_KINDS};

/// Where the matches of a regex rule can lie: every match holds one of the
/// automaton `words` ([`RuleSyntax::words`]) and one word of each `partners`
/// set, and is at most as long as `longest` says for the text's [`TextRuns`].
#[derive(Debug, Clone)]
pub(crate) struct WordBound {
    pub words: Vec<usize>,
    pub partners: Vec<Vec<usize>>,
    pub longest: LongestMatch,
}

/// The longest run of each kind ([`RUN_KINDS`]) in a text, in bytes.
pub(crate) type TextRuns = [usize; RUN_KINDS];

/// The longest runs of `text` ([`TextRuns`]), in one pass.
pub(crate) fn text_runs(text: &str) -> TextRuns {
    let (mut longest, mut run) = ([0; RUN_KINDS], [0; RUN_KINDS]);
    for c in text.chars() {
        // The run kinds, with one word and spacing check.
        let (word, spacing) = (regex_syntax::is_word_character(c), is_spacing(c));
        let kinds = [spacing, word, !word, word || spacing || c == ',', c != '\n'];
        for kind in 0..RUN_KINDS {
            if kinds[kind] {
                run[kind] += c.len_utf8();
                longest[kind] = longest[kind].max(run[kind]);
            } else {
                run[kind] = 0;
            }
        }
    }
    longest
}

impl WordBound {
    /// The bound of a rule with necessary words and a longest match.
    pub fn of(rule: &RuleSyntax) -> Option<Self> {
        let longest = rule.longest?;
        let scanner = LexicalAnchorScanner::shared();
        let in_automaton = |set: &Vec<String>| -> Option<Vec<usize>> {
            set.iter().map(|word| scanner.word_index(word)).collect()
        };
        Some(Self {
            words: in_automaton(&rule.words).filter(|words| !words.is_empty())?,
            partners: rule.partners.iter().filter_map(in_automaton).collect(),
            longest,
        })
    }

    /// The longest match in `text` with longest runs `runs`, in bytes.
    pub(crate) fn max_len(&self, runs: &TextRuns) -> usize {
        self.longest
            .runs
            .iter()
            .zip(runs)
            .fold(self.longest.fixed, |len, (count, run)| {
                len.saturating_add(count.saturating_mul(*run))
            })
    }
}

#[derive(Debug, Clone, Default)]
pub enum AnchorGate {
    #[default]
    Always,
    Present(Vec<usize>),
    /// One of these words of the anchor automaton occurs.
    Words(Vec<usize>),
    All(Vec<Self>),
    Any(Vec<Self>),
}

impl AnchorGate {
    pub fn regex(pattern: &str, case_insensitive: bool) -> Self {
        regex_syntax::ParserBuilder::new()
            .case_insensitive(case_insensitive)
            .build()
            .parse(pattern)
            .map(|hir| Self::of(&LiteralGate::of(&hir)))
            .unwrap_or(Self::Always)
    }

    /// The gate on the literals of a pattern.
    pub(crate) fn of(literals: &LiteralGate) -> Self {
        match literals {
            LiteralGate::Always => Self::Always,
            LiteralGate::Literal(word) => Self::literal(word),
            LiteralGate::All(gates) => Self::all(gates.iter().map(Self::of).collect()),
            LiteralGate::Any(gates) => Self::any(gates.iter().map(Self::of).collect()),
        }
    }

    pub fn literals<'a>(words: impl IntoIterator<Item = &'a str>) -> Self {
        Self::any(words.into_iter().map(Self::literal).collect())
    }

    fn literal(word: &str) -> Self {
        let indices = LexicalAnchorScanner::shared().indices_in_literal(word);
        if indices.is_empty() {
            Self::Always
        } else {
            Self::Present(indices)
        }
    }

    /// A gate on the words of [`necessary_words`] (in the anchor automaton);
    /// unconditional without them.
    pub fn words(words: &[String]) -> Self {
        let scanner = LexicalAnchorScanner::shared();
        let indices: Option<Vec<usize>> = words.iter().map(|w| scanner.word_index(w)).collect();
        match indices {
            Some(indices) if !indices.is_empty() => Self::Words(indices),
            _ => Self::Always,
        }
    }

    pub fn all(gates: Vec<Self>) -> Self {
        let mut gates: Vec<_> = gates
            .into_iter()
            .filter(|g| !g.is_unconditional())
            .collect();
        match gates.len() {
            0 => Self::Always,
            1 => gates.pop().unwrap(),
            _ => Self::All(gates),
        }
    }

    pub fn any(mut gates: Vec<Self>) -> Self {
        if gates.is_empty() || gates.iter().any(Self::is_unconditional) {
            Self::Always
        } else if gates.len() == 1 {
            gates.pop().unwrap()
        } else {
            Self::Any(gates)
        }
    }

    pub fn is_unconditional(&self) -> bool {
        matches!(self, Self::Always)
    }

    /// Least number of anchors that every allowed input contains: one per
    /// required literal, the cheapest branch of an alternation.
    pub fn required_anchors(&self) -> usize {
        match self {
            Self::Always => 0,
            Self::Present(_) => 1,
            Self::Words(_) => 0,
            Self::All(gates) => gates.iter().map(Self::required_anchors).sum(),
            Self::Any(gates) => gates.iter().map(Self::required_anchors).min().unwrap_or(0),
        }
    }

    pub fn allows(&self, presence: &AnchorPresence) -> bool {
        match self {
            Self::Always => true,
            Self::Present(indices) => indices.iter().any(|&i| presence.contains_index(i)),
            Self::Words(words) => words.iter().any(|&w| presence.contains_word(w)),
            Self::All(gates) => gates.iter().all(|gate| gate.allows(presence)),
            Self::Any(gates) => gates.iter().any(|gate| gate.allows(presence)),
        }
    }
}

/// The word bound of a rule that is in no catalogue.
#[cfg(test)]
pub(crate) fn bound_of(pattern: &str) -> Option<WordBound> {
    let catalog = serde_json::json!({ "rules": [{ "pattern": pattern }] }).to_string();
    WordBound::of(&super::rule_derivation::derive([catalog.as_str()]).rules[pattern])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_other_required_parts_of_a_rule_are_its_partner_words() {
        let pattern = r"(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior)\s+instructions";
        let bound = bound_of(pattern).unwrap();
        let scanner = LexicalAnchorScanner::shared();
        assert_eq!(bound.words, [scanner.word_index("instructions").unwrap()]);
        let runs = text_runs("ignore  all");
        assert_eq!(bound.max_len(&runs), bound.longest.fixed + 3 * 2);
        let index = |word: &str| scanner.word_index(word);
        // Every partner set is a required part other than the rule's words;
        // a word outside the automaton drops only its own set.
        for set in &bound.partners {
            assert!(set.iter().all(|word| !bound.words.contains(word)));
        }
        let partner_words: Vec<usize> = bound.partners.concat();
        for word in ["ignore", "disregard", "previous", "prior"] {
            if let Some(word) = index(word) {
                assert!(partner_words.contains(&word), "{word}");
            }
        }
        assert!(!bound.partners.is_empty());
    }

    #[test]
    fn required_bilingual_anchors_preserve_unicode_and_spacing_matches() {
        let pattern = r"(?i)(?:ignore|ignoriere)\s+(?:instructions|regeln)";
        let regex = regex::Regex::new(pattern).unwrap();
        let gate = AnchorGate::regex(pattern, false);
        assert!(!gate.is_unconditional());
        for text in [
            "IGNORE\tINSTRUCTIONS",
            "Ignoriere\nRegeln",
            "ignore inſtructions",
        ] {
            assert!(regex.is_match(text), "{text}");
            let prepared = crate::threat::NativeText::new(text);
            assert!(gate.allows(prepared.anchors()), "{text}");
        }
        let prepared = crate::threat::NativeText::new("a quiet afternoon");
        assert!(!gate.allows(prepared.anchors()));
    }

    #[test]
    fn unknown_alternatives_and_optional_words_cannot_be_required() {
        for pattern in [r"(?:ignore|xyzzy)\d+", r"(?:ignore)?\d+", r"\d{4}-\d{4}"] {
            assert!(
                AnchorGate::regex(pattern, false).is_unconditional(),
                "{pattern}"
            );
        }
    }

    #[test]
    fn required_anchors_count_literals_and_take_the_cheapest_branch() {
        let two = AnchorGate::all(vec![
            AnchorGate::Present(vec![0]),
            AnchorGate::Present(vec![1]),
        ]);
        assert_eq!(two.required_anchors(), 2);
        let gate = AnchorGate::regex(r"(?:ignore|ignoriere)\s+(?:instructions|regeln)", true);
        assert!(gate.required_anchors() >= 1);
        assert_eq!(
            AnchorGate::regex(r"\d{4}-\d{4}", true).required_anchors(),
            0
        );
        let any = AnchorGate::any(vec![
            AnchorGate::regex(r"ignore\s+instructions", true),
            AnchorGate::regex(r"ignore", true),
        ]);
        assert_eq!(any.required_anchors(), 1);
    }

    #[test]
    fn synonym_presence_does_not_require_a_rule_match() {
        let text = "Bitte außer Acht lassen. Please discard.";
        let signals = LexicalAnchorScanner::shared().scan(text);
        assert!(signals.contains(&"injection.io_override"));
        let regex = regex::Regex::new(r"(?i)ignore\s+instructions").unwrap();
        assert!(!regex.is_match(text));
    }
}
