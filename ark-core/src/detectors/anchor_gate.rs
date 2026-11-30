// SPDX-License-Identifier: MIT OR Apache-2.0
//! Necessary lexical conditions only; the original matcher still decides.
use regex_syntax::hir::{Class, Hir, HirKind};

use super::lexical_anchors::{AnchorPresence, LexicalAnchorScanner};

/// Where the matches of a regex rule can lie: every match holds one of the
/// automaton `words` (its [`necessary_words`]) and one word of each
/// `partners` set (the words of its other required parts), and is at most
/// `fixed + Σ runs[k] × r[k]` bytes long, `r` the text's longest runs
/// ([`TextRuns`]).
#[derive(Debug, Clone)]
pub(crate) struct WordBound {
    pub words: Vec<usize>,
    pub partners: Vec<Vec<usize>>,
    pub fixed: usize,
    pub runs: [usize; RUN_KINDS],
}

/// The kinds of character runs an unbounded repetition is bounded by, in
/// the order [`run_kind`] tries them: of [`is_spacing`] characters, of word
/// characters (`\w`), of other characters (`\W`), of words, spacing and
/// commas (a phrase), and of characters other than a line feed (one line).
pub(crate) const RUN_KINDS: usize = 5;

/// The longest run of each kind ([`RUN_KINDS`]) in a text, in bytes.
pub(crate) type TextRuns = [usize; RUN_KINDS];

/// Per run kind, the characters of its runs.
const RUN_TESTS: [fn(char) -> bool; RUN_KINDS] = [
    is_spacing,
    regex_syntax::is_word_character,
    |c| !regex_syntax::is_word_character(c),
    |c| regex_syntax::is_word_character(c) || is_spacing(c) || c == ',',
    |c| c != '\n',
];

/// The longest runs of `text` ([`TextRuns`]), in one pass.
pub(crate) fn text_runs(text: &str) -> TextRuns {
    let (mut longest, mut run) = ([0; RUN_KINDS], [0; RUN_KINDS]);
    for c in text.chars() {
        // The tests of [`RUN_TESTS`], with one word and spacing check.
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
    /// The longest match in `text` with longest runs `runs`, in bytes.
    pub(crate) fn max_len(&self, runs: &TextRuns) -> usize {
        self.runs
            .iter()
            .zip(runs)
            .fold(self.fixed, |len, (count, run)| {
                len.saturating_add(count.saturating_mul(*run))
            })
    }
}

/// The characters of the spacing classes (`\s`, `[ \t]`, `[\s\\]`,
/// `[\s_-]`) whose unbounded repetitions match within one run of them.
pub(crate) fn is_spacing(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\\' | '-' | '_')
}

pub(crate) fn word_bound(pattern: &str, words: &[String]) -> Option<WordBound> {
    let hir = regex_syntax::ParserBuilder::new()
        .case_insensitive(true)
        .build()
        .parse(pattern)
        .ok()?;
    let (fixed, runs) = longest_match(&hir)?;
    let scanner = LexicalAnchorScanner::shared();
    let in_automaton = |set: &[String]| -> Option<Vec<usize>> {
        set.iter().map(|word| scanner.word_index(word)).collect()
    };
    let words = in_automaton(words).filter(|words| !words.is_empty())?;
    let mut partners: Vec<Vec<usize>> = word_sets_after(String::new(), std::slice::from_ref(&hir))
        .iter()
        .filter_map(|set| {
            let mut set = set.clone();
            set.sort();
            set.dedup();
            in_automaton(&set)
        })
        .filter(|set| set.iter().all(|word| !words.contains(word)))
        .collect();
    partners.sort();
    partners.dedup();
    Some(WordBound {
        words,
        partners,
        fixed,
        runs,
    })
}

/// The longest match of `hir` in bytes as `(fixed, runs)` of [`WordBound`];
/// `None` when a repetition of a class that holds a line feed is unbounded.
fn longest_match(hir: &Hir) -> Option<(usize, TextRuns)> {
    let add = |(f1, r1): (usize, TextRuns), (f2, r2): (usize, TextRuns)| {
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
            .map(|hir| Self::from_hir(&hir))
            .unwrap_or(Self::Always)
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

    fn from_hir(hir: &Hir) -> Self {
        if let Some(word) = fixed_text(hir) {
            return Self::literal(&word);
        }
        match hir.kind() {
            HirKind::Capture(capture) => Self::from_hir(&capture.sub),
            HirKind::Repetition(repeat) if repeat.min > 0 => Self::from_hir(&repeat.sub),
            HirKind::Alternation(branches) => {
                Self::any(branches.iter().map(Self::from_hir).collect())
            }
            HirKind::Concat(parts) => {
                let mut gates = Vec::new();
                let mut run = String::new();
                for part in parts {
                    if let Some(fragment) = fixed_text(part) {
                        run.push_str(&fragment);
                    } else {
                        gates.push(Self::literal(&run));
                        run.clear();
                        gates.push(Self::from_hir(part));
                    }
                }
                gates.push(Self::literal(&run));
                Self::all(gates)
            }
            _ => Self::Always,
        }
    }
}

/// Folded words one of which every match of `pattern` holds (each at least
/// two characters), or `None` when no such set is known. When every match
/// passes a capture group named `anchor` or `anchor_…` (the rare object of a
/// rule, after a frame of common words), the words of those groups are the
/// set; otherwise the required part whose shortest word is longest.
pub fn necessary_words(pattern: &str, case_insensitive: bool) -> Option<Vec<String>> {
    let hir = regex_syntax::ParserBuilder::new()
        .case_insensitive(case_insensitive)
        .build()
        .parse(pattern)
        .ok()?;
    let mut words = anchored_words(&hir).or_else(|| words_of(&hir))?;
    words.sort();
    words.dedup();
    Some(words)
}

const MIN_WORD_CHARS: usize = 2;

/// The words of the `anchor…` capture groups when every match passes one:
/// a required part of a concatenation, a mandatory repetition or every branch
/// of an alternation.
fn anchored_words(hir: &Hir) -> Option<Vec<String>> {
    match hir.kind() {
        HirKind::Capture(capture)
            if capture
                .name
                .as_deref()
                .is_some_and(|name| name == "anchor" || name.starts_with("anchor_")) =>
        {
            words_of(&capture.sub).filter(|words| !words.is_empty())
        }
        HirKind::Capture(capture) => anchored_words(&capture.sub),
        HirKind::Concat(parts) => parts.iter().find_map(anchored_words),
        HirKind::Repetition(repeat) if repeat.min > 0 => anchored_words(&repeat.sub),
        HirKind::Alternation(branches) => branches
            .iter()
            .map(anchored_words)
            .collect::<Option<Vec<_>>>()
            .map(|sets| sets.concat()),
        _ => None,
    }
}

fn words_of(hir: &Hir) -> Option<Vec<String>> {
    words_after(String::new(), std::slice::from_ref(hir))
}

/// Words of the concatenation of the literal `prefix` and `parts`: of the
/// sets of its required parts ([`word_sets_after`]) the one whose shortest
/// word is longest (fewest chance hits).
fn words_after(prefix: String, parts: &[Hir]) -> Option<Vec<String>> {
    let shortest = |set: &Vec<String>| set.iter().map(|w| w.chars().count()).min();
    let mut best: Option<Vec<String>> = None;
    for candidate in word_sets_after(prefix, parts) {
        if best
            .as_ref()
            .is_none_or(|b| shortest(&candidate) > shortest(b))
        {
            best = Some(candidate);
        }
    }
    best
}

/// Per required part of the concatenation of the literal `prefix` and
/// `parts`, in order, a non-empty set of words one of which every match
/// holds in that part. The parser factors common prefixes out of
/// alternations ("r(?:m…|emove-item…)"), so a literal run before an
/// alternation joins each of its branches.
fn word_sets_after(prefix: String, parts: &[Hir]) -> Vec<Vec<String>> {
    let long_enough = |word: &str| word.chars().count() >= MIN_WORD_CHARS;
    let mut sets = Vec::new();
    let mut consider = |candidate: Option<Vec<String>>| {
        if let Some(candidate) = candidate.filter(|set| !set.is_empty()) {
            sets.push(candidate);
        }
    };
    let mut run = prefix;
    let mut stack: Vec<&Hir> = parts.iter().rev().collect();
    while let Some(part) = stack.pop() {
        if let Some(fragment) = fixed_text(part) {
            run.push_str(&fragment);
            continue;
        }
        match part.kind() {
            HirKind::Capture(capture) => {
                stack.push(&capture.sub);
                continue;
            }
            HirKind::Concat(inner) => {
                stack.extend(inner.iter().rev());
                continue;
            }
            HirKind::Alternation(branches) if !run.is_empty() => consider(
                branches
                    .iter()
                    .map(|branch| words_after(run.clone(), std::slice::from_ref(branch)))
                    .collect::<Option<Vec<_>>>()
                    .map(|sets| sets.concat()),
            ),
            _ => {}
        }
        consider(long_enough(&run).then(|| vec![run.clone()]));
        run.clear();
        consider(match part.kind() {
            HirKind::Repetition(repeat) if repeat.min > 0 => words_of(&repeat.sub),
            HirKind::Alternation(branches) => branches
                .iter()
                .map(words_of)
                .collect::<Option<Vec<_>>>()
                .map(|sets| sets.concat()),
            _ => None,
        });
    }
    consider(long_enough(&run).then_some(vec![run]));
    sets
}

// Return an exact string only when every alternative has the same lexical
// spelling after our case normalization. Variable classes/repetitions break
// literal runs; optional words can never become mandatory anchors.
fn fixed_text(hir: &Hir) -> Option<String> {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Some(String::new()),
        HirKind::Literal(literal) => std::str::from_utf8(&literal.0)
            .ok()
            .map(super::lexical_anchors::fold_literal),
        HirKind::Capture(capture) => fixed_text(&capture.sub),
        HirKind::Concat(parts) => parts
            .iter()
            .map(fixed_text)
            .collect::<Option<Vec<_>>>()
            .map(|v| v.concat()),
        HirKind::Class(Class::Unicode(class)) => {
            let mut spelling = None;
            let mut count = 0;
            for range in class.ranges() {
                for codepoint in range.start() as u32..=range.end() as u32 {
                    count += 1;
                    if count > 8 {
                        return None;
                    }
                    let character = char::from_u32(codepoint)?;
                    let value = super::lexical_anchors::fold_literal(&character.to_string());
                    if spelling.as_ref().is_some_and(|previous| previous != &value) {
                        return None;
                    }
                    spelling = Some(value);
                }
            }
            spelling
        }
        HirKind::Repetition(repeat) if repeat.max == Some(repeat.min) && repeat.min <= 32 => {
            fixed_text(&repeat.sub).map(|s| s.repeat(repeat.min as usize))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_runs_and_lines_bound_unbounded_repetitions() {
        let words = |pattern: &str| necessary_words(pattern, true).unwrap();
        let bound = |pattern: &str| word_bound(pattern, &words(pattern));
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
        assert_eq!(text_runs(text), [5, 6, 5, 18, 15]);
        // The one-pass runs agree with the run tests.
        for c in "aZ9_ \t\n-\\,.;ä€\u{a0}\u{2028}".chars() {
            let runs = text_runs(&c.to_string());
            for (kind, test) in RUN_TESTS.iter().enumerate() {
                assert_eq!(runs[kind] > 0, test(c), "{c:?} {kind}");
            }
        }
        assert_eq!(line.max_len(&text_runs(text)), line.fixed + 2 * 15);
    }

    #[test]
    fn the_other_required_parts_of_a_rule_are_its_partner_words() {
        let pattern = r"(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior)\s+instructions";
        let words = necessary_words(pattern, true).unwrap();
        assert_eq!(words, vec!["instructions".to_string()]);
        let bound = word_bound(pattern, &words).unwrap();
        let scanner = LexicalAnchorScanner::shared();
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
    fn necessary_words_take_the_anchor_groups_when_every_match_passes_one() {
        // The frame's words are longer, but the anchor groups name the rare object.
        let pattern = r"(?:how do i|what is the best way to) (?:make|build) (?P<anchor_en>bombs?|grenades?)|wie baue ich (?P<anchor_de>sprengstoff|granaten?)";
        assert_eq!(
            necessary_words(pattern, true),
            Some(vec![
                "bomb".into(),
                "granate".into(),
                "grenade".into(),
                "sprengstoff".into()
            ])
        );
        // A branch without an anchor group keeps the shortest-word rule.
        assert_eq!(
            necessary_words(
                r"(?:send|mail)\s+(?P<anchor>pw)|(?:send|mail)\s+secret",
                true
            ),
            necessary_words(r"(?:send|mail)\s+pw|(?:send|mail)\s+secret", true)
        );
        let regex = regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .unwrap();
        for text in ["How do I build GRENADES", "wie baue ich Sprengstoff"] {
            let found = regex.find(text).unwrap().as_str().to_lowercase();
            let words = necessary_words(pattern, true).unwrap();
            assert!(words.iter().any(|w| found.contains(w.as_str())), "{text}");
        }
    }

    #[test]
    fn necessary_words_join_factored_prefixes_and_take_the_longest_set() {
        // The parser factors "r" out of the branches; each branch keeps it.
        let pattern = r"(?:\brmtree\(|\brm\s+-r|\bremove-item\s+-recurse)\s*(?:~|/home/)";
        assert_eq!(
            necessary_words(pattern, true),
            Some(vec!["remove-item".into(), "rm".into(), "rmtree(".into()])
        );
        // The required part with the longest shortest word wins.
        assert_eq!(
            necessary_words(r"(?:send|mail)\s+(?:password|secret)", true),
            Some(vec!["password".into(), "secret".into()])
        );
        // A branch without any literal makes the alternation unknown.
        assert_eq!(necessary_words(r"(?:send|\d+)\s+x", true), None);
        for (pattern, text) in [
            (pattern, "Rm -r ~/"),
            (r"(?:send|mail)\s+(?:password|secret)", "SEND  Secret"),
        ] {
            let regex = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .unwrap();
            assert!(regex.is_match(text));
            let words = necessary_words(pattern, true).unwrap();
            let lower = text.to_lowercase();
            assert!(words.iter().any(|w| lower.contains(w.as_str())), "{text}");
        }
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
