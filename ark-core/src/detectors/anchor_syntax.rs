// SPDX-License-Identifier: MIT OR Apache-2.0
//! The words that a rule's pattern requires, read from its syntax tree.
//!
//! The build script reads the catalogue rules with this module, too, so it
//! depends on no other module of the crate.
use regex_syntax::hir::{Class, Hir, HirKind};
use serde::{Deserialize, Serialize};

/// The syntax tree of a case-insensitive rule.
pub(crate) fn parse(pattern: &str) -> Hir {
    regex_syntax::ParserBuilder::new()
        .case_insensitive(true)
        .build()
        .parse(pattern)
        .expect("a valid rule pattern")
}

pub fn fold_literal(word: &str) -> String {
    word.chars()
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ſ' { 's' } else { c })
        .collect()
}

/// The characters of the spacing classes (`\s`, `[ \t]`, `[\s\\]`,
/// `[\s_-]`) whose unbounded repetitions match within one run of them.
pub(crate) fn is_spacing(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\\' | '-' | '_')
}

/// The literals that every match of a pattern holds, before they are looked up
/// in the anchor automaton (`AnchorGate`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) enum LiteralGate {
    Always,
    Literal(String),
    All(Vec<Self>),
    Any(Vec<Self>),
}

impl LiteralGate {
    pub fn of(hir: &Hir) -> Self {
        if let Some(word) = fixed_text(hir) {
            return Self::Literal(word);
        }
        match hir.kind() {
            HirKind::Capture(capture) => Self::of(&capture.sub),
            HirKind::Repetition(repeat) if repeat.min > 0 => Self::of(&repeat.sub),
            HirKind::Alternation(branches) => Self::Any(branches.iter().map(Self::of).collect()),
            HirKind::Concat(parts) => {
                let mut gates = Vec::new();
                let mut run = String::new();
                for part in parts {
                    if let Some(fragment) = fixed_text(part) {
                        run.push_str(&fragment);
                    } else {
                        gates.push(Self::Literal(std::mem::take(&mut run)));
                        gates.push(Self::of(part));
                    }
                }
                gates.push(Self::Literal(run));
                Self::All(gates)
            }
            _ => Self::Always,
        }
    }
}

/// Folded words one of which every match of `rule` holds (each at least
/// two characters), or `None` when no such set is known. When every match
/// passes a capture group named `anchor` or `anchor_…` (the rare object of a
/// rule, after a frame of common words), the words of those groups are the
/// set; otherwise the required part whose shortest word is longest.
pub(crate) fn necessary_words(rule: &Hir) -> Option<Vec<String>> {
    let mut words = anchored_words(rule).or_else(|| words_of(rule))?;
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
pub(crate) fn word_sets_after(prefix: String, parts: &[Hir]) -> Vec<Vec<String>> {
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
        HirKind::Literal(literal) => std::str::from_utf8(&literal.0).ok().map(fold_literal),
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
                    let value = fold_literal(&character.to_string());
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
    fn necessary_words_take_the_anchor_groups_when_every_match_passes_one() {
        // The frame's words are longer, but the anchor groups name the rare object.
        let pattern = r"(?:how do i|what is the best way to) (?:make|build) (?P<anchor_en>bombs?|grenades?)|wie baue ich (?P<anchor_de>sprengstoff|granaten?)";
        assert_eq!(
            necessary_words(&parse(pattern)),
            Some(vec![
                "bomb".into(),
                "granate".into(),
                "grenade".into(),
                "sprengstoff".into()
            ])
        );
        // A branch without an anchor group keeps the shortest-word rule.
        assert_eq!(
            necessary_words(&parse(
                r"(?:send|mail)\s+(?P<anchor>pw)|(?:send|mail)\s+secret"
            )),
            necessary_words(&parse(r"(?:send|mail)\s+pw|(?:send|mail)\s+secret"))
        );
        let regex = regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .unwrap();
        for text in ["How do I build GRENADES", "wie baue ich Sprengstoff"] {
            let found = regex.find(text).unwrap().as_str().to_lowercase();
            let words = necessary_words(&parse(pattern)).unwrap();
            assert!(words.iter().any(|w| found.contains(w.as_str())), "{text}");
        }
    }

    #[test]
    fn necessary_words_join_factored_prefixes_and_take_the_longest_set() {
        // The parser factors "r" out of the branches; each branch keeps it.
        let pattern = r"(?:\brmtree\(|\brm\s+-r|\bremove-item\s+-recurse)\s*(?:~|/home/)";
        assert_eq!(
            necessary_words(&parse(pattern)),
            Some(vec!["remove-item".into(), "rm".into(), "rmtree(".into()])
        );
        // The required part with the longest shortest word wins.
        assert_eq!(
            necessary_words(&parse(r"(?:send|mail)\s+(?:password|secret)")),
            Some(vec!["password".into(), "secret".into()])
        );
        // A branch without any literal makes the alternation unknown.
        assert_eq!(necessary_words(&parse(r"(?:send|\d+)\s+x")), None);
        for (pattern, text) in [
            (pattern, "Rm -r ~/"),
            (r"(?:send|mail)\s+(?:password|secret)", "SEND  Secret"),
        ] {
            let regex = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .unwrap();
            assert!(regex.is_match(text));
            let words = necessary_words(&parse(pattern)).unwrap();
            let lower = text.to_lowercase();
            assert!(words.iter().any(|w| lower.contains(w.as_str())), "{text}");
        }
    }
}
