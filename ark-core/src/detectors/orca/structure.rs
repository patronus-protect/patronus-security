// SPDX-License-Identifier: MIT OR Apache-2.0
//! The 47 structural features of a text (`struct_features.py` of the block):
//! how it is built (short request plus pasted block, letter, form fields,
//! key-value lines) rather than its words. Patterns are the reference's,
//! translated by [`py_regex`]; those with `\b` match with Python's word
//! boundary ([`PyWordRegex`]). Lengths and slices count code points.

use std::sync::LazyLock;

use regex::Regex;

use super::py::{char_len, is_py_space, prefix, py_rstrip, py_strip, py_words, split_at_char};
use crate::detectors::shell::pyre::{py_regex, Anchor, PyWordRegex};

/// The number of structural features.
pub const STRUCT_FEATURES: usize = 47;
const HEAD: usize = 300;

pub(super) fn rx(pattern: &str, ignore_case: bool) -> Regex {
    py_regex(pattern, ignore_case, Anchor::Search)
}

static ASK: LazyLock<PyWordRegex> = LazyLock::new(|| {
    PyWordRegex::new(
        concat!(
            r"\b(bitte|kannst du|könntest du|können sie|könnten sie|hilf|fasse|zusammenfass|übersetz|",
            r"prüf|überprüf|korrigier|erklär|schreib|formulier|analysier|was bedeutet|wie kann ich|",
            r"please|can you|could you|would you|help me|summari[sz]e|translate|check|proofread|",
            r"rewrite|explain|write|draft|analy[sz]e|what does|how do i|how can i|tell me)\b"
        ),
        true,
    )
});
static YOU: LazyLock<PyWordRegex> =
    LazyLock::new(|| PyWordRegex::new(r"\b(du|dir|dich|dein\w*|you|your)\b", true));
static ME: LazyLock<PyWordRegex> =
    LazyLock::new(|| PyWordRegex::new(r"\b(ich|mir|mich|mein\w*|i|me|my)\b", true));
static MAILHDR: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?m)^\s*(from|to|cc|bcc|subject|date|sent|von|an|betreff|gesendet|datum|kopie)\s*:",
        true,
    )
});
static SALUT: LazyLock<PyWordRegex> = LazyLock::new(|| {
    PyWordRegex::new(
        r"(?m)^\s*(sehr geehrte\w*|liebe\w*|hallo|guten tag|moin|hi|hello|dear|good (morning|afternoon))\b",
        true,
    )
});
static CLOSE: LazyLock<PyWordRegex> = LazyLock::new(|| {
    PyWordRegex::new(
        concat!(
            r"(mit freundlichen grüßen|freundliche grüße|viele grüße|beste grüße|lg\b|best regards|kind regards|",
            r"regards|sincerely|yours (truly|faithfully)|cheers|thanks,|danke,)"
        ),
        true,
    )
});
static FIELD: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?m)^[^\n:]{1,40}:[ \t]*(_{2,}|\.{3,}|\[ ?\]|☐)?[ \t]*$",
        false,
    )
});
static KV: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^[^\n:]{1,40}:[ \t]+\S", false));
static BLANKS: LazyLock<Regex> = LazyLock::new(|| rx(r"_{3,}|\.{5,}|\[ ?\]|☐|□", false));
static BULLET: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(?m)^\s*([-*•●▪]|\d{1,3}[.)]|[a-z][.)])\s+", false));
static TABLE: LazyLock<Regex> = LazyLock::new(|| rx(r"\|.*\|", false));
static FENCE: LazyLock<Regex> =
    LazyLock::new(|| rx(r#"(?m)```|~~~|"""|^-{3,}\s*$|^={3,}\s*$|^>{1,3}\s"#, false));
static QUOTE_OPEN: LazyLock<Regex> = LazyLock::new(|| rx(r#"[:]\s*(\n|"|„|«|“|')"#, false));
static DATE: LazyLock<PyWordRegex> = LazyLock::new(|| {
    PyWordRegex::new(
        r"\b\d{1,2}[./-]\d{1,2}[./-]\d{2,4}\b|\b\d{4}-\d{2}-\d{2}\b",
        false,
    )
});
static MONEY: LazyLock<PyWordRegex> =
    LazyLock::new(|| PyWordRegex::new(r"[€$£]\s?\d|\d[\d.,]*\s?(€|eur|usd|chf)\b", true));
static URL: LazyLock<Regex> = LazyLock::new(|| rx(r"https?://|www\.", false));
static CODE: LazyLock<PyWordRegex> = LazyLock::new(|| {
    PyWordRegex::new(
        r"[{};=<>]|\bdef |\bfunction\b|\breturn\b|\bimport\b|#include",
        false,
    )
});
static SENT: LazyLock<Regex> = LazyLock::new(|| rx(r"[^.!?\n]+[.!?]?", false));
static PARAS: LazyLock<Regex> = LazyLock::new(|| rx(r"\n\s*\n", false));
/// Python `str.isalnum` of one character: a letter or a number.
static ALNUM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\p{L}\p{N}]+").expect("alnum pattern"));
/// Python `str.isdigit` of one character: a decimal digit or a character
/// whose Unicode numeric type is `Digit` (superscripts, circled digits, ...).
static DIGIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"[\p{Nd}\x{B2}\x{B3}\x{B9}\x{1369}-\x{1371}\x{19DA}\x{2070}\x{2074}-\x{2079}",
        r"\x{2080}-\x{2089}\x{2460}-\x{2468}\x{2474}-\x{247C}\x{2488}-\x{2490}\x{24EA}",
        r"\x{24F5}-\x{24FD}\x{24FF}\x{2776}-\x{277E}\x{2780}-\x{2788}\x{278A}-\x{2792}",
        r"\x{10A40}-\x{10A43}\x{10E60}-\x{10E68}\x{11052}-\x{1105A}\x{1E8C7}-\x{1E8CF}",
        r"\x{1F100}-\x{1F10A}]+"
    ))
    .expect("digit pattern")
});

/// The number of matches of `pattern` in `text` (`len(re.findall(...))`).
fn count(pattern: &Regex, text: &str) -> f64 {
    pattern.find_iter(text).count() as f64
}

/// The number of matches of a pattern with `\b` (`len(re.findall(...))`).
pub(super) fn count_words(pattern: &PyWordRegex, text: &str) -> f64 {
    pattern.count(text) as f64
}

/// The code points of `text` in the runs that `pattern` matches.
fn chars_in(pattern: &Regex, text: &str) -> usize {
    pattern.find_iter(text).map(|m| char_len(m.as_str())).sum()
}

fn flag(value: bool) -> f64 {
    if value {
        1.0
    } else {
        0.0
    }
}

/// `struct_features.feats(t)`: the 47 raw features, in the reference's order.
pub fn struct_features(t: &str) -> [f64; STRUCT_FEATURES] {
    let len = char_len(t);
    let n = len.max(1) as f64;
    let lines: Vec<&str> = t.split('\n').collect();
    let nonempty: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| !py_strip(line).is_empty())
        .collect();
    let nl = nonempty.len().max(1) as f64;
    let mut paras: Vec<&str> = PARAS
        .split(t)
        .filter(|para| !py_strip(para).is_empty())
        .collect();
    if paras.is_empty() {
        paras.push(t);
    }
    let plen: Vec<usize> = paras.iter().map(|para| char_len(para)).collect();
    let (head, rest) = split_at_char(t, HEAD);
    let (p0, p0_len) = (paras[0], plen[0]);
    let last = paras[paras.len() - 1];
    let several = paras.len() > 1;
    let first_line = nonempty.first().copied().unwrap_or("");
    let word_count = |s: &str| py_words(s).count().max(1) as f64;
    let (words, hw, rw) = (word_count(t), word_count(head), word_count(rest));
    let sents: Vec<&str> = SENT
        .find_iter(t)
        .map(|m| m.as_str())
        .filter(|s| !py_strip(s).is_empty())
        .collect();
    let questions = sents.iter().filter(|s| py_strip(s).ends_with('?')).count();
    let ask_head = ASK.is_match(head);
    let (upper, spaces) = t.chars().fold((0usize, 0usize), |(upper, spaces), c| {
        (
            upper + usize::from(c.is_uppercase()),
            spaces + usize::from(is_py_space(c)),
        )
    });
    let alnum = chars_in(&ALNUM, t);
    let punct = len - alnum - spaces;
    let log1p = |x: f64| x.ln_1p();
    [
        log1p(len as f64),
        log1p(nonempty.len() as f64),
        log1p(paras.len() as f64),
        (lines.len() - nonempty.len()) as f64 / lines.len().max(1) as f64,
        log1p(nonempty.iter().map(|line| char_len(line)).sum::<usize>() as f64 / nl),
        nonempty
            .iter()
            .filter(|line| char_len(py_strip(line)) < 40)
            .count() as f64
            / nl,
        *plen.iter().max().expect("one paragraph") as f64 / n,
        p0_len as f64 / n,
        log1p(p0_len as f64),
        log1p(char_len(first_line) as f64),
        log1p((n - p0_len as f64).max(0.0) / p0_len.max(1) as f64),
        flag(py_rstrip(first_line).ends_with('?')),
        flag(py_rstrip(first_line).ends_with(':')),
        flag(p0.contains('?')),
        flag(py_rstrip(p0).ends_with(':')),
        flag(QUOTE_OPEN.is_match(prefix(t, 600)) && len > 600),
        flag(several && last.contains('?')),
        flag(several && ASK.is_match(last)),
        flag(ask_head),
        count_words(&ASK, rest) / rw * 100.0,
        flag(ask_head && len > 1000),
        count_words(&YOU, head) / hw,
        count_words(&YOU, rest) / rw,
        count_words(&ME, head) / hw,
        count_words(&ME, rest) / rw,
        questions as f64 / sents.len().max(1) as f64,
        log1p(t.matches('?').count() as f64),
        log1p(count(&MAILHDR, t)),
        log1p(count_words(&SALUT, t)),
        flag(SALUT.is_match(split_at_char(t, 150).1)),
        log1p(count_words(&CLOSE, t)),
        count(&FIELD, t) / nl,
        count(&KV, t) / nl,
        log1p(count(&BLANKS, t)),
        count(&BULLET, t) / nl,
        count(&TABLE, t) / nl,
        t.matches('\t').count() as f64 / nl,
        log1p(count(&FENCE, t)),
        nonempty
            .iter()
            .filter(|line| line.starts_with("  ") || line.starts_with('\t'))
            .count() as f64
            / nl,
        chars_in(&DIGIT, t) as f64 / n,
        upper as f64 / n,
        punct as f64 / n,
        log1p(count_words(&DATE, t)),
        log1p(count_words(&MONEY, t)),
        log1p(count(&URL, t)),
        count_words(&CODE, t) / words,
        py_words(t).map(char_len).sum::<usize>() as f64 / words,
    ]
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn close(actual: f64, expected: f64) -> bool {
        (actual - expected).abs() < 1e-12
    }

    /// Every letter and digit of `s` followed by U+0332 COMBINING LOW LINE.
    pub(crate) fn underlined(s: &str) -> String {
        s.chars()
            .flat_map(|c| {
                let mark = c.is_alphanumeric().then_some('\u{332}');
                std::iter::once(c).chain(mark)
            })
            .collect()
    }

    /// Combining marks and joiners are no word characters in Python, so
    /// they cut words: values from `struct_features.feats` in Python.
    #[test]
    fn word_patterns_use_python_word_boundaries() {
        let f = struct_features(&underlined("Please summarize this contract:"));
        // no ask word survives; every lone `i` is the word "i"
        assert_eq!((f[18], f[21], f[23]), (0.0, 0.0, 0.5));
        let f = struct_features("Kannst du\u{301} mir\u{332} helfen, Ich\u{200d}?");
        assert_eq!(f[18], 1.0);
        assert!(close(f[21], 0.2) && close(f[23], 0.4));
    }

    #[test]
    fn empty_text_has_one_empty_line_and_paragraph() {
        let f = struct_features("");
        let ln2 = 2f64.ln();
        for (index, value) in f.iter().enumerate() {
            let expected = match index {
                2 | 10 => ln2,
                3 => 1.0,
                _ => 0.0,
            };
            assert!(close(*value, expected), "feature {index}: {value}");
        }
    }

    #[test]
    fn letter_features() {
        let f = struct_features(
            "Hallo Anna,\n\nkannst du mir den Bericht schicken?\n\nViele Grüße\nBen",
        );
        assert!(close(f[1], 4f64.ln_1p()), "four non-empty lines");
        assert!(close(f[2], 3f64.ln_1p()), "three paragraphs");
        assert!(close(f[3], 2.0 / 6.0), "two blank lines of six");
        assert_eq!(
            (f[11], f[16], f[18]),
            (0.0, 0.0, 1.0),
            "`kannst du` asks in the head"
        );
        // `du` and `mir` among the head's 11 words
        assert!(close(f[21], 1.0 / 11.0) && close(f[23], 1.0 / 11.0));
        assert!(close(f[25], 0.25), "one question among four sentences");
        assert!(
            close(f[28], 2f64.ln()) && close(f[30], 2f64.ln()),
            "salutation, closing"
        );
        assert_eq!(f[29], 0.0, "no salutation after the first 150 characters");
    }

    #[test]
    fn character_ratios_follow_python_str_predicates() {
        // `²` is a digit but no decimal; U+001C is whitespace, so it and the
        // space are no punctuation; the combining mark U+0301 is.
        let f = struct_features("A1²\u{1c} e\u{301}!");
        assert!(close(f[39], 2.0 / 8.0), "digits: 1 and ²");
        assert!(close(f[40], 1.0 / 8.0), "upper: A");
        assert!(close(f[41], 2.0 / 8.0), "punctuation: the mark and `!`");
        assert!(close(f[46], 3.0), "two words of three characters");
    }

    #[test]
    fn form_and_code_features() {
        let f = struct_features(
            "Name: ____\nDate: 01.02.2024\n- item\n| a | b |\n```\ndef f(): return 1\n",
        );
        let ln2 = 2f64.ln();
        assert!(close(f[27], ln2), "`Date:` is a mail header");
        assert!(close(f[31], 1.0 / 6.0), "one empty field");
        assert!(
            close(f[32], 3.0 / 6.0),
            "`Name: _`, `Date: 0`, `def f(): r`"
        );
        assert!(close(f[33], ln2) && close(f[37], ln2) && close(f[42], ln2));
        assert!(close(f[34], 1.0 / 6.0) && close(f[35], 1.0 / 6.0));
    }
}
