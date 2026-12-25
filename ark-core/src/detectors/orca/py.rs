// SPDX-License-Identifier: MIT OR Apache-2.0
//! Python `str` semantics the Orca reference relies on: slices and lengths
//! count code points, `split()`/`strip()` use Python's whitespace (which also
//! holds U+001C..U+001F), and `\w` is a letter, a number or `_`.

use std::sync::LazyLock;

use regex::Regex;

use crate::detectors::shell::pyre::PY_WORD;
pub(crate) use crate::detectors::shell::pyre::{is_py_space, py_strip};

/// Python `len(s)`: code points.
pub(crate) fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// The byte offset of code point `n` of `s`, or `s.len()` when it has fewer.
fn byte_at(s: &str, n: usize) -> usize {
    s.char_indices().nth(n).map_or(s.len(), |(index, _)| index)
}

/// Python `s[:n]`.
pub(crate) fn prefix(s: &str, n: usize) -> &str {
    &s[..byte_at(s, n)]
}

/// Python `(s[:n], s[n:])`.
pub(crate) fn split_at_char(s: &str, n: usize) -> (&str, &str) {
    s.split_at(byte_at(s, n))
}

/// Python `s.rstrip()`.
pub(crate) fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(is_py_space)
}

/// Python `s.lstrip()`.
pub(crate) fn py_lstrip(s: &str) -> &str {
    s.trim_start_matches(is_py_space)
}

/// Python `s.split()`: the runs of non-whitespace.
pub(crate) fn py_words(s: &str) -> impl Iterator<Item = &str> {
    s.split(is_py_space).filter(|word| !word.is_empty())
}

/// Runs of Python word characters (letters, numbers, `_`; no marks).
static WORD_RUN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("[{PY_WORD}]{{2,}}")).expect("word run pattern"));

/// scikit-learn's default `token_pattern` `(?u)\b\w\w+\b` with Python's `\w`:
/// every maximal run of at least two word characters.
pub(crate) fn sklearn_tokens(s: &str) -> impl Iterator<Item = &str> {
    WORD_RUN.find_iter(s).map(|m| m.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_count_code_points() {
        assert_eq!(prefix("äöü", 2), "äö");
        assert_eq!(prefix("ab", 5), "ab");
        assert_eq!(split_at_char("äbc", 1), ("ä", "bc"));
        assert_eq!(char_len("€uro"), 4);
    }

    #[test]
    fn split_and_strip_use_python_whitespace() {
        let words: Vec<&str> = py_words(" a\u{1c}b\u{a0}c\n").collect();
        assert_eq!(words, ["a", "b", "c"]);
        assert_eq!(py_rstrip("x \u{1f}"), "x");
        assert_eq!(py_lstrip("\u{1e} x"), "x");
    }

    #[test]
    fn tokens_are_maximal_runs_of_python_word_characters() {
        let tokens: Vec<&str> = sklearn_tokens("a bc d_e2 x\u{301}yz ²³ é").collect();
        // U+0301 (a combining mark) is no word character in Python: it splits `x\u{301}yz`.
        assert_eq!(tokens, ["bc", "d_e2", "yz", "²³"]);
    }
}
