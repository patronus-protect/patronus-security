// SPDX-License-Identifier: MIT OR Apache-2.0
//! Python `re` patterns on the Rust `regex` crate.
//!
//! The K26 shell-risk reference is written in Python, and the bundle's
//! DefenseClaw rules carry Python patterns. Both are ported verbatim and
//! translated here, so a port never re-spells a pattern by hand. The
//! translation closes the gaps that change results on shell text:
//!
//! - `\s` / `\S`: Python's `str` whitespace also contains U+001C..U+001F.
//! - `\w` / `\W`: Python's word characters are letters, numbers and `_`
//!   (`str.isalnum`), without the marks and connector punctuation Rust adds.
//! - `$` without multiline also matches before a final `\n` in Python.
//! - `\Z` is Rust's `\z`; `{,n}` is `{0,n}`; a `{` that starts no quantifier
//!   is a literal; `\<` / `\>` are literals, not word boundaries.
//! - Inside a class, `[`, `&` and `~` are literals (Rust reads nested classes
//!   and set operations there).
//!
//! `\b` keeps Rust's Unicode word boundary, which differs from Python only
//! next to combining marks, connector punctuation, `No` digits and a few
//! symbols Rust counts as alphabetic; [`PyWordRegex`] matches with Python's
//! boundary where that matters. Look-around,
//! back-references and possessive or atomic groups are refused: the few
//! reference patterns that use them are ported as code.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

/// How a pattern is applied, as in Python's `re.search`, `re.match` and
/// `re.fullmatch`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Anchor {
    Search,
    Match,
    Full,
}

const PY_SPACE: &str = r"\s\x1C-\x1F";
pub(crate) const PY_WORD: &str = r"\p{L}\p{N}_";

/// Compile a Python pattern; `ignore_case` is `re.I`. Panics on a pattern
/// outside the supported subset (all callers pass fixed, tested patterns).
pub(crate) fn py_regex(pattern: &str, ignore_case: bool, anchor: Anchor) -> Regex {
    py_pattern(pattern, ignore_case, anchor)
        .and_then(|full| Regex::new(&full).map_err(|error| error.to_string()))
        .unwrap_or_else(|error| panic!("unsupported Python pattern {pattern:?}: {error}"))
}

/// The `regex` crate pattern of a Python pattern, uncompiled; an error for a
/// pattern outside the supported subset (patterns from data, bundle rules).
pub(crate) fn py_pattern(
    pattern: &str,
    ignore_case: bool,
    anchor: Anchor,
) -> Result<String, String> {
    let body = translate(pattern)?;
    let flags = if ignore_case { "(?i)" } else { "" };
    Ok(match anchor {
        Anchor::Search => format!("{flags}{body}"),
        Anchor::Match => format!(r"{flags}\A(?:{body})"),
        Anchor::Full => format!(r"{flags}\A(?:{body})\z"),
    })
}

/// Translate Python `re` syntax to the equivalent `regex` crate syntax.
fn translate(pattern: &str) -> Result<String, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut multiline = false;
    let mut i = 0;
    // Global inline flags may only open a Python pattern.
    if pattern.starts_with("(?") {
        let flags: String = chars[2..]
            .iter()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        if !flags.is_empty() && chars.get(2 + flags.len()) == Some(&')') {
            if let Some(bad) = flags.chars().find(|c| !matches!(c, 'i' | 'm' | 's' | 'x')) {
                return Err(format!("inline flag {bad}"));
            }
            multiline = flags.contains('m');
            out.push_str(&format!("(?{flags})"));
            i = 3 + flags.len();
        }
    }
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => {
                let next = *chars.get(i + 1).ok_or("trailing backslash")?;
                i += 2;
                match next {
                    's' => out.push_str(&format!("[{PY_SPACE}]")),
                    'S' => out.push_str(&format!("[^{PY_SPACE}]")),
                    'w' => out.push_str(&format!("[{PY_WORD}]")),
                    'W' => out.push_str(&format!("[^{PY_WORD}]")),
                    'Z' => out.push_str(r"\z"),
                    '1'..='9' => return Err("back-reference".to_string()),
                    _ => push_escape(&mut out, next),
                }
            }
            '[' => i = class(&chars, i, &mut out)?,
            '$' => {
                out.push_str(if multiline { "$" } else { r"(?:\n?\z)" });
                i += 1;
            }
            '(' if chars.get(i + 1) == Some(&'?') => {
                // `(?:`, `(?P<name>` and scoped flags `(?i:` pass through.
                match chars.get(i + 2) {
                    Some(c) if *c == ':' || c.is_ascii_alphabetic() => out.push_str("(?"),
                    _ => return Err("look-around or atomic group".to_string()),
                }
                i += 2;
            }
            '{' => {
                let (text, next) = brace(&chars, i);
                out.push_str(&text);
                i = next;
            }
            '}' => {
                out.push_str(r"\}");
                i += 1;
            }
            '*' | '+' | '?' if matches!(chars.get(i + 1), Some('+')) => {
                return Err("possessive quantifier".to_string());
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

/// An escaped character outside the Python shorthand classes.
fn push_escape(out: &mut String, c: char) {
    if c.is_ascii_alphanumeric() {
        // \d \D \b \B \A \n \t \r \f \v \x.. \u.... keep their meaning.
        out.push('\\');
        out.push(c);
    } else {
        out.push_str(&regex::escape(&c.to_string()));
    }
}

/// A `{...}` at `start`: a quantifier when well formed, else a literal brace.
fn brace(chars: &[char], start: usize) -> (String, usize) {
    let close = chars[start..].iter().position(|&c| c == '}');
    if let Some(len) = close {
        let inner: String = chars[start + 1..start + len].iter().collect();
        let (lo, hi) = match inner.split_once(',') {
            Some((lo, hi)) => (lo, Some(hi)),
            None => (inner.as_str(), None),
        };
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        let valid =
            digits(lo) && hi.is_none_or(digits) && !(lo.is_empty() && hi.is_none_or(str::is_empty));
        if valid {
            let lo = if lo.is_empty() { "0" } else { lo };
            let text = match hi {
                Some(hi) => format!("{{{lo},{hi}}}"),
                None => format!("{{{lo}}}"),
            };
            return (text, start + len + 1);
        }
    }
    (r"\{".to_string(), start + 1)
}

/// A character class at `start`; returns the index after its `]`.
fn class(chars: &[char], start: usize, out: &mut String) -> Result<usize, String> {
    let mut i = start + 1;
    out.push('[');
    if chars.get(i) == Some(&'^') {
        out.push('^');
        i += 1;
    }
    // A leading `]` is a literal in Python.
    if chars.get(i) == Some(&']') {
        out.push_str(r"\]");
        i += 1;
    }
    loop {
        let c = *chars.get(i).ok_or("unterminated class")?;
        match c {
            ']' => {
                out.push(']');
                return Ok(i + 1);
            }
            '\\' => {
                let next = *chars.get(i + 1).ok_or("trailing backslash")?;
                i += 2;
                match next {
                    's' => out.push_str(PY_SPACE),
                    'w' => out.push_str(PY_WORD),
                    // A nested class is a union item in Rust.
                    'S' => out.push_str(&format!("[^{PY_SPACE}]")),
                    'W' => out.push_str(&format!("[^{PY_WORD}]")),
                    _ => push_escape(out, next),
                }
            }
            '[' | '&' | '~' => {
                out.push('\\');
                out.push(c);
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
}

/// Characters on which Rust's `\w` and Python's `\w` disagree: marks,
/// connector punctuation but `_`, joiners and alphabetic symbols are word
/// characters in Rust only, `No` numbers (`²`, `½`, `①`) in Python only.
static WORD_MISMATCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"[\w--[{PY_WORD}]]|[[{PY_WORD}]--\w]")).expect("word mismatch class")
});
static PY_WORD_CHAR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\A[{PY_WORD}]\z")).expect("word class"));

/// `text` with each character on which Rust's and Python's `\w` disagree
/// replaced by a stand-in of the same UTF-8 length that both read alike: a
/// letter for a Python word character, a symbol for any other. Rust's `\b`
/// on the result is Python's `\b` on `text`, at the same byte offsets.
/// Borrowed when nothing needs replacing, the usual case.
pub(crate) fn py_word_view(text: &str) -> Cow<'_, str> {
    if text.is_ascii() || !WORD_MISMATCH.is_match(text) {
        return Cow::Borrowed(text);
    }
    let mut view = String::with_capacity(text.len());
    let mut last = 0;
    for found in WORD_MISMATCH.find_iter(text) {
        view.push_str(&text[last..found.start()]);
        let word = PY_WORD_CHAR.is_match(found.as_str());
        // Stand-ins without case and outside every ported pattern's literals:
        // ƻ 㐀 𠀀 are letters, ÷ U+E000 U+F0000 symbols. No mismatching
        // character is ASCII.
        view.push(match (found.len(), word) {
            (2, true) => '\u{1bb}',
            (3, true) => '\u{3400}',
            (_, true) => '\u{20000}',
            (2, false) => '\u{f7}',
            (3, false) => '\u{e000}',
            (_, false) => '\u{f0000}',
        });
        last = found.end();
    }
    view.push_str(&text[last..]);
    Cow::Owned(view)
}

/// A Python `re.search` pattern with `\b` that keeps Python's word boundary:
/// it runs on [`py_word_view`] of the text, so the pattern itself may not
/// spell out a character on which the two `\w` disagree.
pub(crate) struct PyWordRegex(Regex);

impl PyWordRegex {
    /// See [`py_regex`]; panics on an unsupported pattern.
    pub(crate) fn new(pattern: &str, ignore_case: bool) -> Self {
        assert!(
            !WORD_MISMATCH.is_match(pattern),
            "{pattern:?} spells out a character the text view replaces"
        );
        Self(py_regex(pattern, ignore_case, Anchor::Search))
    }

    /// `re.search(pattern, text) is not None`.
    pub(crate) fn is_match(&self, text: &str) -> bool {
        self.0.is_match(&py_word_view(text))
    }

    /// `len(re.findall(pattern, text))`.
    pub(crate) fn count(&self, text: &str) -> usize {
        self.0.find_iter(&py_word_view(text)).count()
    }
}

/// Python `str.isspace()`: Unicode whitespace plus U+001C..U+001F.
pub(crate) fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()` without arguments.
pub(crate) fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_includes_ascii_separators() {
        let rx = py_regex(r"a\sb", false, Anchor::Search);
        assert!(rx.is_match("a\u{1f}b"));
        assert!(!py_regex(r"a\Sb", false, Anchor::Search).is_match("a\u{1c}b"));
        assert!(py_regex(r"[\s;]", false, Anchor::Full).is_match("\u{1d}"));
    }

    #[test]
    fn word_class_is_letters_numbers_underscore() {
        let rx = py_regex(r"\w+", false, Anchor::Full);
        assert!(rx.is_match("ab_9é²"));
        // U+0301 combining acute and U+203F undertie are \w in Rust only.
        assert!(!rx.is_match("a\u{301}"));
        assert!(!rx.is_match("a\u{203f}"));
        assert!(py_regex(r"[\w.-]+", false, Anchor::Full).is_match("a.b-c"));
    }

    #[test]
    fn dollar_matches_before_a_final_newline() {
        let rx = py_regex(r"^foo$", false, Anchor::Search);
        assert!(rx.is_match("foo\n"));
        assert!(!rx.is_match("foo\n\n"));
        let multi = py_regex(r"(?m)^foo$", false, Anchor::Search);
        assert!(multi.is_match("x\nfoo\ny"));
    }

    #[test]
    fn anchors_follow_match_and_fullmatch() {
        assert!(py_regex("a|ab", false, Anchor::Full).is_match("ab"));
        assert!(!py_regex("b", false, Anchor::Match).is_match("ab"));
        assert!(py_regex("b", false, Anchor::Search).is_match("ab"));
    }

    #[test]
    fn literal_braces_brackets_and_escapes() {
        assert!(py_regex(r"\$\{HOME\}", false, Anchor::Full).is_match("${HOME}"));
        assert!(py_regex(r"x{", false, Anchor::Full).is_match("x{"));
        assert!(py_regex(r"a{,2}", false, Anchor::Full).is_match("aa"));
        assert!(py_regex(r"[[&~]+", false, Anchor::Full).is_match("[&~"));
        assert!(py_regex(r"\<x\>", false, Anchor::Full).is_match("<x>"));
        assert!(py_regex(r"[]a]+", false, Anchor::Full).is_match("]a"));
        assert!(py_regex(r#"[\w."`\[\]]+"#, false, Anchor::Full).is_match("a.\"`[]"));
    }

    #[test]
    fn negated_shorthands_inside_classes() {
        let rx = py_regex(r"[^\S\n]+", false, Anchor::Full);
        assert!(rx.is_match(" \t\u{1c}"));
        assert!(!rx.is_match(" \n"));
        assert!(py_regex(r"[\W\d]+", false, Anchor::Full).is_match("-1 "));
        assert!(!py_regex(r"[\W]", false, Anchor::Full).is_match("_"));
    }

    #[test]
    fn ignore_case_and_inline_flags() {
        assert!(py_regex("abc", true, Anchor::Full).is_match("ABC"));
        assert!(py_regex("(?is)a.b", false, Anchor::Full).is_match("A\nB"));
    }

    #[test]
    fn refuses_unsupported_constructs() {
        for pattern in [r"(?<=a)b", r"(?!a)", r"(a)\1", "a++", "(?>a)"] {
            assert!(
                py_pattern(pattern, false, Anchor::Search).is_err(),
                "{pattern}"
            );
        }
    }

    #[test]
    fn word_boundaries_follow_python() {
        // As `re.findall` in Python: marks, the undertie and `ⓐ` are no word
        // characters, `²` and `①` are.
        let words = PyWordRegex::new(r"\b(as|an|x\w|a\wb|du)\b", true);
        assert_eq!(words.count("A\u{332}s\u{332} a\u{332}n\u{332}"), 0);
        assert_eq!(words.count("as an"), 2);
        assert_eq!(words.count("x² a①b"), 2);
        assert_eq!(words.count("du\u{203f}x \u{24d0}du"), 2);
        assert!(words.is_match("du\u{301}"));
        assert!(PyWordRegex::new(r"\bu\b", false).is_match("d\u{301}u\u{301}"));
        // Only mismatching characters change, at the same byte length.
        let text = "Grüße ½ a\u{332} 𝟙 \u{1d167}ok";
        let view = py_word_view(text);
        assert_eq!(view.len(), text.len());
        assert_eq!(view, "Grüße ƻ a÷ 𝟙 \u{f0000}ok");
        assert!(matches!(py_word_view("Grüße"), Cow::Borrowed(_)));
        let spelled = std::panic::catch_unwind(|| PyWordRegex::new(r"\bx²\b", false));
        assert!(spelled.is_err());
    }

    #[test]
    fn strip_matches_python() {
        assert_eq!(py_strip("\u{1c} a \u{a0}"), "a");
    }
}
