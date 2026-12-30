// SPDX-License-Identifier: MIT OR Apache-2.0
//! The parts of a text and their cues for `contains_document` (`doc_segments.py`
//! of the block): a request plus something pasted looks different in its head
//! than in its body. Positions count code points, as in Python.

use std::sync::LazyLock;

use super::py::{char_len, is_py_space, py_rstrip, py_strip};
use super::structure::count_words;
use crate::detectors::shell::pyre::PyWordRegex;

/// The number of cues.
pub const CUES: usize = 20;

static ASK: LazyLock<PyWordRegex> = LazyLock::new(|| {
    PyWordRegex::new(
        concat!(
            r"\b(summari[sz]e|translate|rewrite|rephrase|paraphrase|proofread|correct|improve|explain|analy[sz]e|extract|review|check|fix|debug|answer|reply|respond|convert|",
            r"classify|compare|expand|shorten|write|find|list|what|which|how|why|who|when|can you|could you|please|",
            r"fass\w*|zusammen\w*|übersetz\w*|formulier\w*|umschreib\w*|schreib\w*|korrigier\w*|verbesser\w*|erklär\w*|analysier\w*|extrahier\w*|prüf\w*|überprüf\w*|",
            r"beantwort\w*|antwort\w*|erweiter\w*|kürz\w*|liste|welche\w*|was|wie|warum|wer|wann|kannst du|könntest du|können sie|bitte)\b"
        ),
        true,
    )
});
static REF: LazyLock<PyWordRegex> = LazyLock::new(|| {
    PyWordRegex::new(
        concat!(
            r"\b(following|below|above|attached|this (text|article|email|e-mail|code|passage|paragraph|document|contract|letter|message|essay|story|report)|",
            r"folgend\w*|nachfolgend\w*|unten|oben|angehängt\w*|anbei|dies\w* (text|artikel|e-?mail|mail|code|absatz|dokument|vertrag|brief|nachricht|bericht))\b"
        ),
        true,
    )
});

/// Characters that open a quoted block after a colon (`:\s*(?=["“„»'`(])`).
const OPENERS: &str = "\"“„»'`(";
/// Characters that open a pasted body (`body[:1] in "\"“„«'`("`).
const BODY_OPENERS: &str = "\"“„«'`(";
/// Characters that end a sentence before the tail (`[.!?"”“]\s`).
const SENTENCE_ENDS: &str = ".!?\"”“";

/// The end of the head in `p`, the first 500 code points of the stripped
/// text: `re.search(r"\n\s*\n|\n|:\s*(?=[\"“„»'`(])|:\s", p).end()`.
fn head_end(p: &[char]) -> Option<usize> {
    for (i, &c) in p.iter().enumerate() {
        match c {
            // `\n\s*\n` ends after the last newline of the whitespace run, else `\n`.
            '\n' => {
                let mut end = i + 1;
                for (j, &next) in p.iter().enumerate().skip(i + 1) {
                    if !is_py_space(next) {
                        break;
                    }
                    if next == '\n' {
                        end = j + 1;
                    }
                }
                return Some(end);
            }
            ':' => {
                let run = p[i + 1..].iter().take_while(|&&c| is_py_space(c)).count();
                if p.get(i + 1 + run).is_some_and(|c| OPENERS.contains(*c)) {
                    return Some(i + 1 + run);
                }
                if run > 0 {
                    return Some(i + 2);
                }
            }
            _ => {}
        }
    }
    None
}

/// `doc_segments.split(t)`: `[head, body, front, tail]`, where body is the
/// text without the head and front the text without the tail.
pub fn split(t: &str) -> [&str; 4] {
    let s = py_strip(t);
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let byte: Vec<usize> = s
        .char_indices()
        .map(|(index, _)| index)
        .chain([s.len()])
        .collect();
    let window = len.min(500);
    let e = head_end(&chars[..window])
        .filter(|&e| e >= 8)
        .unwrap_or_else(|| {
            // `re.search(r"[.!?:]\s", s[8:500])`
            (8..window)
                .find(|&i| i + 1 < window && ".!?:".contains(chars[i]) && is_py_space(chars[i + 1]))
                .map_or(len.min(200), |i| i + 2)
        });
    // `max(s.rfind("\n", max(0, len(s) - 500)), 0)`
    let mut k = (len.saturating_sub(500)..len)
        .rev()
        .find(|&i| chars[i] == '\n')
        .unwrap_or(0);
    if k == 0 {
        // the end of the last sentence end in the last 300 code points
        k = (len.saturating_sub(300)..len)
            .rev()
            .find(|&i| i + 1 < len && SENTENCE_ENDS.contains(chars[i]) && is_py_space(chars[i + 1]))
            .map_or(len, |i| i + 2);
    }
    [
        &s[..byte[e]],
        py_strip(&s[byte[e]..]),
        py_strip(&s[..byte[k]]),
        py_strip(&s[byte[k]..]),
    ]
}

fn flag(value: bool) -> f64 {
    if value {
        1.0
    } else {
        0.0
    }
}

/// `doc_segments.cues(t)`: the 20 cues of a text and its parts.
pub fn cues(t: &str) -> [f64; CUES] {
    let [head, body, _, tail] = split(t);
    let n = char_len(t).max(1);
    let nf = n as f64;
    let b = char_len(body).max(1) as f64;
    let (head_len, tail_len) = (char_len(head) as f64, char_len(tail) as f64);
    let quotes: usize = "\"“”„«»".chars().map(|q| t.matches(q).count()).sum();
    let newlines = body.matches('\n').count();
    [
        n.min(7000) as f64,
        head_len,
        tail_len,
        head_len / nf,
        tail_len / nf,
        t.matches("\n\n").count() as f64,
        t.matches('\n').count() as f64,
        count_words(&ASK, head),
        count_words(&REF, head),
        flag(py_rstrip(head).ends_with(':')),
        flag(head.contains('?')),
        count_words(&ASK, tail),
        count_words(&REF, tail),
        flag(tail.contains('?')),
        quotes as f64,
        t.matches("```").count() as f64,
        flag(
            body.chars()
                .next()
                .is_some_and(|c| BODY_OPENERS.contains(c)),
        ),
        1000.0 * count_words(&ASK, body) / b,
        1000.0 * body.matches('?').count() as f64 / b,
        body.split('\n').filter(|line| char_len(line) < 60).count() as f64 / (newlines + 1) as f64,
    ]
}

#[cfg(test)]
mod tests {
    use super::super::structure::tests::underlined;
    use super::*;

    /// Ask and reference words with Python's word boundary: values from
    /// `doc_segments.cues` in Python.
    #[test]
    fn cues_use_python_word_boundaries() {
        let text = underlined("Bitte fasse den folgenden Text zusammen:") + "\n\nDer Text.";
        assert_eq!(cues(&text)[7..9], [0.0, 0.0]);
        let text = "Bitte\u{301} fasse den folgenden\u{332} Text zusammen:\n\nDer Text.";
        assert_eq!(cues(text)[7..9], [3.0, 1.0]);
    }

    #[test]
    fn head_ends_at_the_first_break_or_colon() {
        let [head, body, front, tail] =
            split("Summarize this:\n\nThe report says sales rose.\nThanks");
        // `:\s` at the colon comes before the blank line.
        assert_eq!(head, "Summarize this:\n");
        assert_eq!(body, "The report says sales rose.\nThanks");
        assert_eq!(front, "Summarize this:\n\nThe report says sales rose.");
        assert_eq!(tail, "Thanks");
    }

    #[test]
    fn colon_before_a_quote_ends_the_head_at_the_quote() {
        let [head, body, ..] = split("Translate this: \"Guten Morgen\"");
        assert_eq!(head, "Translate this: ");
        assert_eq!(body, "\"Guten Morgen\"");
    }

    #[test]
    fn a_short_head_falls_back_to_the_first_sentence_end() {
        // The newline ends a head shorter than 8 characters: the head runs to
        // the first sentence end after character 8 instead.
        let [head, ..] = split("Hi:\nplease check. The rest follows here");
        assert_eq!(head, "Hi:\nplease check. ");
        // Neither: the first 200 code points.
        let long = "x".repeat(300);
        assert_eq!(split(&long)[0].chars().count(), 200);
    }

    #[test]
    fn tail_without_newline_starts_after_the_last_sentence_end() {
        let [.., front, tail] = split("Ein Satz. Noch einer! Und das Ende");
        assert_eq!(front, "Ein Satz. Noch einer!");
        assert_eq!(tail, "Und das Ende");
        // No sentence end: the tail is empty.
        assert_eq!(split("no end here")[3], "");
    }

    #[test]
    fn positions_count_code_points() {
        let text = format!("{}:\n{}", "ä".repeat(10), "ö".repeat(600));
        let [head, body, ..] = split(&text);
        assert_eq!(head.chars().count(), 12);
        assert_eq!(body.chars().count(), 600);
    }
}
