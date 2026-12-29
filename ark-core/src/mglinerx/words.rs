// SPDX-License-Identifier: MIT OR Apache-2.0
//! The words mGLiNERx scores: `han_kana_v1` of the reference loader. Words are runs of word
//! characters (joined by `-` or `_`) or single other non-space characters, as GLiNER's
//! whitespace splitter `\w+(?:[-_]\w+)*|\S` with Python's Unicode classes; every Han, Kana or
//! iteration-mark character is a word of its own.
use regex::Regex;
use std::{ops::Range, sync::LazyLock};

/// GLiNER's whitespace splitter. Python's `\w` is a letter, number or `_` and its `\s` also
/// holds the separators U+001C..U+001F, which Rust's `\s` does not.
static BASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\p{L}\p{N}_]+(?:[-_][\p{L}\p{N}_]+)*|[^\s\x1c-\x1f]")
        .expect("the mGLiNERx word pattern compiles")
});

/// Han, Hiragana, Katakana and the iteration mark U+3005, as the reference splitter's `is_cjk`.
pub fn is_cjk(value: char) -> bool {
    matches!(
        u32::from(value),
        0x3040..=0x30ff
            | 0x3400..=0x4dbf
            | 0x4e00..=0x9fff
            | 0xf900..=0xfaff
            | 0xff66..=0xff9d
            | 0x20000..=0x2fa1f
            | 0x30000..=0x323af
            | 0x3005
    )
}

/// The words of `text` as byte ranges, in text order.
pub fn split(text: &str) -> Vec<Range<usize>> {
    let mut words = Vec::new();
    for matched in BASE.find_iter(text) {
        let (word, start) = (matched.as_str(), matched.start());
        let mut last = 0;
        for (index, value) in word.char_indices() {
            if is_cjk(value) {
                if last < index {
                    push_base(&mut words, &word[last..index], start + last);
                }
                let end = index + value.len_utf8();
                words.push(start + index..start + end);
                last = end;
            }
        }
        if last < word.len() {
            push_base(&mut words, &word[last..], start + last);
        }
    }
    words
}

fn push_base(words: &mut Vec<Range<usize>>, text: &str, offset: usize) {
    words.extend(
        BASE.find_iter(text)
            .map(|matched| offset + matched.start()..offset + matched.end()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<&str> {
        split(text).into_iter().map(|range| &text[range]).collect()
    }

    #[test]
    fn words_join_hyphens_and_underscores_and_split_other_symbols() {
        assert_eq!(
            words("Call Jean-Luc at +1 555-0100, ok? snake_case_id!"),
            [
                "Call",
                "Jean-Luc",
                "at",
                "+",
                "1",
                "555-0100",
                ",",
                "ok",
                "?",
                "snake_case_id",
                "!"
            ]
        );
        assert_eq!(words("a--b"), ["a", "-", "-", "b"]);
        assert_eq!(words("trailing- _x"), ["trailing", "-", "_x"]);
    }

    #[test]
    fn whitespace_follows_python_including_the_information_separators() {
        assert_eq!(
            words("a\u{1c}b\u{a0}c\u{3000}d\t\ne"),
            ["a", "b", "c", "d", "e"]
        );
        assert!(split(" \u{1f}\u{2028} ").is_empty());
    }

    #[test]
    fn han_and_kana_characters_are_words_of_their_own() {
        assert_eq!(
            words("山田太郎はTokyo々で2023年"),
            ["山", "田", "太", "郎", "は", "Tokyo", "々", "で", "2023", "年"]
        );
        // The rest of a run is split again: a hyphen left behind is a word of its own.
        assert_eq!(words("東-abc"), ["東", "-", "abc"]);
        assert_eq!(words("abc東def"), ["abc", "東", "def"]);
        // Katakana's middle dot is no word character but still a CJK word.
        assert_eq!(words("ア・イ"), ["ア", "・", "イ"]);
    }

    #[test]
    fn combining_marks_are_not_word_characters() {
        // Python's `\w` has no marks; U+0301 after `e` is a word of its own.
        assert_eq!(words("e\u{301}x"), ["e", "\u{301}", "x"]);
        assert_eq!(words("²½ Ⅻ"), ["²½", "Ⅻ"]);
    }

    #[test]
    fn a_window_cut_at_word_boundaries_splits_into_the_same_words() {
        let text = "Herr 東京-abc Müller, 3 O 123/24 und snake_case.";
        let all = split(text);
        for first in 0..all.len() {
            for last in first..all.len() {
                let (start, end) = (all[first].start, all[last].end);
                let again: Vec<_> = split(&text[start..end])
                    .into_iter()
                    .map(|range| range.start + start..range.end + start)
                    .collect();
                assert_eq!(again, all[first..=last], "{:?}", &text[start..end]);
            }
        }
    }
}
