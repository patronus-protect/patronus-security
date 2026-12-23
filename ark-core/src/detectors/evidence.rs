// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared, source-bound evidence produced by native L1 matchers.
use std::cell::RefCell;
use std::ops::Range;

use serde::Serialize;

use super::NativeDetection;
use crate::{EvaluationResult, EvidenceSpan};

/// Whether the byte ranges `a` and `b` overlap: each starts before the other
/// ends (an empty range overlaps a range only strictly inside it).
pub(crate) fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// The character offsets of the byte ranges `ranges` of `text`, overlapping
/// ones included, from one [`CharIndex`] of the text.
pub fn char_offsets(text: &str, ranges: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let chars = CharIndex::new(text);
    ranges
        .iter()
        .map(|&(start, end)| (chars.at(start), chars.at(end)))
        .collect()
}

/// Character offsets of byte positions in one text: the character count at
/// the start of every block, so that a lookup counts at most one block
/// instead of the text before the position. Blocks are counted only up to the
/// furthest position looked up, so a text without lookups is never read.
pub struct CharIndex<'t> {
    text: &'t [u8],
    blocks: RefCell<Vec<usize>>,
}

impl<'t> CharIndex<'t> {
    const BLOCK: usize = 1024;

    pub fn new(text: &'t str) -> Self {
        Self {
            text: text.as_bytes(),
            blocks: RefCell::new(vec![0]),
        }
    }

    /// The character offset of the character boundary `byte`.
    pub fn at(&self, byte: usize) -> usize {
        let block = byte / Self::BLOCK;
        let mut blocks = self.blocks.borrow_mut();
        while blocks.len() <= block {
            let counted = blocks.len() - 1;
            let start = counted * Self::BLOCK;
            let chars = blocks[counted] + count_chars(&self.text[start..start + Self::BLOCK]);
            blocks.push(chars);
        }
        blocks[block] + count_chars(&self.text[block * Self::BLOCK..byte])
    }
}

/// The characters starting in `bytes` (UTF-8): the bytes that are not
/// continuation bytes.
fn count_chars(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&b| (b & 0xC0) != 0x80).count()
}

#[derive(Debug, Clone, Serialize)]
pub struct L1Component {
    pub component_id: String,
    pub explanation: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub span_precision: &'static str,
}

impl L1Component {
    pub fn new(id: impl Into<String>, range: Range<usize>) -> Self {
        let id = id.into();
        Self {
            explanation: id.clone(),
            component_id: id,
            start_byte: range.start,
            end_byte: range.end,
            span_precision: "exact",
        }
    }
}

#[derive(Debug, Clone)]
pub struct L1Match {
    pub components: Vec<L1Component>,
    source: Range<usize>,
}

impl L1Match {
    pub fn new(components: Vec<L1Component>) -> Self {
        assert!(!components.is_empty(), "L1 matches require source evidence");
        let source = components.iter().map(|c| c.start_byte).min().unwrap()
            ..components.iter().map(|c| c.end_byte).max().unwrap();
        Self { components, source }
    }

    pub fn range(&self) -> Range<usize> {
        self.source.clone()
    }

    pub fn at(source: Range<usize>, components: Vec<L1Component>) -> Self {
        let mut matched = Self::new(components);
        matched.source = source;
        matched
    }

    /// Regex validators consume the value; surrounding captures retain the anchors.
    pub fn from_captures(
        regex: &regex::Regex,
        captures: &regex::Captures<'_>,
        value_group: Option<usize>,
    ) -> Self {
        let whole = captures.get(0).unwrap();
        let mut components = Vec::new();
        if let Some(value) = value_group.and_then(|g| captures.get(g)) {
            if whole.start() < value.start() {
                components.push(L1Component::new(
                    "anchor_prefix",
                    whole.start()..value.start(),
                ));
            }
            components.push(L1Component::new("value", value.range()));
            if value.end() < whole.end() {
                components.push(L1Component::new("anchor_suffix", value.end()..whole.end()));
            }
        } else {
            let groups = captures.iter().map(|group| group.map(|m| m.range()));
            return Self::from_groups(whole.range(), regex.capture_names().zip(groups));
        }
        Self::at(whole.range(), components)
    }

    /// The whole match as the value and every non-empty group of `groups` (in
    /// group order, the whole match first) as an anchor.
    pub(crate) fn from_groups<'n>(
        whole: Range<usize>,
        groups: impl Iterator<Item = (Option<&'n str>, Option<Range<usize>>)>,
    ) -> Self {
        let mut components = vec![L1Component::new("value", whole.clone())];
        for (index, (name, group)) in groups.enumerate().skip(1) {
            if let Some(found) = group.filter(|range| !range.is_empty()) {
                components.push(L1Component::new(
                    name.map(str::to_owned)
                        .unwrap_or_else(|| format!("anchor_{index}")),
                    found,
                ));
            }
        }
        Self::at(whole, components)
    }
}

/// Case-folded matching view with offsets mapped back to the original UTF-8 text.
/// Unlike `to_lowercase()` plus byte offsets, this handles expanding characters.
pub struct MatchText {
    pub text: String,
    starts: Vec<usize>,
    ends: Vec<usize>,
}

impl MatchText {
    pub fn lower(original: &str) -> Self {
        // ASCII lowercasing preserves every byte offset; avoid two mapping arrays.
        if original.is_ascii() {
            return Self {
                text: original.to_ascii_lowercase(),
                starts: Vec::new(),
                ends: Vec::new(),
            };
        }
        // Most Unicode lowercase mappings preserve UTF-8 byte positions too.
        // Build offset tables only if a character actually changes byte length.
        // Keep per-character lowercasing (not str::to_lowercase, whose Greek
        // sigma handling is contextual) identical to the mapped fallback.
        // ASCII runs (most of German prose) are copied and lowercased in place (H06).
        let mut text = String::with_capacity(original.len());
        let mut rest = original;
        while !rest.is_empty() {
            let ascii = rest.bytes().position(|byte| !byte.is_ascii());
            let (run, tail) = rest.split_at(ascii.unwrap_or(rest.len()));
            let start = text.len();
            text.push_str(run);
            text[start..].make_ascii_lowercase();
            let mut chars = tail.chars();
            if let Some(c) = chars.next() {
                let start = text.len();
                text.extend(c.to_lowercase());
                if text.len() - start != c.len_utf8() {
                    return Self::mapped(original, Some, true);
                }
            }
            rest = chars.as_str();
        }
        Self {
            text,
            starts: Vec::new(),
            ends: Vec::new(),
        }
    }

    pub fn mapped(original: &str, map: impl Fn(char) -> Option<char>, lowercase: bool) -> Self {
        let mut text = String::new();
        let mut starts = Vec::new();
        let mut ends = Vec::new();
        for (start, c) in original.char_indices() {
            let Some(mapped) = map(c) else {
                continue;
            };
            let mut push = |value: char| {
                text.push(value);
                starts.extend(std::iter::repeat_n(start, value.len_utf8()));
                ends.extend(std::iter::repeat_n(start + c.len_utf8(), value.len_utf8()));
            };
            if lowercase {
                for lower in mapped.to_lowercase() {
                    push(lower);
                }
            } else {
                push(mapped);
            }
        }
        Self { text, starts, ends }
    }

    pub fn component(&self, id: impl Into<String>, range: Range<usize>) -> L1Component {
        L1Component::new(id, self.original(range))
    }

    /// Original byte range of the non-empty view range `range`.
    pub fn original(&self, range: Range<usize>) -> Range<usize> {
        assert!(range.start < range.end);
        if self.starts.is_empty() {
            return range;
        }
        self.starts[range.start]..self.ends[range.end - 1]
    }
}

pub fn detection_from_matches(
    text: &str,
    rule_id: &str,
    class_name: &str,
    matches: Vec<L1Match>,
) -> NativeDetection {
    let mut evidence_spans = Vec::new();
    let mut matched_rules = Vec::new();
    let chars = CharIndex::new(text);
    for matched in matches {
        let range = matched.range();
        evidence_spans.push(EvidenceSpan {
            label: class_name.into(),
            text: text[range.clone()].into(),
            score: 1.0,
            start_byte: range.start,
            end_byte: range.end,
            start_char: chars.at(range.start),
            end_char: chars.at(range.end),
        });
        matched_rules.push(serde_json::json!({
            "rule_id": rule_id, "start_byte": range.start, "end_byte": range.end,
            "components": matched.components,
        }));
    }
    NativeDetection {
        l1_candidates: Vec::new(),
        result: EvaluationResult {
            class_name: if evidence_spans.is_empty() {
                "safe"
            } else {
                class_name
            }
            .into(),
            confidence: 1.0,
            level: "L1".into(),
        },
        evidence_spans,
        details: if matched_rules.is_empty() {
            std::collections::HashMap::new()
        } else {
            std::collections::HashMap::from([(
                "matched_rules".into(),
                serde_json::json!(matched_rules),
            )])
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn char_index_counts_only_up_to_the_furthest_lookup() {
        let text = "Grüße ſind schön, ok. ".repeat(200);
        let chars = CharIndex::new(&text);
        assert_eq!(chars.blocks.borrow().len(), 1);
        let boundaries: Vec<usize> = text
            .char_indices()
            .map(|(byte, _)| byte)
            .chain([text.len()])
            .collect();
        let middle = boundaries[boundaries.len() / 2];
        assert_eq!(chars.at(middle), text[..middle].chars().count());
        assert_eq!(chars.blocks.borrow().len(), middle / CharIndex::BLOCK + 1);
        for &byte in boundaries.iter().rev() {
            assert_eq!(chars.at(byte), text[..byte].chars().count());
        }
    }

    #[test]
    fn lowercase_fast_path_matches_mapped_reference() {
        for original in [
            "Öffentliche Grüße: FÜHRERSCHEIN und PASSWORD",
            "English credentials: TOKEN and secret",
            "ΕΛΛΗΝΙΚΟΣ Σ ΟΣ",
            "İ PASSWORD",
            "K TOKEN",
            "ẞ secret",
            "日本語 🔒",
            "Grüße PASSWORD İ Ende",
            "ÄÖÜ",
            "PLAIN ASCII",
        ] {
            let fast = MatchText::lower(original);
            let reference = MatchText::mapped(original, Some, true);
            assert_eq!(fast.text, reference.text);
            for (start, c) in fast.text.char_indices() {
                let end = start + c.len_utf8();
                let actual = fast.component("test", start..end);
                let expected = reference.component("test", start..end);
                assert_eq!(actual.start_byte, expected.start_byte, "{original}");
                assert_eq!(actual.end_byte, expected.end_byte, "{original}");
            }
        }
        assert!(MatchText::lower("Grüße Ö Ä Ü").starts.is_empty());
        assert!(!MatchText::lower("İ").starts.is_empty());
    }

    #[test]
    fn expanding_lowercase_and_multibyte_prefix_keep_original_offsets() {
        let text = "İ – Grüße PASSWORD";
        let view = MatchText::lower(text);
        let start = view.text.find("password").unwrap();
        let component = view.component("anchor", start..start + 8);
        assert_eq!(&text[component.start_byte..component.end_byte], "PASSWORD");
        let expanding = view.component("expanding", 0..3);
        assert_eq!(&text[expanding.start_byte..expanding.end_byte], "İ");
    }
}
