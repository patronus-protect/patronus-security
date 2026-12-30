// SPDX-License-Identifier: MIT OR Apache-2.0
//! The shared graph's inputs for one window (GLiNER's `markerV0` prompt and span enumeration)
//! and the windows of a long text. The prompt is `<bos> (<<ENT>> label)* <<SEP>>`, then the
//! window's words and `<eos>`; every label and word is tokenized on its own, as a pre-split
//! input, and a word is read at its first token.
use super::decode::MAX_WIDTH;
use std::ops::Range;

/// Most tokens the model reads, prompt and special tokens included.
pub const MAX_TOKENS: usize = 8_192;

/// The prompt of one label set: its tokens and the positions of the label markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub ids: Vec<u32>,
    pub label_positions: Vec<usize>,
}

/// The special tokens of the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Specials {
    pub bos: u32,
    pub eos: u32,
    pub entity: u32,
    pub separator: u32,
}

impl Prompt {
    /// `<bos>`, then `<<ENT>>` and the tokens of each label, then `<<SEP>>`.
    pub fn new(specials: Specials, labels: &[Vec<u32>]) -> Self {
        let mut ids = vec![specials.bos];
        let mut label_positions = Vec::with_capacity(labels.len());
        for label in labels {
            label_positions.push(ids.len());
            ids.push(specials.entity);
            ids.extend_from_slice(label);
        }
        ids.push(specials.separator);
        Self {
            ids,
            label_positions,
        }
    }

    /// Tokens a window of words may take: all but the prompt and `<eos>`.
    pub fn word_budget(&self) -> usize {
        MAX_TOKENS.saturating_sub(self.ids.len() + 1)
    }
}

/// The shared graph's token inputs of one window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collated {
    /// `[1, T]`.
    pub input_ids: Vec<i64>,
    /// Position of each word's first token, `[W]`.
    pub words: Vec<i64>,
    /// Position of each label marker, `[C]`.
    pub labels: Vec<i64>,
}

/// The window of `words` (each its tokens) after `prompt`. `None` when it exceeds
/// [`MAX_TOKENS`] or a word has no token.
pub fn collate(prompt: &Prompt, specials: Specials, words: &[&[u32]]) -> Option<Collated> {
    let total = prompt.ids.len() + words.iter().map(|word| word.len()).sum::<usize>() + 1;
    if total > MAX_TOKENS || words.iter().any(|word| word.is_empty()) {
        return None;
    }
    let mut input_ids = Vec::with_capacity(total);
    input_ids.extend(prompt.ids.iter().map(|&id| i64::from(id)));
    let mut positions = Vec::with_capacity(words.len());
    for word in words {
        positions.push(input_ids.len() as i64);
        input_ids.extend(word.iter().map(|&id| i64::from(id)));
    }
    input_ids.push(i64::from(specials.eos));
    Some(Collated {
        input_ids,
        words: positions,
        labels: prompt.label_positions.iter().map(|&p| p as i64).collect(),
    })
}

/// Every span of up to [`MAX_WIDTH`] words from each word, `[1, MAX_WIDTH * W, 2]`, and whether
/// it ends inside the window, `[1, MAX_WIDTH * W]` (GLiNER's `prepare_span_idx`).
pub fn span_inputs(words: usize) -> (Vec<i64>, Vec<i64>) {
    let mut spans = Vec::with_capacity(words * MAX_WIDTH * 2);
    let mut valid = Vec::with_capacity(words * MAX_WIDTH);
    for first in 0..words {
        for width in 0..MAX_WIDTH {
            let last = first + width;
            spans.extend([first as i64, last as i64]);
            valid.push(i64::from(last < words));
        }
    }
    (spans, valid)
}

/// Windows over words of `word_tokens` tokens each: at most `max_words` words and `budget`
/// tokens per window, neighbours sharing up to `overlap` words. Each window advances by at
/// least one word. Fails when a single word exceeds the budget.
pub fn plan(
    word_tokens: &[usize],
    budget: usize,
    max_words: usize,
    overlap: usize,
) -> Result<Vec<Range<usize>>, String> {
    if max_words == 0 {
        return Err("mGLiNERx windows need at least one word".into());
    }
    if let Some(tokens) = word_tokens.iter().find(|&&tokens| tokens > budget) {
        return Err(format!(
            "an mGLiNERx word takes {tokens} tokens but the labels leave {budget}; use fewer or shorter labels"
        ));
    }
    let mut windows = Vec::new();
    let mut start = 0;
    while start < word_tokens.len() {
        let mut end = start;
        let mut used = 0;
        while end < word_tokens.len()
            && end - start < max_words
            && used + word_tokens[end] <= budget
        {
            used += word_tokens[end];
            end += 1;
        }
        windows.push(start..end);
        if end == word_tokens.len() {
            break;
        }
        start = end.saturating_sub(overlap).max(start + 1);
    }
    Ok(windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPECIALS: Specials = Specials {
        bos: 2,
        eos: 1,
        entity: 256_000,
        separator: 256_001,
    };

    #[test]
    fn the_prompt_marks_each_label_and_the_words_their_first_token() {
        let prompt = Prompt::new(SPECIALS, &[vec![10, 11], vec![12]]);
        assert_eq!(prompt.ids, [2, 256_000, 10, 11, 256_000, 12, 256_001]);
        assert_eq!(prompt.label_positions, [1, 4]);
        let collated = collate(&prompt, SPECIALS, &[&[20, 21, 22], &[23]]).unwrap();
        assert_eq!(
            collated.input_ids,
            [2, 256_000, 10, 11, 256_000, 12, 256_001, 20, 21, 22, 23, 1]
        );
        assert_eq!(collated.words, [7, 10]);
        assert_eq!(collated.labels, [1, 4]);
        assert_eq!(prompt.word_budget(), MAX_TOKENS - 8);
    }

    #[test]
    fn a_window_over_the_token_limit_or_with_an_empty_word_is_refused() {
        let prompt = Prompt::new(SPECIALS, &[vec![10]]);
        let word = vec![5u32; prompt.word_budget()];
        assert!(collate(&prompt, SPECIALS, &[&word]).is_some());
        assert!(collate(&prompt, SPECIALS, &[&word, &[6]]).is_none());
        assert!(collate(&prompt, SPECIALS, &[&[]]).is_none());
    }

    #[test]
    fn spans_cover_every_width_and_mark_those_past_the_end() {
        let (spans, valid) = span_inputs(2);
        assert_eq!(spans.len(), 2 * MAX_WIDTH * 2);
        assert_eq!(&spans[..6], [0, 0, 0, 1, 0, 2]);
        assert_eq!(&spans[MAX_WIDTH * 2..MAX_WIDTH * 2 + 4], [1, 1, 1, 2]);
        assert_eq!(&valid[..3], [1, 1, 0]);
        assert_eq!(valid.iter().sum::<i64>(), 3);
        assert_eq!(span_inputs(0), (Vec::new(), Vec::new()));
    }

    #[test]
    fn windows_respect_words_tokens_and_overlap() {
        assert_eq!(plan(&[1; 10], 100, 4, 1).unwrap(), [0..4, 3..7, 6..10]);
        // The token budget cuts a window short; it still advances.
        assert_eq!(plan(&[3, 3, 3, 3], 6, 10, 1).unwrap(), [0..2, 1..3, 2..4]);
        assert_eq!(plan(&[5, 5, 5], 5, 10, 3).unwrap(), [0..1, 1..2, 2..3]);
        assert_eq!(plan(&[], 5, 10, 3).unwrap(), Vec::<Range<usize>>::new());
        assert!(plan(&[7], 6, 10, 0)
            .unwrap_err()
            .contains("fewer or shorter labels"));
        assert!(plan(&[1], 6, 0, 0).is_err());
    }
}
