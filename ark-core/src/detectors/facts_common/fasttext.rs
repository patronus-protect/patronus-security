// SPDX-License-Identifier: MIT OR Apache-2.0
//! The fastText-type model form: supervised fastText (Joulin et al., "Bag of
//! Tricks for Efficient Text Classification") over hashed features.
//!
//! Features of a text, in order: per word of Python's `str.split()`
//! (lowercased) `w:<word>`, `b:<previous> <word>` from the second word on and
//! the char n-grams `c:<gram>` of `<word>` by start offset, then length; then
//! the fact tokens of the analyzer as they are (its word tokens repeat the
//! `w:` features). A feature's bucket is the 32-bit FNV-1a hash of its UTF-8 bytes
//! modulo `buckets`; a text's vector is the average of its buckets'
//! embeddings, followed by a linear softmax over (negative, positive).
//!
//! The output layer folds into one value per bucket at load time,
//! `Σ_j E[b][j] * (W[1][j] - W[0][j])`, so a score is one lookup per feature:
//! `Σ_b count_b * value_b` in bucket order, divided by the feature count,
//! plus `bias[1] - bias[0]` — the positive minus the negative logit. Training
//! and the Python reference live in `scripts/l1_threat/category_model.py`;
//! the order of every operation matches it bit for bit.
//!
//! The packed form ([`FastTextModel::from_packed`]) stores the folded values
//! themselves: `ARKFT1\0\0`, a little-endian `u32` header length, a JSON
//! header (`kind: fasttext_packed`, the folded `bias` and the cuts) and
//! `buckets` little-endian `f64` values — 8 bytes per bucket instead of the
//! JSON embeddings, and the same scores bit for bit.

use std::collections::BTreeMap;

use rustc_hash::FxHashMap;
use serde::Deserialize;

use crate::detectors::facts_common::model::{
    fnv1a_32_extend, for_each_word, ModelForm, TopFeature, FNV1A_32, TOP_FEATURES,
};
use crate::detectors::facts_common::pyjson::py_round;
use crate::detectors::facts_common::thresholds::L1Thresholds;

const KIND: &str = "fasttext";
const PACKED_KIND: &str = "fasttext_packed";
const PACKED_MAGIC: &[u8; 8] = b"ARKFT1\0\0";
const FNV1A_32_OFFSET: u32 = 0x811c_9dc5;

/// A `kind: fasttext` `model.json`.
#[derive(Deserialize)]
struct ModelFile {
    kind: String,
    format_version: u32,
    name: String,
    analyzer_func: String,
    hash: String,
    buckets: usize,
    dim: usize,
    char_ngram_range: [usize; 2],
    embeddings: Vec<f64>,
    output: Vec<f64>,
    bias: [f64; 2],
    thresholds: BTreeMap<String, f64>,
    decision_rule: String,
}

/// The JSON header of a packed fastText-type model.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackedHeader {
    kind: String,
    format_version: u32,
    name: String,
    analyzer_func: String,
    hash: String,
    buckets: usize,
    char_ngram_range: [usize; 2],
    bias: f64,
    thresholds: BTreeMap<String, f64>,
    /// Cuts per text language, calibrated on that language's benign text.
    #[serde(default)]
    language_thresholds: BTreeMap<String, BTreeMap<String, f64>>,
    decision_rule: String,
}

/// A loaded fastText-type model with the output layer folded into one value
/// per bucket.
pub struct FastTextModel {
    name: String,
    char_ngrams: (usize, usize),
    values: Vec<f64>,
    bias: f64,
    thresholds: L1Thresholds,
    language_thresholds: Vec<(String, L1Thresholds)>,
}

/// Whether a `model.json` document is of the fastText-type form.
pub fn is_fasttext(document: &serde_json::Value) -> bool {
    document.get("kind").and_then(serde_json::Value::as_str) == Some(KIND)
}

impl FastTextModel {
    /// Parse and validate a `kind: fasttext` `model.json` of the given form.
    pub fn from_json_slice(bytes: &[u8], form: ModelForm) -> Result<Self, String> {
        let label = form.label;
        let file: ModelFile = serde_json::from_slice(bytes)
            .map_err(|error| format!("invalid {label} fastText model JSON: {error}"))?;
        if file.kind != KIND || file.format_version != 1 {
            return Err(format!(
                "unsupported {label} fastText model kind {} format_version {}",
                file.kind, file.format_version
            ));
        }
        let (buckets, dim) = (file.buckets, file.dim);
        check_form(
            form,
            (&file.analyzer_func, &file.hash, &file.decision_rule),
            file.char_ngram_range,
            buckets,
        )?;
        if dim == 0
            || Some(file.embeddings.len()) != buckets.checked_mul(dim)
            || file.output.len() != 2 * dim
        {
            return Err(format!(
                "{label} fastText model shape does not match buckets x dim"
            ));
        }
        let delta: Vec<f64> = (0..dim)
            .map(|j| file.output[dim + j] - file.output[j])
            .collect();
        let values = file
            .embeddings
            .chunks_exact(dim)
            .map(|row| row.iter().zip(&delta).fold(0.0, |sum, (e, d)| sum + e * d))
            .collect();
        Ok(Self {
            thresholds: L1Thresholds::from_model(
                &file.thresholds,
                form,
                &format!("{label} fastText model"),
            )?,
            name: file.name,
            char_ngrams: (file.char_ngram_range[0], file.char_ngram_range[1]),
            values,
            bias: file.bias[1] - file.bias[0],
            language_thresholds: Vec::new(),
        })
    }

    /// Parse and validate a packed fastText-type model of the given form
    /// (see the module docs); it scores exactly as the `model.json` it was
    /// packed from.
    pub fn from_packed(bytes: &[u8], form: ModelForm) -> Result<Self, String> {
        let label = form.label;
        let invalid = || format!("invalid packed {label} fastText model");
        let rest = bytes.strip_prefix(PACKED_MAGIC).ok_or_else(invalid)?;
        let (length, rest) = rest.split_first_chunk::<4>().ok_or_else(invalid)?;
        let length = u32::from_le_bytes(*length) as usize;
        if rest.len() < length {
            return Err(invalid());
        }
        let (header, values) = rest.split_at(length);
        let header: PackedHeader = serde_json::from_slice(header)
            .map_err(|error| format!("invalid packed {label} fastText model header: {error}"))?;
        if header.kind != PACKED_KIND || header.format_version != 1 {
            return Err(format!(
                "unsupported {label} fastText model kind {} format_version {}",
                header.kind, header.format_version
            ));
        }
        check_form(
            form,
            (&header.analyzer_func, &header.hash, &header.decision_rule),
            header.char_ngram_range,
            header.buckets,
        )?;
        if Some(values.len()) != header.buckets.checked_mul(8) {
            return Err(format!(
                "packed {label} fastText model does not hold one value per bucket"
            ));
        }
        let what = format!("{label} fastText model");
        let language_thresholds = header
            .language_thresholds
            .iter()
            .map(|(language, cuts)| {
                L1Thresholds::from_model(cuts, form, &what).map(|cuts| (language.clone(), cuts))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            thresholds: L1Thresholds::from_model(&header.thresholds, form, &what)?,
            language_thresholds,
            name: header.name,
            char_ngrams: (header.char_ngram_range[0], header.char_ngram_range[1]),
            values: values
                .as_chunks::<8>()
                .0
                .iter()
                .map(|value| f64::from_le_bytes(*value))
                .collect(),
            bias: header.bias,
        })
    }

    /// Model name recorded in `model.json`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The detect and clear cuts on the decision score.
    pub fn thresholds(&self) -> L1Thresholds {
        self.thresholds
    }

    /// The cuts calibrated per text language (packed models only); a
    /// language without its own uses [`Self::thresholds`].
    pub fn language_thresholds(&self) -> &[(String, L1Thresholds)] {
        &self.language_thresholds
    }

    /// Number of embedding buckets.
    pub fn buckets(&self) -> usize {
        self.values.len()
    }

    /// The char n-gram range of the model's text features.
    pub fn char_ngrams(&self) -> (usize, usize) {
        self.char_ngrams
    }

    /// Decision score of `text` given its analyzer tokens (passed to the
    /// visitor): [`Self::logit_hashed`] over the text's own
    /// [`text_feature_hashes`].
    pub fn logit(&self, text: &str, tokens: impl FnOnce(&mut dyn FnMut(&str))) -> f64 {
        self.logit_hashed(&text_feature_hashes(text, self.char_ngrams).hashes, tokens)
    }

    /// Decision score of a text given the hashes of its text features
    /// ([`text_feature_hashes`] at [`Self::char_ngrams`], computed once and
    /// shared by every model of the same range) and its analyzer tokens: the
    /// bucket values summed in feature order from zero, divided by the
    /// feature count, plus the bias difference. One lookup per feature, no
    /// allocation.
    pub fn logit_hashed(
        &self,
        text_hashes: &[u32],
        tokens: impl FnOnce(&mut dyn FnMut(&str)),
    ) -> f64 {
        let buckets = self.values.len() as u32;
        let mask = buckets.is_power_of_two().then(|| buckets - 1);
        let (mut dot, mut total) = (0.0, 0u64);
        let mut add = |hash: u32| {
            let bucket = match mask {
                Some(mask) => hash & mask,
                None => hash % buckets,
            };
            dot += self.values[bucket as usize];
            total += 1;
        };
        text_hashes.iter().for_each(|&hash| add(hash));
        tokens(&mut |token| add(token_hash(token)));
        if total == 0 {
            return self.bias;
        }
        dot / total as f64 + self.bias
    }

    /// The decision score of every window of a hashed text: windows of
    /// `window` bytes, one every `stride` bytes, each made of the words that
    /// start in it, scored like [`Self::logit_hashed`] over those words'
    /// features plus the analyzer tokens (facts of the whole text). One pass
    /// over the hashes and one over the words, however many windows. Returns
    /// each window's byte range (first word start to last word end) with its
    /// score; empty for a text without words.
    pub fn window_logits(
        &self,
        text: &TextHashes,
        tokens: impl FnOnce(&mut dyn FnMut(&str)),
        window: usize,
        stride: usize,
    ) -> Vec<(std::ops::Range<usize>, f64)> {
        let buckets = self.values.len() as u32;
        let mask = buckets.is_power_of_two().then(|| buckets - 1);
        let value = |hash: u32| {
            self.values[match mask {
                Some(mask) => hash & mask,
                None => hash % buckets,
            } as usize]
        };
        let (mut token_sum, mut token_count) = (0.0, 0usize);
        tokens(&mut |token| {
            token_sum += value(token_hash(token));
            token_count += 1;
        });
        // Prefix sums of the feature values and counts by word.
        let mut sums = Vec::with_capacity(text.words.len() + 1);
        let mut counts = Vec::with_capacity(text.words.len() + 1);
        sums.push(0.0);
        counts.push(0);
        let (mut sum, mut from) = (0.0, 0);
        for word in &text.words {
            sum += text.hashes[from..word.features_end]
                .iter()
                .map(|&hash| value(hash))
                .sum::<f64>();
            from = word.features_end;
            sums.push(sum);
            counts.push(from);
        }
        let Some(last) = text.words.last() else {
            return Vec::new();
        };
        let (stride, mut out) = (stride.max(1), Vec::new());
        let (mut lo, mut hi) = (0, 0);
        let mut start = 0;
        loop {
            while lo < text.words.len() && text.words[lo].start < start {
                lo += 1;
            }
            hi = hi.max(lo);
            while hi < text.words.len() && text.words[hi].start < start + window {
                hi += 1;
            }
            if hi > lo {
                let total = counts[hi] - counts[lo] + token_count;
                let score = (sums[hi] - sums[lo] + token_sum) / total as f64 + self.bias;
                out.push((text.words[lo].start..text.words[hi - 1].end, score));
            }
            if start + window >= last.end {
                return out;
            }
            start += stride;
        }
    }

    /// [`Self::logit`] and the top positive bucket contributions
    /// (`#<bucket>`: count x value over the feature count).
    pub fn score(
        &self,
        text: &str,
        tokens: impl FnOnce(&mut dyn FnMut(&str)),
    ) -> (f64, Vec<TopFeature>) {
        let mut seen = Vec::new();
        let counts = self.counts(text, |emit| {
            tokens(&mut |token| {
                seen.push(token.to_string());
                emit(token)
            })
        });
        let logit = self.logit(text, |emit| seen.iter().for_each(|t| emit(t)));
        let total = counts.values().map(|&count| f64::from(count)).sum::<f64>();
        let mut buckets: Vec<(u32, u32)> = counts.into_iter().collect();
        buckets.sort_unstable_by_key(|(bucket, _)| *bucket);
        // Strongest first; equal contributions in feature-name order.
        let mut top: Vec<TopFeature> = buckets
            .into_iter()
            .map(|(bucket, count)| TopFeature {
                feature: format!("#{bucket}"),
                weight: f64::from(count) * self.values[bucket as usize] / total,
            })
            .filter(|feature| feature.weight > 0.0)
            .collect();
        top.sort_by(|a, b| {
            b.weight
                .total_cmp(&a.weight)
                .then_with(|| a.feature.cmp(&b.feature))
        });
        top.truncate(TOP_FEATURES);
        for feature in &mut top {
            feature.weight = py_round(feature.weight, 4);
        }
        (logit, top)
    }

    /// Bucket counts of every feature of `text` and its tokens.
    fn counts(&self, text: &str, tokens: impl FnOnce(&mut dyn FnMut(&str))) -> FxHashMap<u32, u32> {
        let buckets = self.values.len() as u32;
        let mut counts = FxHashMap::<u32, u32>::default();
        visit_feature_hashes(text, self.char_ngrams, tokens, |hash| {
            *counts.entry(hash % buckets).or_default() += 1
        });
        counts
    }
}

/// Refuse a model whose analyzer, hash, decision rule, n-gram range or
/// bucket count `form` cannot run.
fn check_form(
    form: ModelForm,
    (analyzer, hash, decision_rule): (&str, &str, &str),
    [min_n, max_n]: [usize; 2],
    buckets: usize,
) -> Result<(), String> {
    let label = form.label;
    if analyzer != form.analyzer {
        return Err(format!(
            "{label} fastText model must use the {} analyzer",
            form.analyzer
        ));
    }
    if hash != FNV1A_32 || decision_rule != "score > threshold" {
        return Err(format!(
            "unsupported {label} fastText hash or decision_rule"
        ));
    }
    if min_n == 0 || min_n > max_n || buckets == 0 || buckets > u32::MAX as usize {
        return Err(format!(
            "{label} fastText model shape does not match buckets x dim"
        ));
    }
    Ok(())
}

/// Visit the FNV-1a hash of every feature of `text` and its tokens, in order:
/// the [`text_feature_hashes`], then the tokens.
pub(crate) fn visit_feature_hashes(
    text: &str,
    char_ngrams: (usize, usize),
    tokens: impl FnOnce(&mut dyn FnMut(&str)),
    mut visit: impl FnMut(u32),
) {
    visit_text_hashes(text, char_ngrams, &mut Hashes(&mut visit));
    tokens(&mut |token| visit(token_hash(token)));
}

/// The FNV-1a hashes of the text features of a text (words, bigrams and char
/// n-grams, without the analyzer tokens) in feature order, and where each
/// word's features end, so windows of the text score from the same hashes
/// ([`FastTextModel::window_logits`]).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TextHashes {
    pub hashes: Vec<u32>,
    words: Vec<WordFeatures>,
}

/// One word of a hashed text: its byte range and the end of its features
/// (its word, bigram and char n-gram hashes) in [`TextHashes::hashes`].
#[derive(Debug, Clone, Copy, PartialEq)]
struct WordFeatures {
    start: usize,
    end: usize,
    features_end: usize,
}

impl TextHashes {
    /// Whether the text has no feature.
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

/// The [`TextHashes`] of `text` at `char_ngrams`. They depend on nothing but
/// the text and the range, so the models of one scan hash a text once and
/// share the result ([`FastTextModel::logit_hashed`]).
pub fn text_feature_hashes(text: &str, char_ngrams: (usize, usize)) -> TextHashes {
    let mut hashes = TextHashes {
        hashes: Vec::with_capacity(text.len()),
        words: Vec::new(),
    };
    visit_text_hashes(text, char_ngrams, &mut hashes);
    hashes
}

/// Where [`visit_text_hashes`] sends the features of a text.
trait FeatureSink {
    fn hash(&mut self, hash: u32);
    /// The word at `start..end` is done: all its features were sent.
    fn word(&mut self, start: usize, end: usize);
}

impl FeatureSink for TextHashes {
    fn hash(&mut self, hash: u32) {
        self.hashes.push(hash);
    }

    fn word(&mut self, start: usize, end: usize) {
        self.words.push(WordFeatures {
            start,
            end,
            features_end: self.hashes.len(),
        });
    }
}

/// A sink of the hashes alone.
struct Hashes<F>(F);

impl<F: FnMut(u32)> FeatureSink for Hashes<F> {
    fn hash(&mut self, hash: u32) {
        (self.0)(hash);
    }

    fn word(&mut self, _: usize, _: usize) {}
}

fn token_hash(token: &str) -> u32 {
    fnv1a_32_extend(FNV1A_32_OFFSET, token.as_bytes())
}

/// Visit the hash of every text feature of `text`, in order; features are
/// hashed in parts, so no feature string is built.
fn visit_text_hashes(text: &str, (min_n, max_n): (usize, usize), sink: &mut impl FeatureSink) {
    let prefixed = |prefix: &[u8]| fnv1a_32_extend(FNV1A_32_OFFSET, prefix);
    let mut previous = String::new();
    let mut lowered = String::new();
    let mut padded = String::new();
    let mut bounds = Vec::new();
    let mut first = true;
    for_each_word(text, |start, word| {
        lowered.clear();
        if word.is_ascii() {
            lowered.extend(word.bytes().map(|b| char::from(b.to_ascii_lowercase())));
        } else {
            lowered.push_str(&word.to_lowercase());
        }
        sink.hash(fnv1a_32_extend(prefixed(b"w:"), lowered.as_bytes()));
        if !first {
            let hash = fnv1a_32_extend(prefixed(b"b:"), previous.as_bytes());
            let hash = fnv1a_32_extend(hash, b" ");
            sink.hash(fnv1a_32_extend(hash, lowered.as_bytes()));
        }
        first = false;
        padded.clear();
        padded.push('<');
        padded.push_str(&lowered);
        padded.push('>');
        bounds.clear();
        bounds.extend(padded.char_indices().map(|(index, _)| index));
        bounds.push(padded.len());
        let chars = bounds.len() - 1;
        let bytes = padded.as_bytes();
        let grams = prefixed(b"c:");
        if chars < min_n {
            sink.hash(fnv1a_32_extend(grams, bytes));
        } else {
            // The n-grams from one offset extend each other: hash the shortest,
            // then one more character per length.
            for offset in 0..=chars - min_n {
                let longest = max_n.min(chars - offset);
                let mut hash =
                    fnv1a_32_extend(grams, &bytes[bounds[offset]..bounds[offset + min_n - 1]]);
                for end in offset + min_n..=offset + longest {
                    hash = fnv1a_32_extend(hash, &bytes[bounds[end - 1]..bounds[end]]);
                    sink.hash(hash);
                }
            }
        }
        std::mem::swap(&mut previous, &mut lowered);
        sink.word(start, start + word.len());
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::facts_common::model::fnv1a_32;

    const FORM: ModelForm = ModelForm {
        label: "test",
        analyzer: "tf1",
        ask_threshold: "ask",
        block_threshold: "block",
    };

    /// Two buckets, `dim` 1: bucket 0 pushes towards the positive class.
    fn model(buckets: usize) -> FastTextModel {
        let embeddings: Vec<f64> = (0..buckets)
            .map(|b| if b == 0 { 1.0 } else { -1.0 })
            .collect();
        let document = serde_json::json!({
            "kind": "fasttext", "format_version": 1, "name": "toy", "analyzer_func": "tf1",
            "hash": "fnv1a_32", "buckets": buckets, "dim": 1, "char_ngram_range": [3, 4],
            "embeddings": embeddings, "output": [0.0, 2.0], "bias": [0.25, 0.5],
            "thresholds": {"ask": 0.0, "block": 1.0}, "decision_rule": "score > threshold",
        });
        FastTextModel::from_json_slice(document.to_string().as_bytes(), FORM).unwrap()
    }

    fn hashes(text: &str, ngrams: (usize, usize), token: &str) -> Vec<u32> {
        let mut out = Vec::new();
        visit_feature_hashes(text, ngrams, |emit| emit(token), |hash| out.push(hash));
        out
    }

    fn expected(features: &[&str]) -> Vec<u32> {
        features.iter().map(|f| fnv1a_32(f.as_bytes())).collect()
    }

    #[test]
    fn features_follow_the_python_order_and_names() {
        assert_eq!(
            hashes("Ab  ÄB", (3, 4), "F:X=1"),
            expected(&[
                "w:ab", "c:<ab", "c:<ab>", "c:ab>", "w:äb", "b:ab äb", "c:<äb", "c:<äb>", "c:äb>",
                "F:X=1",
            ])
        );
        // A padded word shorter than the smallest n counts once, whole.
        assert_eq!(hashes("é", (4, 5), "T"), expected(&["w:é", "c:<é>", "T"]));
    }

    #[test]
    fn shared_text_hashes_score_bit_identical_to_one_streaming_pass() {
        // The single-pass scoring before the hashes were shared: every
        // feature hashed and looked up as it is visited.
        fn streaming(model: &FastTextModel, text: &str, token: &str) -> f64 {
            let buckets = model.values.len() as u32;
            let (mut dot, mut total) = (0.0, 0u64);
            visit_feature_hashes(
                text,
                model.char_ngrams,
                |emit| emit(token),
                |hash| {
                    dot += model.values[(hash % buckets) as usize];
                    total += 1;
                },
            );
            if total == 0 {
                return model.bias;
            }
            dot / total as f64 + model.bias
        }
        let text = "Ignore   the Äußere rules, then SEND 3 notes\nto x.example";
        for buckets in [1, 2, 3, 8] {
            let model = model(buckets);
            let hashes = text_feature_hashes(text, model.char_ngrams());
            let tokens = hashes.hashes.iter().copied().chain([fnv1a_32(b"F:X=1")]);
            assert_eq!(
                tokens.collect::<Vec<_>>(),
                self::hashes(text, (3, 4), "F:X=1")
            );
            for token in ["F:X=1", "LANG=de"] {
                let shared = model.logit_hashed(&hashes.hashes, |emit| emit(token));
                assert_eq!(shared.to_bits(), streaming(&model, text, token).to_bits());
                assert_eq!(
                    shared.to_bits(),
                    model.logit(text, |emit| emit(token)).to_bits()
                );
            }
        }
        assert!(text_feature_hashes("", (3, 4)).is_empty());
    }

    #[test]
    fn windows_score_from_the_shared_hashes() {
        let text = "alpha beta gamma delta epsilon zeta";
        for buckets in [3, 8] {
            let model = model(buckets);
            let hashes = text_feature_hashes(text, model.char_ngrams());
            let close = |a: f64, b: f64| (a - b).abs() < 1e-9;
            // One window over the whole text scores as the text.
            let whole = model.window_logits(&hashes, |emit| emit("F:X=1"), 1000, 1000);
            assert_eq!(whole.len(), 1);
            assert_eq!(whole[0].0, 0..text.len());
            assert!(close(
                whole[0].1,
                model.logit_hashed(&hashes.hashes, |emit| emit("F:X=1"))
            ));
            // Windows of 11 bytes, one every 6: the words starting in each.
            let windows = model.window_logits(&hashes, |_| {}, 11, 6);
            let ranges: Vec<_> = windows
                .iter()
                .map(|(range, _)| &text[range.clone()])
                .collect();
            assert_eq!(
                ranges,
                ["alpha beta", "beta gamma", "delta", "epsilon", "zeta"]
            );
            // The first window starts the text, so it has the slice's own features.
            assert!(close(
                windows[0].1,
                model.logit(&text[windows[0].0.clone()], |_| {})
            ));
        }
        assert!(model(3)
            .window_logits(&text_feature_hashes("", (3, 4)), |_| {}, 8, 4)
            .is_empty());
    }

    #[test]
    fn score_is_the_logit_difference_of_the_averaged_embedding() {
        let model = model(1);
        // Every feature in bucket 0 with value 2: average 2 plus bias 0.25.
        let (score, top) = model.score("hello world", |_| {});
        assert_eq!(score, 2.25);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].feature, "#0");
        // No feature: the bias difference alone.
        assert_eq!(model.score("", |_| {}), (0.25, Vec::new()));
        assert_eq!(
            model.thresholds(),
            L1Thresholds {
                detect_threshold: 1.0,
                clear_threshold: Some(0.0)
            }
        );
    }

    #[test]
    fn rejects_mismatched_shapes_and_forms() {
        let bad = serde_json::json!({
            "kind": "fasttext", "format_version": 1, "name": "toy", "analyzer_func": "kf1",
            "hash": "fnv1a_32", "buckets": 2, "dim": 1, "char_ngram_range": [3, 4],
            "embeddings": [0.0, 0.0], "output": [0.0, 1.0], "bias": [0.0, 0.0],
            "thresholds": {"ask": 0.0, "block": 1.0}, "decision_rule": "score > threshold",
        });
        assert!(FastTextModel::from_json_slice(bad.to_string().as_bytes(), FORM).is_err());
        let mut shape = bad.clone();
        shape["analyzer_func"] = "tf1".into();
        shape["embeddings"] = serde_json::json!([0.0]);
        assert!(FastTextModel::from_json_slice(shape.to_string().as_bytes(), FORM).is_err());
        assert!(is_fasttext(&bad));
        assert!(!is_fasttext(&serde_json::json!({"format_version": 2})));
    }
}
