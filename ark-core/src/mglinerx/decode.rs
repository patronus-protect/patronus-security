// SPDX-License-Identifier: MIT OR Apache-2.0
//! Decoding of one window: the reference loader's `Recognizer._predict` after the graphs ran.
//! The shared span head proposes spans (`fuse`), every routed expert adds its BIO spans and
//! rescores the union with its fusion head (`candidate_features`, `apply_head`), confident or
//! unowned shared spans are kept (`protected`) and overlaps are resolved by score (`flat0`).
//! Scores stay `f32` as in the graphs; comparisons with the reference's decimal thresholds are
//! made in `f64`, as Python compares its floats.
use super::routing::Route;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Widest span of the shared head, in words (`max_width`).
pub const MAX_WIDTH: usize = 24;
/// Width of a word vector.
pub const HIDDEN: usize = 384;
/// Features per fusion candidate.
pub const FEATURES: usize = 12;
/// Endpoint states per fusion candidate: shared and expert vectors of its first and last word.
pub const ENDPOINTS: usize = 4 * HIDDEN;

/// A span: first word, last word (inclusive) and label or tag index.
pub type Span = (usize, usize, usize);
/// Spans and their probabilities.
pub type Scores = BTreeMap<Span, f32>;

/// The shared graph's outputs for one window of `words` words and `labels` labels.
#[derive(Debug, Clone, Copy)]
pub struct Shared<'a> {
    pub words: usize,
    pub labels: usize,
    /// Span logits `[words, MAX_WIDTH, labels]`.
    pub span_logits: &'a [f32],
    /// Presence logits `[labels]`.
    pub presence: &'a [f32],
    /// Shared word vectors `[words, HIDDEN]`.
    pub hidden: &'a [f32],
}

impl Shared<'_> {
    fn check(&self) -> Result<(), String> {
        check_len(
            "span logits",
            self.span_logits,
            self.words * MAX_WIDTH * self.labels,
        )?;
        check_len("presence logits", self.presence, self.labels)?;
        check_len("shared word vectors", self.hidden, self.words * HIDDEN)
    }

    fn span_logit(&self, first: usize, width: usize, label: usize) -> f32 {
        self.span_logits[(first * MAX_WIDTH + width) * self.labels + label]
    }
}

/// One expert graph's outputs for a window.
#[derive(Debug, Clone, Copy)]
pub struct ExpertOutputs<'a> {
    /// Private word states `[words, HIDDEN]`.
    pub state: &'a [f32],
    /// BIO logits `[words, 1 + 2K]`.
    pub bio: &'a [f32],
}

/// The fusion candidates of one expert: their spans (tag indices) and the three fusion inputs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Candidates {
    /// Candidate spans with the expert's tag index, sorted.
    pub keys: Vec<Span>,
    /// The expert's BIO spans, with the label they own.
    pub bio: BTreeSet<Span>,
    /// `[N, ENDPOINTS]`.
    pub endpoints: Vec<f32>,
    /// Tag index per candidate, `[N]`.
    pub tags: Vec<i64>,
    /// `[N, FEATURES]`.
    pub features: Vec<f32>,
}

/// The inputs of an expert's fusion graph for some [`Candidates`], each with its name and
/// shape.
pub struct FusionInputs<'c> {
    pub endpoints: (&'static str, Vec<usize>, &'c [f32]),
    pub tags: (&'static str, Vec<usize>, &'c [i64]),
    pub features: (&'static str, Vec<usize>, &'c [f32]),
}

impl Candidates {
    /// The fusion graph's inputs for these candidates.
    pub fn inputs(&self) -> FusionInputs<'_> {
        let count = self.keys.len();
        FusionInputs {
            endpoints: ("endpoints", vec![count, ENDPOINTS], &self.endpoints),
            tags: ("tags", vec![count], &self.tags),
            features: ("features", vec![count, FEATURES], &self.features),
        }
    }
}

fn check_len(name: &str, values: &[f32], expected: usize) -> Result<(), String> {
    if values.len() != expected {
        return Err(format!(
            "mGLiNERx {name} have {} values, expected {expected}",
            values.len()
        ));
    }
    if values.iter().any(|value| !value.is_finite()) {
        return Err(format!("mGLiNERx {name} are not finite"));
    }
    Ok(())
}

/// The probability of an f32 logit: [`crate::aggregation::sigmoid`], computed in f64 and
/// rounded once to the f32 the scores carry.
fn sigmoid(value: f32) -> f32 {
    crate::aggregation::sigmoid(f64::from(value)) as f32
}

fn log_sigmoid(value: f32) -> f32 {
    value.min(0.0) - (-value.abs()).exp().ln_1p()
}

/// The reference's `fuse`: the logit of `sigmoid(span) * sigmoid(presence)`.
pub fn fused_logit(span: f32, presence: f32) -> f32 {
    let log_probability = log_sigmoid(span) + log_sigmoid(presence);
    log_probability - (-log_probability.exp().min(1.0 - 1e-6)).ln_1p()
}

/// The logit of probability `cut`: a score is at or above `cut` when its logit is at or above
/// this. At the reference's 0.5 it is exactly 0, so the comparison stays the reference's.
fn cut_logit(cut: f32) -> f64 {
    let cut = f64::from(cut);
    (cut / (1.0 - cut)).ln()
}

/// One probability cut per label (`cuts`), each from 0 to 1.
pub(crate) fn check_cuts(cuts: &[f32], labels: usize) -> Result<(), String> {
    check_len("label cuts", cuts, labels)?;
    match cuts.iter().find(|cut| !(0.0..=1.0).contains(*cut)) {
        Some(cut) => Err(format!(
            "mGLiNERx: a label cut must be from 0 to 1, got {cut}"
        )),
        None => Ok(()),
    }
}

/// The shared head's spans at or above their label's probability cut (`cuts`, one per label;
/// the reference's is 0.5): span logit and presence fused.
pub fn raw_spans(shared: &Shared<'_>, cuts: &[f32]) -> Result<Scores, String> {
    shared.check()?;
    check_cuts(cuts, shared.labels)?;
    let cuts: Vec<f64> = cuts.iter().copied().map(cut_logit).collect();
    let mut raw = Scores::new();
    for first in 0..shared.words {
        for width in 0..MAX_WIDTH.min(shared.words - first) {
            for (label, &cut) in cuts.iter().enumerate() {
                let logit = fused_logit(
                    shared.span_logit(first, width, label),
                    shared.presence[label],
                );
                if f64::from(logit) >= cut {
                    raw.insert((first, first + width, label), sigmoid(logit));
                }
            }
        }
    }
    Ok(raw)
}

/// The reference's `spans`: BIO spans of per-word tag columns (0 = outside, `2t + 1` = begin
/// and `2t + 2` = inside of tag `t`). An inside without a begin starts a span; a begin or a
/// change of tag ends the open one.
pub fn bio_spans(columns: &[usize]) -> BTreeSet<Span> {
    let mut spans = BTreeSet::new();
    let mut open: Option<(usize, usize)> = None;
    for (index, &column) in columns.iter().chain([&0]).enumerate() {
        let tag = (column > 0).then(|| (column - 1) / 2);
        if let Some((start, open_tag)) = open {
            if tag != Some(open_tag) || column % 2 == 1 {
                spans.insert((start, index - 1, open_tag));
                open = None;
            }
        }
        if let (Some(tag), None) = (tag, open) {
            open = Some((index, tag));
        }
    }
    spans
}

/// Softmax of one word's BIO logits over the columns the route keeps: outside and the begin and
/// inside of every tag that owns a label.
fn restricted_softmax(logits: &[f32], route: &Route) -> Vec<f32> {
    let kept = |column: usize| column == 0 || route.cols[(column - 1) / 2].is_some();
    let max = (0..logits.len())
        .filter(|&column| kept(column))
        .map(|column| logits[column])
        .fold(f32::NEG_INFINITY, f32::max);
    let mut probabilities: Vec<f32> = (0..logits.len())
        .map(|column| {
            if kept(column) {
                (logits[column] - max).exp()
            } else {
                0.0
            }
        })
        .collect();
    let sum: f32 = probabilities.iter().sum();
    for value in &mut probabilities {
        *value /= sum;
    }
    probabilities
}

/// The first column with the highest probability, as NumPy's `argmax`.
fn argmax(values: &[f32]) -> usize {
    let mut best = 0;
    for (index, &value) in values.iter().enumerate() {
        if value > values[best] {
            best = index;
        }
    }
    best
}

/// The reference's `candidate_features` for one expert: the union of its BIO spans and the raw
/// spans of the labels it owns, with endpoint states and the twelve features of each.
pub fn candidates(
    shared: &Shared<'_>,
    raw: &Scores,
    route: &Route,
    expert: &ExpertOutputs<'_>,
) -> Result<Candidates, String> {
    shared.check()?;
    let words = shared.words;
    let columns = 1 + 2 * route.cols.len();
    check_len("expert states", expert.state, words * HIDDEN)?;
    check_len("expert BIO logits", expert.bio, words * columns)?;
    let local = |label: usize| route.cols.iter().position(|&col| col == Some(label));
    let shared_spans: BTreeMap<Span, f32> = raw
        .iter()
        .filter_map(|(&(a, b, label), &score)| local(label).map(|tag| ((a, b, tag), score)))
        .collect();
    let probabilities: Vec<Vec<f32>> = expert
        .bio
        .chunks_exact(columns)
        .map(|logits| restricted_softmax(logits, route))
        .collect();
    let tags: Vec<usize> = probabilities.iter().map(|row| argmax(row)).collect();
    let bio_local = bio_spans(&tags);
    let keys: BTreeSet<Span> = bio_local
        .iter()
        .chain(shared_spans.keys())
        .copied()
        .collect();
    let mut result = Candidates {
        bio: bio_local
            .iter()
            .filter_map(|&(a, b, tag)| route.cols[tag].map(|label| (a, b, label)))
            .collect(),
        ..Candidates::default()
    };
    for &(a, b, tag) in &keys {
        // Restricted BIO columns and shared spans both name owned tags only.
        let Some(label) = route.cols[tag] else {
            continue;
        };
        let begin = 2 * tag + 1;
        let inside = begin + 1;
        let run: Vec<f64> = std::iter::once(probabilities[a][begin])
            .chain((a + 1..=b).map(|word| probabilities[word][inside]))
            .map(f64::from)
            .collect();
        let after = if b + 1 < words {
            probabilities[b + 1][inside]
        } else {
            0.0
        };
        let length = b - a;
        result.features.extend([
            f32::from(u8::from(bio_local.contains(&(a, b, tag)))),
            shared_spans.get(&(a, b, tag)).copied().unwrap_or(0.0),
            probabilities[a][begin],
            run.iter().copied().fold(f64::INFINITY, f64::min) as f32,
            (run.iter().sum::<f64>() / run.len() as f64) as f32,
            after,
            probabilities[a][0],
            probabilities[b][0],
            (length as f64 / 10.0).min(1.0) as f32,
            f32::from(u8::from(length >= MAX_WIDTH)),
            sigmoid(shared.span_logit(a, length.min(MAX_WIDTH - 1), label)),
            sigmoid(shared.presence[label]),
        ]);
        for (source, word) in [
            (shared.hidden, a),
            (shared.hidden, b),
            (expert.state, a),
            (expert.state, b),
        ] {
            result
                .endpoints
                .extend_from_slice(&source[word * HIDDEN..(word + 1) * HIDDEN]);
        }
        result.tags.push(tag as i64);
        result.keys.push((a, b, tag));
    }
    Ok(result)
}

/// The reference's `apply_head` (not in safe mode): the labels this expert owns lose their
/// shared spans and keep the candidates its fusion head scores at their label's cut (`cuts`;
/// the reference's is 0.5) or more.
pub fn apply_head(
    merged: Scores,
    candidates: &Candidates,
    logits: &[f32],
    route: &Route,
    cuts: &[f32],
) -> Result<Scores, String> {
    check_len("fusion logits", logits, candidates.keys.len())?;
    let owned: HashSet<usize> = route.owned().collect();
    let mut kept: Scores = merged
        .into_iter()
        .filter(|((_, _, label), _)| !owned.contains(label))
        .collect();
    // Compared as logits, as the shared head's spans are: a cut of 1 keeps nothing, even
    // where the sigmoid rounds to 1 in f32.
    for (&(a, b, tag), &logit) in candidates.keys.iter().zip(logits) {
        let label = route.cols[tag].filter(|&label| {
            cuts.get(label)
                .is_some_and(|&cut| f64::from(logit) >= cut_logit(cut))
        });
        if let Some(label) = label {
            kept.insert((a, b, label), sigmoid(logit));
        }
    }
    Ok(kept)
}

/// The reference's `protected`: shared spans of labels no expert owns, shared spans at 0.9 or
/// more and those an expert's BIO tags agree with are anchors; a fused span stays only when it
/// overlaps no anchor. Linear in the spans: each is checked against the anchored words.
pub fn protected(
    raw: &Scores,
    bio: &BTreeSet<Span>,
    merged: Scores,
    owned: &HashSet<usize>,
) -> Scores {
    let anchors: Scores = raw
        .iter()
        .filter(|(span, &score)| {
            !owned.contains(&span.2) || f64::from(score) >= 0.9 || bio.contains(span)
        })
        .map(|(&span, &score)| (span, score))
        .collect();
    // `covered[w]` counts the anchored words before word `w`: a span overlaps an anchor when
    // its words hold one.
    let words = anchors.keys().map(|&(_, b, _)| b + 1).max().unwrap_or(0);
    let mut starts = vec![0_i64; words + 1];
    for &(a, b, _) in anchors.keys() {
        starts[a] += 1;
        starts[b + 1] -= 1;
    }
    let mut covered = Vec::with_capacity(words + 1);
    let (mut depth, mut count) = (0_i64, 0_usize);
    covered.push(0);
    for start in &starts[..words] {
        depth += start;
        count += usize::from(depth > 0);
        covered.push(count);
    }
    let anchored = |a: usize, b: usize| a < words && covered[(b + 1).min(words)] > covered[a];
    let mut kept = anchors.clone();
    for (span, score) in merged {
        if !anchored(span.0, span.1) {
            kept.insert(span, score);
        }
    }
    kept
}

/// The kept spans of one window at or above their label's cut (`cuts`): shared spans, then
/// each routed expert's fusion, then the protection of anchors. `fusion` runs an expert's
/// fusion graph on its candidates (never called without candidates) and returns one logit per
/// candidate.
pub fn window_spans(
    shared: &Shared<'_>,
    routes: &[Route],
    experts: &[ExpertOutputs<'_>],
    cuts: &[f32],
    mut fusion: impl FnMut(usize, &Candidates) -> Result<Vec<f32>, String>,
) -> Result<Scores, String> {
    let raw = raw_spans(shared, cuts)?;
    let owned: HashSet<usize> = routes.iter().flat_map(Route::owned).collect();
    let mut bio = BTreeSet::new();
    let mut merged = raw.clone();
    for (index, (route, expert)) in routes.iter().zip(experts).enumerate() {
        let candidates = candidates(shared, &raw, route, expert)?;
        bio.extend(candidates.bio.iter().copied());
        let logits = if candidates.keys.is_empty() {
            Vec::new()
        } else {
            fusion(index, &candidates)?
        };
        merged = apply_head(merged, &candidates, &logits, route, cuts)?;
    }
    Ok(protected(&raw, &bio, merged, &owned))
}

/// A predicted mention: byte offsets, label and probability.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Entity {
    pub start: usize,
    pub end: usize,
    pub label: String,
    pub score: f32,
}

/// The reference's `flat0` on mentions already at their label's cut: the best first, those
/// that overlap no better one, in text order.
pub fn flat(mut entities: Vec<Entity>) -> Vec<Entity> {
    entities.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then(left.start.cmp(&right.start))
            .then(left.end.cmp(&right.end))
            .then_with(|| left.label.cmp(&right.label))
    });
    let mut chosen: Vec<Entity> = Vec::new();
    for entity in entities {
        if chosen
            .iter()
            .all(|other| entity.start >= other.end || entity.end <= other.start)
        {
            chosen.push(entity);
        }
    }
    chosen.sort_by_key(|entity| entity.start);
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference's cut for both labels of the fixtures.
    const HALF: [f32; 2] = [0.5, 0.5];

    fn logit(probability: f32) -> f32 {
        (probability / (1.0 - probability)).ln()
    }

    #[test]
    fn bio_spans_follow_the_reference() {
        // O B-0 I-0 O B-1 B-1 I-1 I-0
        let spans = bio_spans(&[0, 1, 2, 0, 3, 3, 4, 2]);
        assert_eq!(
            spans.into_iter().collect::<Vec<_>>(),
            [(1, 2, 0), (4, 4, 1), (5, 6, 1), (7, 7, 0)]
        );
        // An inside opens a span, a span at the end closes.
        assert_eq!(
            bio_spans(&[2, 2]).into_iter().collect::<Vec<_>>(),
            [(0, 1, 0)]
        );
        assert!(bio_spans(&[]).is_empty());
        assert!(bio_spans(&[0, 0]).is_empty());
    }

    #[test]
    fn the_fused_probability_is_the_product_of_both_heads() {
        for (span, presence) in [(0.9f32, 0.8f32), (0.6, 0.9), (0.99, 0.2), (0.5, 0.999_999)] {
            let fused = sigmoid(fused_logit(logit(span), logit(presence)));
            assert!(
                (fused - span * presence).abs() < 1e-5,
                "{span} {presence} {fused}"
            );
        }
        assert!(fused_logit(30.0, 30.0).is_finite());
    }

    fn shared_fixture(words: usize, labels: usize) -> (Vec<f32>, Vec<f32>, Vec<f32>) {
        let mut spans = vec![-10.0; words * MAX_WIDTH * labels];
        let presence = vec![10.0; labels];
        let hidden = (0..words * HIDDEN)
            .map(|value| value as f32 / 1000.0)
            .collect();
        // Word 0 alone as label 0 at 0.95, words 1..=2 as label 1 at 0.7.
        spans[0] = logit(0.95);
        spans[(MAX_WIDTH + 1) * labels + 1] = logit(0.7);
        (spans, presence, hidden)
    }

    #[test]
    fn raw_spans_keep_valid_spans_at_one_half_and_refuse_bad_outputs() {
        let (mut spans, presence, hidden) = shared_fixture(3, 2);
        // A span past the last word is invalid even with a high logit.
        spans[(2 * MAX_WIDTH + 5) * 2] = 10.0;
        let shared = Shared {
            words: 3,
            labels: 2,
            span_logits: &spans,
            presence: &presence,
            hidden: &hidden,
        };
        let raw = raw_spans(&shared, &HALF).unwrap();
        assert_eq!(
            raw.keys().copied().collect::<Vec<_>>(),
            [(0, 0, 0), (1, 2, 1)]
        );
        assert!((raw[&(0, 0, 0)] - 0.95).abs() < 1e-3);
        let short = Shared {
            span_logits: &spans[1..],
            ..shared
        };
        assert!(raw_spans(&short, &HALF).is_err());
        let mut nan = spans.clone();
        nan[3] = f32::NAN;
        assert!(raw_spans(
            &Shared {
                span_logits: &nan,
                ..shared
            },
            &HALF
        )
        .is_err());
        // One cut per label, each from 0 to 1.
        assert!(raw_spans(&shared, &[0.5]).is_err());
        assert!(raw_spans(&shared, &[0.5, 1.5]).is_err());
    }

    /// A threshold is the caller's: at 0.3 a mention the model scores at 0.4 is kept, at the
    /// reference's 0.5 it is not, and each label keeps its own cut.
    #[test]
    fn a_cut_below_one_half_keeps_a_mention_scored_below_it() {
        let (mut spans, presence, hidden) = shared_fixture(3, 2);
        // Word 2 alone as label 0 at 0.4.
        spans[2 * MAX_WIDTH * 2] = logit(0.4);
        let shared = Shared {
            words: 3,
            labels: 2,
            span_logits: &spans,
            presence: &presence,
            hidden: &hidden,
        };
        let low = raw_spans(&shared, &[0.3, 0.5]).unwrap();
        assert!((low[&(2, 2, 0)] - 0.4).abs() < 1e-3);
        assert!(!raw_spans(&shared, &HALF).unwrap().contains_key(&(2, 2, 0)));
        // Label 1's mention at 0.7 goes under its own cut of 0.8.
        let strict = raw_spans(&shared, &[0.3, 0.8]).unwrap();
        assert!(strict.contains_key(&(2, 2, 0)) && !strict.contains_key(&(1, 2, 1)));
        let kept = window_spans(&shared, &[], &[], &[0.3, 0.5], |_, _| unreachable!()).unwrap();
        assert!(kept.contains_key(&(2, 2, 0)));
        // An expert's fusion score at 0.4 counts under a cut of 0.3 too.
        let route = Route {
            expert: 0,
            cols: vec![Some(0)],
        };
        let candidates = Candidates {
            keys: vec![(1, 1, 0)],
            tags: vec![0],
            ..Candidates::default()
        };
        let fused = |cut| {
            apply_head(
                Scores::new(),
                &candidates,
                &[logit(0.4)],
                &route,
                &[cut, 0.5],
            )
            .unwrap()
        };
        assert!(fused(0.3).contains_key(&(1, 1, 0)));
        assert!(fused(0.5).is_empty());
    }

    #[test]
    fn candidates_carry_the_reference_features_and_endpoints() {
        let (spans, presence, hidden) = shared_fixture(3, 2);
        let shared = Shared {
            words: 3,
            labels: 2,
            span_logits: &spans,
            presence: &presence,
            hidden: &hidden,
        };
        let raw = raw_spans(&shared, &HALF).unwrap();
        // One expert with two tags; tag 1 owns label 1, tag 0 owns nothing.
        let route = Route {
            expert: 0,
            cols: vec![None, Some(1)],
        };
        let state: Vec<f32> = (0..3 * HIDDEN).map(|value| -(value as f32)).collect();
        // Word 1 is B-1 and word 2 I-1; tag 0's columns would win but are masked.
        let bio = [
            0.0, 9.0, 9.0, -5.0, -5.0, //
            -5.0, 9.0, 9.0, 5.0, -5.0, //
            -5.0, 9.0, 9.0, -5.0, 5.0,
        ];
        let expert = ExpertOutputs {
            state: &state,
            bio: &bio,
        };
        let found = candidates(&shared, &raw, &route, &expert).unwrap();
        assert_eq!(found.keys, [(1, 2, 1)]);
        assert_eq!(found.bio.iter().copied().collect::<Vec<_>>(), [(1, 2, 1)]);
        assert_eq!(found.tags, [1]);
        assert_eq!(found.endpoints.len(), ENDPOINTS);
        assert_eq!(found.endpoints[0], hidden[HIDDEN]);
        assert_eq!(found.endpoints[HIDDEN], hidden[2 * HIDDEN]);
        assert_eq!(found.endpoints[2 * HIDDEN], state[HIDDEN]);
        assert_eq!(found.endpoints[3 * HIDDEN], state[2 * HIDDEN]);
        let row1 = restricted_softmax(&bio[5..10], &route);
        let row2 = restricted_softmax(&bio[10..15], &route);
        assert_eq!(row1[1], 0.0, "masked tag");
        let features = &found.features;
        assert_eq!(features.len(), FEATURES);
        assert_eq!(features[0], 1.0);
        assert!((features[1] - raw[&(1, 2, 1)]).abs() < 1e-7);
        assert_eq!(features[2], row1[3]);
        assert_eq!(features[3], row1[3].min(row2[4]));
        assert!((features[4] - (row1[3] + row2[4]) / 2.0).abs() < 1e-6);
        assert_eq!(features[5], 0.0, "no word after the span");
        assert_eq!(features[6], row1[0]);
        assert_eq!(features[7], row2[0]);
        assert!((features[8] - 0.1).abs() < 1e-7);
        assert_eq!(features[9], 0.0);
        assert!((features[10] - 0.7).abs() < 1e-3);
        assert!((features[11] - sigmoid(10.0)).abs() < 1e-7);
    }

    #[test]
    fn an_expert_replaces_the_shared_spans_of_its_labels() {
        let route = Route {
            expert: 0,
            cols: vec![Some(1)],
        };
        let raw = Scores::from([((0, 0, 0), 0.95), ((3, 4, 1), 0.6)]);
        let candidates = Candidates {
            keys: vec![(3, 4, 0), (5, 5, 0)],
            tags: vec![0, 0],
            ..Candidates::default()
        };
        let merged = apply_head(
            raw.clone(),
            &candidates,
            &[logit(0.8), logit(0.4)],
            &route,
            &HALF,
        )
        .unwrap();
        assert_eq!(
            merged.keys().copied().collect::<Vec<_>>(),
            [(0, 0, 0), (3, 4, 1)]
        );
        assert!((merged[&(3, 4, 1)] - 0.8).abs() < 1e-6);
        assert!(apply_head(raw, &candidates, &[0.0], &route, &HALF).is_err());
    }

    #[test]
    fn anchors_win_over_overlapping_fused_spans() {
        let owned = HashSet::from([1]);
        // Label 0 is unowned: its shared span is an anchor. A fused span that overlaps it goes.
        let raw = Scores::from([((0, 1, 0), 0.6), ((5, 6, 1), 0.7), ((8, 8, 1), 0.92)]);
        let merged = Scores::from([((1, 2, 1), 0.99), ((5, 7, 1), 0.8), ((10, 10, 1), 0.7)]);
        let kept = protected(&raw, &BTreeSet::new(), merged.clone(), &owned);
        assert_eq!(
            kept.keys().copied().collect::<Vec<_>>(),
            [(0, 1, 0), (5, 7, 1), (8, 8, 1), (10, 10, 1)]
        );
        // A BIO agreement makes an owned shared span an anchor too.
        let kept = protected(&raw, &BTreeSet::from([(5, 6, 1)]), merged, &owned);
        assert!(kept.contains_key(&(5, 6, 1)) && !kept.contains_key(&(5, 7, 1)));
    }

    proptest::proptest! {
        /// The linear overlap check keeps what checking every anchor keeps.
        #[test]
        fn protection_matches_the_pairwise_check(
            raw in proptest::collection::vec(((0usize..40, 0usize..6, 0usize..3), 0.0f32..1.0), 0..30),
            merged in proptest::collection::vec(((0usize..40, 0usize..30, 0usize..3), 0.0f32..1.0), 0..30),
        ) {
            let spans = |items: Vec<((usize, usize, usize), f32)>| -> Scores {
                items.into_iter().map(|((a, width, label), score)| ((a, a + width, label), score)).collect()
            };
            let (raw, merged) = (spans(raw), spans(merged));
            let owned = HashSet::from([1, 2]);
            let anchors: Scores = raw
                .iter()
                .filter(|(span, &score)| !owned.contains(&span.2) || f64::from(score) >= 0.9)
                .map(|(&span, &score)| (span, score))
                .collect();
            let mut expected = anchors.clone();
            for (&span, &score) in &merged {
                if !anchors.keys().any(|&(a, b, _)| a <= span.1 && span.0 <= b) {
                    expected.insert(span, score);
                }
            }
            proptest::prop_assert_eq!(protected(&raw, &BTreeSet::new(), merged, &owned), expected);
        }
    }

    #[test]
    fn a_fused_score_meets_its_cut_as_a_logit() {
        let route = Route {
            expert: 0,
            cols: vec![Some(0)],
        };
        let candidates = Candidates {
            keys: vec![(0, 0, 0), (1, 1, 0)],
            ..Candidates::default()
        };
        // 30 rounds to probability 1 in f32; a cut of 1 still keeps nothing.
        let kept = apply_head(Scores::new(), &candidates, &[30.0, 0.0], &route, &[1.0]).unwrap();
        assert!(kept.is_empty());
        let kept = apply_head(Scores::new(), &candidates, &[30.0, 0.0], &route, &[0.5]).unwrap();
        assert_eq!(
            kept.keys().copied().collect::<Vec<_>>(),
            [(0, 0, 0), (1, 1, 0)]
        );
    }

    #[test]
    fn the_anchor_threshold_compares_as_python_floats() {
        // 0.9 as f32 is below the decimal 0.9, so it is no anchor.
        let raw = Scores::from([((0, 0, 0), 0.9f32)]);
        let kept = protected(&raw, &BTreeSet::new(), Scores::new(), &HashSet::from([0]));
        assert!(kept.is_empty());
    }

    fn entity(start: usize, end: usize, label: &str, score: f32) -> Entity {
        Entity {
            start,
            end,
            label: label.into(),
            score,
        }
    }

    #[test]
    fn flat_keeps_the_best_non_overlapping_mentions_in_text_order() {
        let kept = flat(vec![
            entity(10, 20, "person", 0.7),
            entity(15, 25, "city", 0.9),
            entity(0, 5, "date", 0.4),
            entity(30, 35, "b", 0.8),
            entity(30, 35, "a", 0.8),
            entity(25, 30, "zip", 0.6),
        ]);
        // No floor of its own: the cuts were applied before.
        assert_eq!(
            kept,
            [
                entity(0, 5, "date", 0.4),
                entity(15, 25, "city", 0.9),
                entity(25, 30, "zip", 0.6),
                entity(30, 35, "a", 0.8)
            ]
        );
    }

    #[test]
    fn a_window_without_experts_keeps_the_shared_spans() {
        let (spans, presence, hidden) = shared_fixture(3, 2);
        let shared = Shared {
            words: 3,
            labels: 2,
            span_logits: &spans,
            presence: &presence,
            hidden: &hidden,
        };
        let kept = window_spans(&shared, &[], &[], &HALF, |_, _| unreachable!()).unwrap();
        assert_eq!(kept, raw_spans(&shared, &HALF).unwrap());
    }
}
