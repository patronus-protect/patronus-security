// SPDX-License-Identifier: MIT OR Apache-2.0
//! The `orca-sonar` block and its runtime, a port of the block's `block.py`:
//! TF-IDF (word 1-2 grams, `char_wb` n-grams) plus the 47 structural
//! features into linear heads, then small LightGBM forests on the linear
//! probabilities and the structural features.

use std::collections::{BTreeMap, HashMap};

use rustc_hash::FxHashMap;
use serde::Deserialize;

use super::markers::markers;
use super::py::{prefix, py_words, sklearn_tokens};
use super::segments::{cues, split, CUES};
use super::structure::{struct_features, STRUCT_FEATURES};
use super::{Routing, RoutingLabels, RoutingProbabilities, TextKind};
use crate::detectors::facts_common::block::BlockFile;
use crate::detectors::facts_common::model::{visit_char_wb_ngrams, Vocabulary};
use crate::detectors::facts_common::pyjson::py_round;

/// The forms whose probabilities open the look at the parts of a text.
const ASK_FORMS: [&str; 3] = ["user_request", "message", "structured_data"];

#[derive(Deserialize)]
struct Config {
    vocab: VocabConfig,
    word_ngram: [usize; 2],
    char_ngram: [usize; 2],
    topics: Vec<String>,
    forms: Vec<String>,
    kinds: Vec<String>,
    surfaces: Vec<String>,
    heads: Vec<HeadConfig>,
    maxc: usize,
    len_cap: usize,
    topic_thr: Vec<f64>,
    doc_thr: f64,
    doc_gate: f64,
    forests: HashMap<String, ForestConfig>,
    n_struct: usize,
}

#[derive(Deserialize)]
struct VocabConfig {
    word: Vec<String>,
    char: Vec<String>,
}

#[derive(Deserialize)]
struct HeadConfig {
    name: String,
    offset: usize,
    #[serde(default)]
    classes: Vec<usize>,
}

#[derive(Deserialize)]
struct ForestConfig {
    roots: Vec<usize>,
    num_class: usize,
    #[serde(default)]
    classes: Vec<usize>,
}

/// One output head: one linear output per class from `offset`; a softmax
/// head puts its probabilities at `classes` among the labels.
struct Head {
    offset: usize,
    classes: Vec<usize>,
}

impl Head {
    /// Softmax over the head's outputs, placed at its classes among `n` labels.
    fn softmax(&self, z: &[f64], n: usize) -> Vec<f64> {
        let mut out = vec![0.0; n];
        let p = softmax(&z[self.offset..self.offset + self.classes.len()]);
        for (&class, value) in self.classes.iter().zip(p) {
            out[class] = value;
        }
        out
    }
}

/// LightGBM trees as rows `[feature, threshold, left, right, value]`; a
/// negative feature marks a leaf, a split goes left when
/// `x[feature] <= threshold`.
pub(crate) struct Forest {
    nodes: Vec<[f64; 5]>,
    roots: Vec<usize>,
    num_class: usize,
}

impl Forest {
    /// Checks every node: features below `width`, children after their
    /// parent and inside the forest, so every walk ends at a leaf.
    pub(crate) fn new(
        nodes: Vec<[f64; 5]>,
        roots: Vec<usize>,
        num_class: usize,
        width: usize,
    ) -> Result<Self, String> {
        let n = nodes.len();
        let node_ok = |(index, node): (usize, &[f64; 5])| {
            node[0] < 0.0
                || (node[0].fract() == 0.0
                    && (node[0] as usize) < width
                    && [node[2], node[3]].iter().all(|&child| {
                        child.fract() == 0.0 && child > index as f64 && (child as usize) < n
                    }))
        };
        if num_class == 0
            || roots.is_empty()
            || !roots.len().is_multiple_of(num_class)
            || roots.iter().any(|&root| root >= n)
            || !nodes.iter().enumerate().all(node_ok)
        {
            return Err("malformed forest".into());
        }
        Ok(Self {
            nodes,
            roots,
            num_class,
        })
    }

    fn tree(&self, mut node: usize, x: &[f64]) -> f64 {
        loop {
            let [feature, threshold, left, right, value] = self.nodes[node];
            if feature < 0.0 {
                return value;
            }
            node = if x[feature as usize] <= threshold {
                left
            } else {
                right
            } as usize;
        }
    }

    /// The summed leaf values per class; trees of class `k` are the roots
    /// `k, k + num_class, ...`.
    pub(crate) fn raw(&self, x: &[f64]) -> Vec<f64> {
        let mut sums = vec![0.0; self.num_class];
        for (index, &root) in self.roots.iter().enumerate() {
            sums[index % self.num_class] += self.tree(root, x);
        }
        sums
    }

    /// Sigmoid of the sum for one class, else the softmax over the classes.
    pub(crate) fn predict(&self, x: &[f64]) -> Vec<f64> {
        let raw = self.raw(x);
        if self.num_class == 1 {
            vec![sigmoid(raw[0])]
        } else {
            softmax(&raw)
        }
    }
}

pub(crate) fn sigmoid(value: f64) -> f64 {
    1.0 / (1.0 + (-value).exp())
}

pub(crate) fn softmax(values: &[f64]) -> Vec<f64> {
    let max = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let exp: Vec<f64> = values.iter().map(|v| (v - max).exp()).collect();
    let sum: f64 = exp.iter().sum();
    exp.into_iter().map(|e| e / sum).collect()
}

/// The index of the first largest value (`numpy.argmax`).
fn argmax(values: &[f64]) -> usize {
    values.iter().enumerate().fold(
        0,
        |best, (index, &value)| {
            if value > values[best] {
                index
            } else {
                best
            }
        },
    )
}

/// One block's TF-IDF vocabulary and idf.
struct NgramBlock {
    vocabulary: Vocabulary,
    idf: Vec<f64>,
    /// The first weight row of the block.
    row: usize,
}

impl NgramBlock {
    /// L2-normalized sublinear TF-IDF `(row, value)` of `counts`, by index.
    fn tfidf(&self, counts: FxHashMap<u32, f64>, out: &mut Vec<(usize, f64)>) {
        let mut entries: Vec<(u32, f64)> = counts
            .into_iter()
            .map(|(index, n)| (index, (1.0 + n.ln()) * self.idf[index as usize]))
            .collect();
        entries.sort_unstable_by_key(|&(index, _)| index);
        let norm = entries.iter().map(|(_, v)| v * v).sum::<f64>().sqrt();
        let norm = if norm == 0.0 { 1.0 } else { norm };
        out.extend(
            entries
                .into_iter()
                .map(|(index, v)| (self.row + index as usize, v / norm)),
        );
    }
}

/// The vocabulary indices of each distinct lowercased word's `char_wb`
/// n-grams, kept for the parts of the same text.
type Seen = FxHashMap<String, Vec<u32>>;

/// A loaded `orca-sonar` block.
pub struct OrcaBlock {
    word: NgramBlock,
    char: NgramBlock,
    char_ngram: (usize, usize),
    /// Weight rows (word, char, structural features) of `outputs` each.
    weights: Vec<f32>,
    outputs: usize,
    intercepts: Vec<f64>,
    struct_mean: Vec<f64>,
    struct_scale: Vec<f64>,
    struct_row: usize,
    pub(super) topics: Vec<String>,
    forms: Vec<String>,
    kinds: Vec<String>,
    surfaces: Vec<String>,
    topics_offset: usize,
    contains_document_offset: usize,
    document_offset: usize,
    form: Head,
    format: Head,
    surface: Head,
    maxc: usize,
    len_cap: usize,
    pub(super) topic_thr: Vec<f64>,
    pub(super) doc_thr: f64,
    doc_gate: f64,
    ask_forms: [usize; 3],
    topic_forests: Vec<Forest>,
    format_forest: Forest,
    format_classes: Vec<usize>,
    document_forest: Forest,
}

/// The probabilities of every head (`OrcaBlock.probabilities`).
#[derive(Clone, Debug, PartialEq)]
pub struct OrcaProbabilities {
    pub topics: Vec<f64>,
    pub form: Vec<f64>,
    pub contains_document: f64,
    pub format: Vec<f64>,
    pub surface: Vec<f64>,
}

impl OrcaBlock {
    /// The model of an `orca-sonar` block file.
    pub fn read(block: &BlockFile) -> Result<Self, String> {
        block.require_kind(crate::warmup::ORCA_BLOCK.kind)?;
        let cfg: Config = serde_json::from_str(block.meta("config")?)
            .map_err(|error| format!("orca block config: {error}"))?;
        let bad = |what: &str| format!("orca block: {what}");
        if cfg.word_ngram != [1, 2]
            || cfg.char_ngram[0] < 1
            || cfg.char_ngram[0] > cfg.char_ngram[1]
        {
            return Err(bad("unsupported n-gram ranges"));
        }
        if cfg.n_struct != STRUCT_FEATURES {
            return Err(bad("unsupported structural features"));
        }
        let f64s = |key: &str, len: usize| -> Result<Vec<f64>, String> {
            let (values, shape) = block.f64s(key)?;
            (shape == [len]).then_some(values).ok_or_else(|| bad(key))
        };
        let idf = |key: &str, len: usize| -> Result<Vec<f64>, String> {
            let (values, shape) = block.f32s(key)?;
            (shape == [len])
                .then(|| values.into_iter().map(f64::from).collect())
                .ok_or_else(|| bad(key))
        };
        let (nw, nc) = (cfg.vocab.word.len(), cfg.vocab.char.len());
        let word = NgramBlock {
            vocabulary: Vocabulary::from_names(&cfg.vocab.word, "orca word")?,
            idf: idf("word_idf", nw)?,
            row: 0,
        };
        let char = NgramBlock {
            vocabulary: Vocabulary::from_names(&cfg.vocab.char, "orca char")?,
            idf: idf("char_idf", nc)?,
            row: nw,
        };
        let (weights, shape) = block.f32s("weights")?;
        let outputs = match shape[..] {
            [rows, outputs] if rows == nw + nc + STRUCT_FEATURES => outputs,
            _ => return Err(bad("weights")),
        };
        let (intercepts, shape) = block.f32s("intercepts")?;
        if shape != [outputs] {
            return Err(bad("intercepts"));
        }
        let heads: BTreeMap<&str, &HeadConfig> =
            cfg.heads.iter().map(|h| (h.name.as_str(), h)).collect();
        let head = |name: &str, len: usize| -> Result<Head, String> {
            let h = heads
                .get(name)
                .ok_or_else(|| bad(&format!("no {name} head")))?;
            let classes = if h.classes.is_empty() {
                (0..len).collect()
            } else {
                h.classes.clone()
            };
            if h.offset + classes.len() > outputs || classes.iter().any(|&c| c >= len) {
                return Err(bad(&format!("{name} head")));
            }
            Ok(Head {
                offset: h.offset,
                classes,
            })
        };
        let (t, f, k) = (cfg.topics.len(), cfg.forms.len(), cfg.kinds.len());
        let topics_offset = head("topics", t)?.offset;
        let contains_document_offset = head("contains_document", 1)?.offset;
        let document_offset = head("document", 1)?.offset;
        let form = head("form", f)?;
        let format = head("format", k)?;
        let surface = head("surface", cfg.surfaces.len())?;
        if t == 0 || cfg.topic_thr.len() != t {
            return Err(bad("topic thresholds"));
        }
        let ask_forms = ASK_FORMS.map(|name| cfg.forms.iter().position(|f| f == name));
        let [Some(a), Some(b), Some(c)] = ask_forms else {
            return Err(bad("forms"));
        };
        let mut forest_configs = cfg.forests;
        let mut load_forest = |name: &str, width: usize| -> Result<(Forest, Vec<usize>), String> {
            let fc = forest_configs
                .remove(name)
                .ok_or_else(|| bad(&format!("no {name} forest")))?;
            let (values, shape) = block.f64s(&format!("forest_{name}"))?;
            if shape.len() != 2 || shape[1] != 5 {
                return Err(bad(&format!("forest {name}")));
            }
            let nodes = values.as_chunks::<5>().0.to_vec();
            let forest = Forest::new(nodes, fc.roots, fc.num_class, width)
                .map_err(|error| bad(&format!("{error} {name}")))?;
            Ok((forest, fc.classes))
        };
        let topic_width = t + f + 1 + STRUCT_FEATURES;
        let topic_forests = (0..t)
            .map(|index| {
                let (forest, _) = load_forest(&format!("topic{index}"), topic_width)?;
                (forest.num_class == 1)
                    .then_some(forest)
                    .ok_or_else(|| bad("topic forest"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (format_forest, format_classes) = load_forest("format", k + STRUCT_FEATURES + 1)?;
        if format_forest.num_class != format_classes.len() || format_classes.iter().any(|&c| c >= k)
        {
            return Err(bad("format forest classes"));
        }
        let (document_forest, _) = load_forest("document", 1 + 5 * f + CUES + STRUCT_FEATURES)?;
        if document_forest.num_class != 1 {
            return Err(bad("document forest"));
        }
        if let Some(name) = forest_configs.keys().next() {
            return Err(bad(&format!("unsupported forest {name}")));
        }
        Ok(Self {
            word,
            char,
            char_ngram: (cfg.char_ngram[0], cfg.char_ngram[1]),
            weights,
            outputs,
            intercepts: intercepts.into_iter().map(f64::from).collect(),
            struct_mean: f64s("struct_mean", STRUCT_FEATURES)?,
            struct_scale: f64s("struct_scale", STRUCT_FEATURES)?,
            struct_row: nw + nc,
            topics: cfg.topics,
            forms: cfg.forms,
            kinds: cfg.kinds,
            surfaces: cfg.surfaces,
            topics_offset,
            contains_document_offset,
            document_offset,
            form,
            format,
            surface,
            maxc: cfg.maxc,
            len_cap: cfg.len_cap,
            topic_thr: cfg.topic_thr,
            doc_thr: cfg.doc_thr,
            doc_gate: cfg.doc_gate,
            ask_forms: [a, b, c],
            topic_forests,
            format_forest,
            format_classes,
            document_forest,
        })
    }

    /// The scaled structural features of `t`: `(f - mean) / scale`, clipped
    /// to ±5 and narrowed to f32 as the reference does.
    fn scaled_struct(&self, t: &str) -> [f64; STRUCT_FEATURES] {
        let raw = struct_features(t);
        std::array::from_fn(|k| {
            ((raw[k] - self.struct_mean[k]) / self.struct_scale[k]).clamp(-5.0, 5.0) as f32 as f64
        })
    }

    /// The linear outputs and scaled structural features of `t` (`linear`).
    fn linear(&self, t: &str, seen: &mut Seen) -> (Vec<f64>, [f64; STRUCT_FEATURES]) {
        let low = t.to_lowercase();
        let mut words: FxHashMap<&str, u32> = FxHashMap::default();
        for word in py_words(&low) {
            *words.entry(word).or_default() += 1;
        }
        let mut char_counts: FxHashMap<u32, f64> = FxHashMap::default();
        for (word, times) in words {
            if !seen.contains_key(word) {
                let mut grams = Vec::new();
                let (lo, hi) = self.char_ngram;
                visit_char_wb_ngrams(word, lo, hi, false, |gram, _| {
                    grams.extend(self.char.vocabulary.get(gram));
                });
                seen.insert(word.to_string(), grams);
            }
            for &gram in &seen[word] {
                *char_counts.entry(gram).or_default() += f64::from(times);
            }
        }
        let mut word_counts: FxHashMap<u32, f64> = FxHashMap::default();
        let tokens: Vec<&str> = sklearn_tokens(&low).collect();
        let mut bigram = String::new();
        for (index, token) in tokens.iter().enumerate() {
            if let Some(id) = self.word.vocabulary.get(token) {
                *word_counts.entry(id).or_default() += 1.0;
            }
            if let Some(next) = tokens.get(index + 1) {
                bigram.clear();
                bigram.push_str(token);
                bigram.push(' ');
                bigram.push_str(next);
                if let Some(id) = self.word.vocabulary.get(&bigram) {
                    *word_counts.entry(id).or_default() += 1.0;
                }
            }
        }
        let mut features =
            Vec::with_capacity(word_counts.len() + char_counts.len() + STRUCT_FEATURES);
        self.word.tfidf(word_counts, &mut features);
        self.char.tfidf(char_counts, &mut features);
        let s = self.scaled_struct(t);
        features.extend(s.iter().enumerate().map(|(k, &v)| (self.struct_row + k, v)));
        let mut z = self.intercepts.clone();
        for (row, value) in features {
            let weights = &self.weights[row * self.outputs..(row + 1) * self.outputs];
            for (out, &weight) in z.iter_mut().zip(weights) {
                *out += value * f64::from(weight);
            }
        }
        (z, s)
    }

    /// `contains_document` from the text and its parts (`_document`).
    fn document(&self, t: &str, z: &[f64], s: &[f64; STRUCT_FEATURES], seen: &mut Seen) -> f64 {
        let n = self.forms.len();
        let mut x = Vec::with_capacity(1 + 5 * n + CUES + STRUCT_FEATURES);
        x.push(sigmoid(z[self.document_offset]));
        x.extend(self.form.softmax(z, n));
        for part in split(t) {
            let (zp, _) = self.linear(part, seen);
            x.extend(self.form.softmax(&zp, n));
        }
        x.extend(cues(t));
        x.extend(s);
        self.document_forest.predict(&x)[0]
    }

    /// The probabilities of every head for `text` (`probabilities`): the
    /// model reads its first `maxc` code points.
    pub fn probabilities(&self, text: &str) -> OrcaProbabilities {
        let t = prefix(text, self.maxc);
        let mut seen = Seen::default();
        let (z, s) = self.linear(t, &mut seen);
        let topics = &z[self.topics_offset..self.topics_offset + self.topics.len()];
        let linear_topics: Vec<f64> = topics.iter().map(|&v| sigmoid(v)).collect();
        let linear_document = sigmoid(z[self.contains_document_offset]);
        let form = self.form.softmax(&z, self.forms.len());
        let kinds = self.format.softmax(&z, self.kinds.len());
        let mut g = Vec::with_capacity(linear_topics.len() + form.len() + 1 + STRUCT_FEATURES);
        g.extend(&linear_topics);
        g.extend(&form);
        g.push(linear_document);
        g.extend(s);
        let topics = self
            .topic_forests
            .iter()
            .map(|forest| forest.predict(&g)[0])
            .collect();
        let mut x = kinds;
        x.extend(s);
        let length = text.chars().take(self.len_cap).count();
        x.push((length as f64).ln_1p());
        let mut format = vec![0.0; self.kinds.len()];
        for (&class, p) in self
            .format_classes
            .iter()
            .zip(self.format_forest.predict(&x))
        {
            format[class] = p;
        }
        let ask: f64 = self.ask_forms.iter().map(|&index| form[index]).sum();
        let contains_document = if ask >= self.doc_gate {
            self.document(t, &z, &s, &mut seen)
        } else {
            0.0
        };
        OrcaProbabilities {
            topics,
            form,
            contains_document,
            format,
            surface: self.surface.softmax(&z, self.surfaces.len()),
        }
    }

    /// Labels and rounded probabilities of `text` (`assess`), and their
    /// text kind at `min_confidence` ([`TextKind::of`]); no profiles. The
    /// unrounded probabilities come with them, for
    /// [`Self::sensitive_document`].
    pub fn assess(&self, text: &str, min_confidence: f64) -> (Routing, OrcaProbabilities) {
        let p = self.probabilities(text);
        let main = argmax(&p.topics);
        let form = argmax(&p.form);
        let named = |names: &[String], values: &[f64]| -> BTreeMap<String, f64> {
            names
                .iter()
                .zip(values)
                .map(|(name, &value)| (name.clone(), py_round(value, 4)))
                .collect()
        };
        let labels = RoutingLabels {
            topics: self
                .topics
                .iter()
                .zip(&p.topics)
                .zip(&self.topic_thr)
                .enumerate()
                .filter(|&(index, ((_, &value), &threshold))| value >= threshold || index == main)
                .map(|(_, ((name, _), _))| name.clone())
                .collect(),
            form: self.forms[form].clone(),
            contains_document: p.contains_document >= self.doc_thr,
            format: self.kinds[argmax(&p.format)].clone(),
            surface: self.surfaces[argmax(&p.surface)].clone(),
            markers: markers(text).into_iter().map(String::from).collect(),
        };
        let mut rounded = RoutingProbabilities {
            topics: named(&self.topics, &p.topics),
            form: py_round(p.form[form], 4),
            contains_document: py_round(p.contains_document, 4),
            format: named(&self.kinds, &p.format),
            surface: named(&self.surfaces, &p.surface),
            text_kind: 0.0,
        };
        let (text_kind, confidence) = TextKind::of(&labels, &rounded, min_confidence);
        rounded.text_kind = confidence;
        let routing = Routing {
            labels,
            p: rounded,
            text_kind,
            profiles: BTreeMap::new(),
        };
        (routing, p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two stumps for class 0 and 1 interleaved: x[0] <= 0.5 decides.
    fn stumps() -> Forest {
        let nodes = vec![
            [0.0, 0.5, 1.0, 2.0, 0.0],
            [-1.0, 0.0, 0.0, 0.0, 1.0],
            [-1.0, 0.0, 0.0, 0.0, -1.0],
            [1.0, 2.0, 4.0, 5.0, 0.0],
            [-1.0, 0.0, 0.0, 0.0, 0.25],
            [-1.0, 0.0, 0.0, 0.0, 0.75],
        ];
        Forest::new(nodes, vec![0, 3], 2, 2).unwrap()
    }

    #[test]
    fn forest_walks_left_on_less_or_equal_and_interleaves_classes() {
        let forest = stumps();
        assert_eq!(forest.raw(&[0.5, 2.0]), [1.0, 0.25]);
        assert_eq!(forest.raw(&[0.6, 2.1]), [-1.0, 0.75]);
        let p = forest.predict(&[0.5, 2.0]);
        let e = (1.0f64 - 0.25).exp();
        assert!((p[0] - e / (e + 1.0)).abs() < 1e-15);
        assert!((p.iter().sum::<f64>() - 1.0).abs() < 1e-15);
        let one = Forest::new(vec![[-1.0, 0.0, 0.0, 0.0, 0.0]], vec![0, 0], 1, 1).unwrap();
        assert_eq!(one.predict(&[0.0]), [0.5]);
    }

    #[test]
    fn malformed_forests_are_refused() {
        let leaf = [-1.0, 0.0, 0.0, 0.0, 0.0];
        // a child before its parent could loop
        assert!(Forest::new(vec![leaf, [0.0, 0.0, 0.0, 0.0, 0.0]], vec![1], 1, 1).is_err());
        // a feature outside the input
        assert!(Forest::new(vec![[3.0, 0.0, 1.0, 2.0, 0.0], leaf, leaf], vec![0], 1, 2).is_err());
        // a child outside the forest, a root outside, roots not a multiple of the classes
        assert!(Forest::new(vec![[0.0, 0.0, 1.0, 9.0, 0.0], leaf], vec![0], 1, 1).is_err());
        assert!(Forest::new(vec![leaf], vec![1], 1, 1).is_err());
        assert!(Forest::new(vec![leaf], vec![0, 0, 0], 2, 1).is_err());
    }

    #[test]
    fn heads_follow_numpy() {
        let p = softmax(&[1.0, 2.0, 3.0]);
        assert!((p[2] - 0.665_240_955_774_821_6).abs() < 1e-15);
        assert_eq!(softmax(&[1000.0, 1000.0]), [0.5, 0.5]);
        assert_eq!(sigmoid(0.0), 0.5);
        assert_eq!(argmax(&[0.1, 0.3, 0.3]), 1);
        let head = Head {
            offset: 1,
            classes: vec![2, 0],
        };
        let q = head.softmax(&[9.0, 0.0, 0.0], 3);
        assert_eq!(q, [0.5, 0.0, 0.5]);
    }
}
