// SPDX-License-Identifier: MIT OR Apache-2.0
//! The mGLiNERx ONNX engine: the shared graph, one BIO graph and one fusion graph per
//! expert, run on one window at a time as the reference's `OrtRecognizer`. In process each
//! window runs on a set of sessions of its own in the process's L3 pool ([`crate::l3_pool`]),
//! so windows and texts run side by side on free places.
use super::{
    decode::{self, Candidates, Entity, ExpertOutputs, Shared, HIDDEN, MAX_WIDTH},
    routing::{self, Assignments, Inventory, Route, PINNED},
    windows::{self, Collated, Prompt, Specials},
    words,
};
use crate::{
    ml::{mmbert_tokenizer::MmbertPairTokenizer, tokenizer_store::global_tokenizer_store},
    model_assets::ModelSpec,
    ExecutionBackend, OnnxRuntimeOptions, ScanControl, ScanError,
};
#[cfg(ort_rc_10)]
use ort::tensor::PrimitiveTensorElementType;
#[cfg(not(ort_rc_10))]
use ort::value::PrimitiveTensorElementType;
use ort::{
    session::{Session, SessionOutputs},
    value::{DynValue, Tensor},
};
use std::{
    ops::Range,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, PoisonError},
};

/// The pinned mGLiNERx revision (Apache-2.0), FP16 graphs with every expert.
pub const MGLINERX: ModelSpec = ModelSpec::new(
    "mglinerx",
    "patronus-studio/mGLiNERx",
    "af3188e387b8eb69c2414e1a16256224b73ae1d6",
    "dynamic_pii/mglinerx",
);

const SHARED_GRAPH: &str = "onnx/fp16/model.onnx";
const ENTITY_TOKEN: &str = "<<ENT>>";
const SEPARATOR_TOKEN: &str = "<<SEP>>";
/// Longest word, in bytes, that is tokenized; the model reads a word at its first token, so a
/// longer word keeps its start only. It bounds the tokens of one word to a fraction of a window.
const MAX_WORD_BYTES: usize = 1_024;
/// Longest label, in bytes.
const MAX_LABEL_BYTES: usize = 1_024;

/// The files every model directory holds, whichever experts it loads.
const SUPPORT_FILES: [&str; 4] = [
    "experts.json",
    "gliner_config.json",
    "tokenizer.json",
    SHARED_GRAPH,
];

/// One graph of mGLiNERx: its file in the model directory and the Triton model that serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Graph<'a> {
    /// The shared graph, `onnx/fp16/model.onnx`.
    Shared,
    /// Expert `<id>`'s BIO graph, `onnx/fp16/<id>.onnx`.
    Bio(&'a str),
    /// Expert `<id>`'s fusion graph, `onnx/fusion/<id>.onnx`.
    Fusion(&'a str),
}

impl<'a> Graph<'a> {
    /// The shared graph, then the BIO and fusion graph of each of `experts`, in their order.
    pub fn of(experts: &'a [impl AsRef<str>]) -> impl Iterator<Item = Graph<'a>> {
        std::iter::once(Graph::Shared).chain(
            experts
                .iter()
                .flat_map(|expert| [Graph::Bio(expert.as_ref()), Graph::Fusion(expert.as_ref())]),
        )
    }

    /// Its file, relative to the model directory.
    pub fn file(self) -> String {
        match self {
            Graph::Shared => SHARED_GRAPH.to_string(),
            Graph::Bio(expert) => format!("onnx/fp16/{expert}.onnx"),
            Graph::Fusion(expert) => format!("onnx/fusion/{expert}.onnx"),
        }
    }

    /// The Triton model that serves it for the pinned revision ([`MGLINERX`]).
    pub fn triton_model(self) -> String {
        let revision = MGLINERX.revision;
        match self {
            Graph::Shared => format!("mglinerx_{revision}_shared"),
            Graph::Bio(expert) => format!("mglinerx_{revision}_bio_{expert}"),
            Graph::Fusion(expert) => format!("mglinerx_{revision}_fusion_{expert}"),
        }
    }
}

/// The files of the model: [`SUPPORT_FILES`], then the BIO and fusion graph of each expert of
/// the pinned inventory ([`PINNED`]), in its order.
pub static FILES: LazyLock<Vec<String>> = LazyLock::new(|| {
    let experts: Vec<&str> = PINNED
        .experts
        .iter()
        .map(|expert| expert.id.as_str())
        .collect();
    SUPPORT_FILES
        .map(String::from)
        .into_iter()
        .chain(Graph::of(&experts).skip(1).map(Graph::file))
        .collect()
});

/// The files of [`FILES`] a model with `experts` loads: [`SUPPORT_FILES`] and both graphs of
/// each of `experts`, and no other expert's.
pub fn files_for(experts: &[impl AsRef<str>]) -> Vec<&'static str> {
    let support = SUPPORT_FILES.len();
    let graphs = PINNED
        .experts
        .iter()
        .enumerate()
        .filter(|(_, expert)| experts.iter().any(|id| id.as_ref() == expert.id))
        .flat_map(|(index, _)| &FILES[support + 2 * index..support + 2 * index + 2]);
    FILES[..support]
        .iter()
        .chain(graphs)
        .map(String::as_str)
        .collect()
}

/// The inputs of the shared graph for one window of `words` words and `labels` labels.
#[derive(Debug, Clone, PartialEq)]
pub struct SharedInputs {
    /// `input_ids`, `[1, T]`.
    pub input_ids: Vec<i64>,
    /// `words`: position of each word's first token, `[W]`.
    pub words: Vec<i64>,
    /// `labels`: position of each label marker, `[C]`.
    pub labels: Vec<i64>,
    /// `spans`, `[1, W * MAX_WIDTH, 2]`.
    pub spans: Vec<i64>,
    /// `mask`, `[1, W * MAX_WIDTH]`.
    pub mask: Vec<i64>,
}

impl SharedInputs {
    fn new(collated: &Collated) -> Self {
        let (spans, mask) = windows::span_inputs(collated.words.len());
        Self {
            input_ids: collated.input_ids.clone(),
            words: collated.words.clone(),
            labels: collated.labels.clone(),
            spans,
            mask,
        }
    }

    /// Each input's name, shape and values, in the graph's order.
    pub fn tensors(&self) -> [(&'static str, Vec<usize>, &[i64]); 5] {
        let words = self.words.len();
        [
            ("input_ids", vec![1, self.input_ids.len()], &self.input_ids),
            ("words", vec![words], &self.words),
            ("labels", vec![self.labels.len()], &self.labels),
            ("spans", vec![1, words * MAX_WIDTH, 2], &self.spans),
            ("mask", vec![1, words * MAX_WIDTH], &self.mask),
        ]
    }
}

/// The outputs of the shared graph ([`Self::names`]).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SharedOutputs {
    /// `span_logits`, `[W, MAX_WIDTH, C]`.
    pub span_logits: Vec<f32>,
    /// `presence_logits`, `[C]`.
    pub presence: Vec<f32>,
    /// `shared`: shared word vectors, `[W, HIDDEN]`.
    pub hidden: Vec<f32>,
    /// `tail`: the expert graphs' input, `[5, 1, W, HIDDEN]`.
    pub tail: Vec<f32>,
}

impl SharedOutputs {
    /// Each output's name and number of values for a window of `words` words and `labels`
    /// labels, in the order of the fields.
    pub fn names(words: usize, labels: usize) -> [(&'static str, usize); 4] {
        [
            ("span_logits", words * MAX_WIDTH * labels),
            ("presence_logits", labels),
            ("shared", words * HIDDEN),
            ("tail", 5 * words * HIDDEN),
        ]
    }

    /// The outputs, each read by its name with `read`.
    pub fn read(
        mut read: impl FnMut(&'static str) -> Result<Vec<f32>, ScanError>,
    ) -> Result<Self, ScanError> {
        let [span_logits, presence, hidden, tail] = Self::names(0, 0).map(|(name, _)| name);
        Ok(Self {
            span_logits: read(span_logits)?,
            presence: read(presence)?,
            hidden: read(hidden)?,
            tail: read(tail)?,
        })
    }
}

/// The input of an expert's BIO graph: the shared graph's `tail` for a window of `words` words.
pub fn bio_input(words: usize) -> (&'static str, [usize; 4]) {
    ("tail", [5, 1, words, HIDDEN])
}

/// The outputs of an expert's BIO graph with `tags` BIO tags for a window of `words` words,
/// each with its number of values: its `state` and its `bio` scores.
pub fn bio_outputs(words: usize, tags: usize) -> [(&'static str, usize); 2] {
    [("state", words * HIDDEN), ("bio", words * (1 + 2 * tags))]
}

/// The output of an expert's fusion graph: one score per candidate.
pub const FUSION_OUTPUT: &str = "scores";

/// The graphs of mGLiNERx, run in process ([`Mglinerx::open`]) or by a caller, such as a Triton
/// client ([`Mglinerx::with_graphs`]). Each call gets one window.
pub trait Graphs: Send {
    /// The shared graph (`onnx/fp16/model.onnx`).
    fn shared(&mut self, inputs: &SharedInputs) -> Result<SharedOutputs, ScanError>;
    /// Expert `expert`'s BIO graph (`onnx/fp16/<expert>.onnx`) on the shared graph's `tail`
    /// (`[5, 1, words, HIDDEN]`): its `state` (`[words, HIDDEN]`) and `bio` (`[words, 1 + 2K]`).
    fn bio(
        &mut self,
        expert: &str,
        tail: &[f32],
        words: usize,
    ) -> Result<(Vec<f32>, Vec<f32>), ScanError>;
    /// Expert `expert`'s fusion graph (`onnx/fusion/<expert>.onnx`): one logit per candidate.
    fn fusion(&mut self, expert: &str, candidates: &Candidates) -> Result<Vec<f32>, ScanError>;
}

/// The graphs in process: one ONNX Runtime session each, a set per run of the L3 pool.
struct LocalGraphs {
    shared: Session,
    /// The loaded experts' BIO and fusion sessions, by expert id.
    experts: Vec<(String, Session, Session)>,
}

impl LocalGraphs {
    fn expert(&mut self, id: &str) -> Result<&mut (String, Session, Session), ScanError> {
        self.experts
            .iter_mut()
            .find(|(loaded, ..)| loaded == id)
            .ok_or_else(|| inference(format!("expert {id} is not loaded")))
    }
}

impl Graphs for LocalGraphs {
    fn shared(&mut self, inputs: &SharedInputs) -> Result<SharedOutputs, ScanError> {
        let tensors = inputs
            .tensors()
            .into_iter()
            .map(|(name, shape, values)| input(name, shape, values.to_vec()))
            .collect::<Result<Vec<_>, _>>()?;
        let outputs = self.shared.run(tensors).map_err(inference)?;
        SharedOutputs::read(|name| output(&outputs, name))
    }

    fn bio(
        &mut self,
        expert: &str,
        tail: &[f32],
        words: usize,
    ) -> Result<(Vec<f32>, Vec<f32>), ScanError> {
        let (_, bio, _) = self.expert(expert)?;
        let (name, shape) = bio_input(words);
        let outputs = bio
            .run(vec![input(name, shape.to_vec(), tail.to_vec())?])
            .map_err(inference)?;
        let [(state, _), (scores, _)] = bio_outputs(words, 0);
        Ok((output(&outputs, state)?, output(&outputs, scores)?))
    }

    fn fusion(&mut self, expert: &str, candidates: &Candidates) -> Result<Vec<f32>, ScanError> {
        let (_, _, fusion) = self.expert(expert)?;
        let inputs = candidates.inputs();
        let outputs = fusion
            .run(vec![
                input(
                    inputs.endpoints.0,
                    inputs.endpoints.1,
                    inputs.endpoints.2.to_vec(),
                )?,
                input(inputs.tags.0, inputs.tags.1, inputs.tags.2.to_vec())?,
                input(
                    inputs.features.0,
                    inputs.features.1,
                    inputs.features.2.to_vec(),
                )?,
            ])
            .map_err(inference)?;
        output(&outputs, FUSION_OUTPUT)
    }
}

/// A text split into words, each word tokenized once: windows are planned and run on it
/// without tokenizing again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The byte range of each word.
    pub words: Vec<Range<usize>>,
    tokens: Vec<Vec<u32>>,
}

impl Document {
    /// The words that lie inside the bytes `bytes`.
    pub fn words_in(&self, bytes: Range<usize>) -> Range<usize> {
        let start = self.words.partition_point(|word| word.start < bytes.start);
        let end = self.words.partition_point(|word| word.end <= bytes.end);
        start..end.max(start)
    }

    /// The bytes of the words `words`.
    pub fn bytes(&self, words: Range<usize>) -> Range<usize> {
        if words.is_empty() {
            return 0..0;
        }
        self.words[words.start].start..self.words[words.end - 1].end
    }
}

/// The labels of one group, prepared once for all its windows ([`Mglinerx::query`]): their
/// prompt, tokenized once, their routes and the cut of each label.
pub struct Query {
    labels: Vec<String>,
    prompt: Prompt,
    routes: Vec<Route>,
    cuts: Vec<f32>,
}

impl Query {
    /// The labels, as mGLiNERx reads them.
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// The cut of each label, in the order of [`Self::labels`].
    pub fn cuts(&self) -> &[f32] {
        &self.cuts
    }
}

/// Where a loaded mGLiNERx runs its graphs.
enum GraphRunner {
    /// In process: a set of sessions per run, in the L3 pool.
    Local(crate::l3_pool::L3Sessions<LocalGraphs>),
    /// A caller's graphs (such as a Triton client), one window at a time.
    Caller(Mutex<Box<dyn Graphs>>),
}

/// A loaded mGLiNERx: tokenizer, the shared graph and the graphs of the experts it loaded.
pub struct Mglinerx {
    dir: PathBuf,
    tokenizer: Arc<MmbertPairTokenizer>,
    specials: Specials,
    /// Inventory indices of the loaded experts, in inventory order.
    loaded: Vec<usize>,
    graphs: GraphRunner,
}

fn asset(error: impl std::fmt::Display) -> ScanError {
    ScanError::Asset(format!("mGLiNERx: {error}"))
}

fn inference(error: impl std::fmt::Display) -> ScanError {
    ScanError::Inference(format!("mGLiNERx: {error}"))
}

fn check_config(dir: &Path) -> Result<(), ScanError> {
    let text = std::fs::read_to_string(dir.join("gliner_config.json")).map_err(asset)?;
    let config: serde_json::Value = serde_json::from_str(&text).map_err(asset)?;
    let expected = serde_json::json!({
        "span_mode": "markerV0",
        "ent_token": ENTITY_TOKEN,
        "sep_token": SEPARATOR_TOKEN,
        "embed_ent_token": true,
        "max_width": MAX_WIDTH,
        "subtoken_pooling": "first",
        "words_splitter_type": "han_kana_v1",
    });
    for (key, value) in expected.as_object().into_iter().flatten() {
        if config.get(key) != Some(value) {
            return Err(asset(format!(
                "gliner_config.json has {key} = {:?}, this engine needs {value}",
                config.get(key)
            )));
        }
    }
    Ok(())
}

/// The inventory indices of `experts`, in inventory order; fails on an unknown one.
fn expert_indices(experts: &[String]) -> Result<Vec<usize>, ScanError> {
    let mut indices = experts
        .iter()
        .map(|id| {
            PINNED
                .index(id)
                .ok_or_else(|| ScanError::Config(format!("unknown mGLiNERx expert {id:?}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    indices.sort_unstable();
    indices.dedup();
    Ok(indices)
}

impl Mglinerx {
    /// Load the model in `dir` with the experts `experts` only: the shared graph and the two
    /// graphs of each named expert, in process. Other experts take no memory and never run.
    /// Runs take sets of these sessions from the process's L3 pool, one more set loaded when a
    /// run holds a place and every set is busy, at most `cap` sets
    /// ([`crate::L3PoolOptions::session_cap`]); the sets of one graph share its prepacked weights.
    pub fn open(
        dir: &Path,
        experts: &[String],
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
        cap: Option<std::num::NonZeroUsize>,
    ) -> Result<Self, ScanError> {
        let loaded = expert_indices(experts)?;
        Self::check_dir(dir)?;
        let ids: Vec<String> = loaded
            .iter()
            .map(|&index| PINNED.experts[index].id.clone())
            .collect();
        let graphs: Vec<String> = Graph::of(&ids).map(Graph::file).collect();
        // One container per graph, kept by the loader for every further set.
        let weights: Vec<crate::onnx::SharedWeights> = graphs
            .iter()
            .map(|_| crate::onnx::SharedWeights::new())
            .collect();
        let directory = dir.to_path_buf();
        let load = move || -> Result<(LocalGraphs, String), ScanError> {
            let mut provider = String::new();
            let mut sessions = Vec::with_capacity(graphs.len());
            for (relative, weights) in graphs.iter().zip(&weights) {
                let (session, execution_provider) = crate::onnx::l3_session(
                    backend,
                    &directory,
                    options,
                    None,
                    &directory.join(relative),
                    weights,
                )
                .map_err(asset)?;
                sessions.push(session);
                provider = execution_provider;
            }
            let mut sessions = sessions.into_iter();
            let shared = sessions.next().expect("the shared graph loads first");
            let experts = ids
                .iter()
                .map(|id| {
                    let bio = sessions.next().expect("each expert loads its BIO graph");
                    let fusion = sessions.next().expect("each expert loads its fusion graph");
                    (id.clone(), bio, fusion)
                })
                .collect();
            Ok((LocalGraphs { shared, experts }, provider))
        };
        let (first, provider) = load()?;
        let sessions = crate::l3_pool::L3Sessions::new(
            crate::l3_pool::L3Pool::for_provider(&provider, options),
            first,
            cap,
            crate::l3_pool::idle_release(&provider, options),
            Box::new(move || load().map(|(graphs, _)| graphs)),
        );
        Self::with_runner(dir, experts, GraphRunner::Local(sessions))
    }

    /// The model in `dir` (its configs and tokenizer; no graph is read) with the experts
    /// `experts`, whose graphs `graphs` runs, one window at a time.
    pub fn with_graphs(
        dir: &Path,
        experts: &[String],
        graphs: Box<dyn Graphs>,
    ) -> Result<Self, ScanError> {
        Self::with_runner(dir, experts, GraphRunner::Caller(Mutex::new(graphs)))
    }

    fn with_runner(dir: &Path, experts: &[String], graphs: GraphRunner) -> Result<Self, ScanError> {
        let loaded = expert_indices(experts)?;
        Self::check_dir(dir)?;
        let compact = dir.join("tokenizer.mmbpe");
        // mGLiNERx's tokenizer is mmBERT's plus its two markers: load mmBERT's (the instance
        // Wolf and Tiger Guard use) and insert the markers by id.
        let (tokenizer, markers) = global_tokenizer_store()
            .load_mmbert_with_markers(
                if compact.is_file() {
                    compact
                } else {
                    dir.join("tokenizer.json")
                },
                &[ENTITY_TOKEN, SEPARATOR_TOKEN],
            )
            .map_err(asset)?;
        let specials = Specials {
            bos: tokenizer.bos(),
            eos: tokenizer.eos(),
            entity: markers[0],
            separator: markers[1],
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            tokenizer,
            specials,
            loaded,
            graphs,
        })
    }

    /// Refuse a directory whose prompt settings or experts differ from the pinned model's.
    fn check_dir(dir: &Path) -> Result<(), ScanError> {
        check_config(dir)?;
        let inventory: Inventory = serde_json::from_str(
            &std::fs::read_to_string(dir.join("experts.json")).map_err(asset)?,
        )
        .map_err(asset)?;
        if inventory != *PINNED {
            return Err(asset(
                "experts.json differs from the pinned revision's experts and BIO tags",
            ));
        }
        Ok(())
    }

    /// The model directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How many windows may run at once: on in-process graphs as many as the L3 pool has places
    /// (one on an accelerator), at most the cap of [`Self::open`]; on a caller's graphs one.
    pub fn parallel_windows(&self) -> usize {
        match &self.graphs {
            GraphRunner::Local(sessions) => sessions.limit(),
            GraphRunner::Caller(_) => 1,
        }
    }

    /// The ids of the loaded experts, in inventory order.
    pub fn loaded(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.loaded
            .iter()
            .map(|&index| PINNED.experts[index].id.as_str())
    }

    /// The labels `labels` of one group, prepared once for all its windows: their prompt,
    /// tokenized once, their routes over the loaded experts, or over `experts` when given (each
    /// must be loaded), with `assignments` in place of the match by name when given, and the
    /// probability cut of each label (`cuts`, one per label, from 0 to 1; the reference loader's
    /// is 0.5).
    pub fn query(
        &self,
        labels: &[String],
        experts: Option<&[String]>,
        assignments: Option<&Assignments>,
        cuts: Vec<f32>,
    ) -> Result<Query, ScanError> {
        decode::check_cuts(&cuts, labels.len()).map_err(ScanError::Config)?;
        let active = match experts {
            None => self.loaded.clone(),
            Some(ids) => {
                let active = expert_indices(ids)?;
                if let Some(missing) = active.iter().find(|index| !self.loaded.contains(index)) {
                    return Err(ScanError::Config(format!(
                        "mGLiNERx expert {:?} is not loaded",
                        PINNED.experts[*missing].id
                    )));
                }
                active
            }
        };
        let routes =
            routing::routes(&PINNED, labels, &active, assignments).map_err(ScanError::Config)?;
        Ok(Query {
            prompt: self.prompt(labels)?,
            labels: labels.to_vec(),
            routes,
            cuts,
        })
    }

    fn prompt(&self, labels: &[String]) -> Result<Prompt, ScanError> {
        routing::check_labels(labels).map_err(ScanError::Config)?;
        let tokens = labels
            .iter()
            .map(|label| {
                if label.len() > MAX_LABEL_BYTES {
                    return Err(ScanError::Config(format!(
                        "mGLiNERx label {:?}... is longer than {MAX_LABEL_BYTES} bytes",
                        &label[..label.floor_char_boundary(32)]
                    )));
                }
                Ok(self.tokens(label))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Prompt::new(self.specials, &tokens))
    }

    fn tokens(&self, piece: &str) -> Vec<u32> {
        let piece = &piece[..piece.floor_char_boundary(MAX_WORD_BYTES)];
        self.tokenizer
            .encode_window(piece)
            .into_iter()
            .map(|token| token.id)
            .collect()
    }

    /// `text` split into words, each tokenized once with the shared mmBERT tokenizer.
    pub fn document(&self, text: &str) -> Document {
        let words = words::split(text);
        let tokens = words
            .iter()
            .map(|range| self.tokens(&text[range.clone()]))
            .collect();
        Document { words, tokens }
    }

    /// The windows over the words `words` of `document` for `query`: word ranges of at most
    /// `max_words` words that fit the model with the query's prompt, neighbours sharing up to
    /// `overlap` words.
    pub fn windows(
        &self,
        document: &Document,
        words: Range<usize>,
        query: &Query,
        max_words: usize,
        overlap: usize,
    ) -> Result<Vec<Range<usize>>, ScanError> {
        let counts: Vec<usize> = document.tokens[words.clone()]
            .iter()
            .map(Vec::len)
            .collect();
        Ok(
            windows::plan(&counts, query.prompt.word_budget(), max_words, overlap)
                .map_err(ScanError::Config)?
                .into_iter()
                .map(|window| window.start + words.start..window.end + words.start)
                .collect(),
        )
    }

    /// The mentions of `text` for `query`, split into windows as [`Self::windows`] and merged by
    /// score ([`decode::flat`]).
    pub fn predict_document(
        &self,
        text: &str,
        query: &Query,
        max_words: usize,
        overlap: usize,
        control: &ScanControl,
    ) -> Result<Vec<Entity>, ScanError> {
        let document = self.document(text);
        let mut entities = Vec::new();
        for window in self.windows(
            &document,
            0..document.words.len(),
            query,
            max_words,
            overlap,
        )? {
            entities.extend(self.predict(&document, window, query, control)?);
        }
        Ok(decode::flat(entities))
    }

    /// The mentions of the words `window` of `document` for `query`, each at or above its
    /// label's cut: byte offsets into the document's text, at most one mention per word, in
    /// text order. Fails when the window does not fit the model ([`Self::windows`] plans ones
    /// that do). In process the window waits for a place of the L3 pool; the wait ends with
    /// `control`'s cancellation or deadline.
    pub fn predict(
        &self,
        document: &Document,
        window: Range<usize>,
        query: &Query,
        control: &ScanControl,
    ) -> Result<Vec<Entity>, ScanError> {
        let spans = &document.words[window.clone()];
        if spans.is_empty() {
            return Ok(Vec::new());
        }
        let pieces: Vec<&[u32]> = document.tokens[window].iter().map(Vec::as_slice).collect();
        let collated =
            windows::collate(&query.prompt, self.specials, &pieces).ok_or_else(|| {
                ScanError::Config(format!(
                    "the mGLiNERx window of {} words exceeds {} tokens or holds a word without \
                 tokens; split the text into windows",
                    spans.len(),
                    windows::MAX_TOKENS
                ))
            })?;
        let kept = match &self.graphs {
            GraphRunner::Local(sessions) => run(
                &mut *sessions.checkout(control)?,
                &self.loaded,
                &collated,
                query,
            ),
            GraphRunner::Caller(graphs) => run(
                &mut **graphs.lock().unwrap_or_else(PoisonError::into_inner),
                &self.loaded,
                &collated,
                query,
            ),
        }?;
        Ok(decode::flat(
            kept.into_iter()
                .map(|((first, last, label), score)| Entity {
                    start: spans[first].start,
                    end: spans[last].end,
                    label: query.labels[label].clone(),
                    score,
                })
                .collect(),
        ))
    }
}

/// The scores of one collated window on `graphs`, with the experts `loaded`.
fn run(
    graphs: &mut dyn Graphs,
    loaded: &[usize],
    collated: &Collated,
    query: &Query,
) -> Result<decode::Scores, ScanError> {
    let Query {
        labels,
        routes,
        cuts,
        ..
    } = query;
    let words = collated.words.len();
    let outputs = graphs.shared(&SharedInputs::new(collated))?;
    let mut experts = Vec::with_capacity(routes.len());
    for route in routes {
        let id = &PINNED.experts[route.expert].id;
        if !loaded.contains(&route.expert) {
            return Err(inference(format!("expert {id} is not loaded")));
        }
        experts.push(graphs.bio(id, &outputs.tail, words)?);
    }
    let shared = Shared {
        words,
        labels: labels.len(),
        span_logits: &outputs.span_logits,
        presence: &outputs.presence,
        hidden: &outputs.hidden,
    };
    let views: Vec<ExpertOutputs<'_>> = experts
        .iter()
        .map(|(state, bio)| ExpertOutputs { state, bio })
        .collect();
    let mut failure = None;
    let kept = decode::window_spans(&shared, routes, &views, cuts, |index, candidates| {
        graphs
            .fusion(&PINNED.experts[routes[index].expert].id, candidates)
            .map_err(|error| {
                let message = error.to_string();
                failure = Some(error);
                message
            })
    });
    match (kept, failure) {
        (_, Some(error)) => Err(error),
        (Ok(kept), None) => Ok(kept),
        (Err(error), None) => Err(inference(error)),
    }
}

fn input<T: PrimitiveTensorElementType + Clone + std::fmt::Debug + 'static>(
    name: &str,
    shape: Vec<usize>,
    values: Vec<T>,
) -> Result<(String, DynValue), ScanError> {
    Ok((
        name.to_string(),
        Tensor::from_array((shape, values))
            .map_err(inference)?
            .into_dyn(),
    ))
}

/// The finite `f32` values of output `name`.
fn output(outputs: &SessionOutputs<'_>, name: &str) -> Result<Vec<f32>, ScanError> {
    let value = outputs
        .get(name)
        .ok_or_else(|| inference(format!("the graph has no output {name}")))?;
    let (_, data) = value.try_extract_tensor::<f32>().map_err(inference)?;
    if data.iter().any(|value| !value.is_finite()) {
        return Err(inference(format!("output {name} is not finite")));
    }
    Ok(data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_files_list_the_shared_graph_and_both_graphs_of_each_expert() {
        let mut expected = vec![
            "experts.json".to_string(),
            "gliner_config.json".into(),
            "tokenizer.json".into(),
            "onnx/fp16/model.onnx".into(),
        ];
        for id in routing::EXPERT_IDS.iter() {
            expected.push(format!("onnx/fp16/{id}.onnx"));
            expected.push(format!("onnx/fusion/{id}.onnx"));
        }
        assert_eq!(*FILES, expected);
    }

    /// Each graph's file and Triton model come from one place, for the loader, the download and
    /// Ark's Triton client alike.
    #[test]
    fn each_graph_names_its_file_and_its_triton_model() {
        let graphs: Vec<_> = Graph::of(&["A"]).collect();
        assert_eq!(graphs, [Graph::Shared, Graph::Bio("A"), Graph::Fusion("A")]);
        assert_eq!(
            graphs.iter().map(|graph| graph.file()).collect::<Vec<_>>(),
            [
                "onnx/fp16/model.onnx",
                "onnx/fp16/A.onnx",
                "onnx/fusion/A.onnx"
            ]
        );
        let revision = MGLINERX.revision;
        assert_eq!(
            graphs
                .iter()
                .map(|graph| graph.triton_model())
                .collect::<Vec<_>>(),
            [
                format!("mglinerx_{revision}_shared"),
                format!("mglinerx_{revision}_bio_A"),
                format!("mglinerx_{revision}_fusion_A"),
            ]
        );
    }

    #[test]
    fn a_model_with_some_experts_needs_only_their_graphs() {
        let base = [
            "experts.json",
            "gliner_config.json",
            "tokenizer.json",
            "onnx/fp16/model.onnx",
        ];
        assert_eq!(files_for(&[] as &[&str]), base);
        let experts = ["K".to_string(), "A".to_string()];
        let mut expected = base.to_vec();
        expected.extend(["onnx/fp16/A.onnx", "onnx/fusion/A.onnx"]);
        expected.extend(["onnx/fp16/K.onnx", "onnx/fusion/K.onnx"]);
        assert_eq!(files_for(&experts), expected);
        assert_eq!(files_for(&routing::EXPERT_IDS[..]), *FILES);
    }

    /// Graphs that answer nothing: a model directory without graph files loads through them.
    struct NoGraphs;

    impl Graphs for NoGraphs {
        fn shared(&mut self, _: &SharedInputs) -> Result<SharedOutputs, ScanError> {
            Err(inference("no graphs"))
        }
        fn bio(&mut self, _: &str, _: &[f32], _: usize) -> Result<(Vec<f32>, Vec<f32>), ScanError> {
            Err(inference("no graphs"))
        }
        fn fusion(&mut self, _: &str, _: &Candidates) -> Result<Vec<f32>, ScanError> {
            Err(inference("no graphs"))
        }
    }

    /// The configs and the pinned inventory, with no tokenizer: enough for [`Mglinerx::check_dir`].
    fn config_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ark-mglinerx-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("gliner_config.json"),
            serde_json::json!({
                "span_mode": "markerV0", "ent_token": "<<ENT>>", "sep_token": "<<SEP>>",
                "embed_ent_token": true, "max_width": 24, "subtoken_pooling": "first",
                "words_splitter_type": "han_kana_v1"})
            .to_string(),
        )
        .unwrap();
        std::fs::write(dir.join("experts.json"), include_str!("experts.json")).unwrap();
        dir
    }

    #[test]
    fn the_words_inside_a_byte_range_are_those_it_holds_whole() {
        let text = "Anna lives in Berlin now";
        let document = Document {
            words: words::split(text),
            tokens: Vec::new(),
        };
        assert_eq!(document.words_in(0..text.len()), 0..5);
        assert_eq!(document.words_in(5..20), 1..4);
        assert_eq!(document.bytes(1..4), 5..20);
        // A range that cuts words keeps only the whole ones; one inside a word holds none.
        assert_eq!(document.words_in(6..16), 2..3);
        assert!(document.words_in(1..3).is_empty());
    }

    #[test]
    fn a_directory_with_other_experts_is_refused() {
        let dir = config_dir("experts");
        assert!(Mglinerx::check_dir(&dir).is_ok());
        std::fs::write(dir.join("experts.json"), r#"{"labels": {"A": ["person"]}}"#).unwrap();
        let error = Mglinerx::check_dir(&dir).unwrap_err().to_string();
        assert!(error.contains("differs"), "{error}");
        let unknown = Mglinerx::with_graphs(&dir, &["Z".into()], Box::new(NoGraphs));
        assert!(unknown.err().unwrap().to_string().contains("unknown"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_config_with_another_prompt_is_refused() {
        let dir = std::env::temp_dir().join(format!("ark-mglinerx-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = serde_json::json!({
            "span_mode": "markerV0", "ent_token": "<<ENT>>", "sep_token": "<<SEP>>",
            "embed_ent_token": true, "max_width": 24, "subtoken_pooling": "first",
            "words_splitter_type": "han_kana_v1", "max_len": 512});
        std::fs::write(dir.join("gliner_config.json"), good.to_string()).unwrap();
        assert!(check_config(&dir).is_ok());
        let mut wrong = good;
        wrong["max_width"] = 12.into();
        std::fs::write(dir.join("gliner_config.json"), wrong.to_string()).unwrap();
        let error = check_config(&dir).unwrap_err().to_string();
        assert!(error.contains("max_width"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The reference loader's inputs and spans on fixed synthetic texts, computed once with
    /// `OrtRecognizer` (FP16, ONNX Runtime 1.29) on an x86 CPU.
    #[cfg(feature = "download")]
    #[test]
    #[ignore = "downloads the pinned mGLiNERx (FP16, every expert) into the model cache"]
    fn pinned_model_matches_the_reference_loader() {
        use serde_json::Value;
        let all: Vec<String> = routing::EXPERT_IDS
            .iter()
            .map(|id| id.to_string())
            .collect();
        let dir = MGLINERX
            .prepare(
                &crate::warmup::model_cache_root(None).unwrap(),
                &files_for(&all),
                &crate::model_assets::PrepareOptions {
                    download: crate::DownloadPolicy::Missing,
                    generate: true,
                    progress: None,
                },
            )
            .unwrap();
        let model =
            Mglinerx::open(&dir, &all, Default::default(), Default::default(), None).unwrap();
        assert_eq!(model.loaded().collect::<Vec<_>>(), *routing::EXPERT_IDS);
        let control = ScanControl::default();
        let reference: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/mglinerx_reference.json"))
                .unwrap();
        assert_eq!(reference["revision"], MGLINERX.revision);
        // One cut per label, each a probability, refused when the query is built.
        for (cuts, error) in [
            (vec![0.5, 0.5], "label cuts have 2 values, expected 1"),
            (vec![f32::NAN], "label cuts are not finite"),
            (vec![1.5], "a label cut must be from 0 to 1"),
        ] {
            let refused = model.query(&["person".into()], None, None, cuts);
            assert!(
                refused.err().unwrap().to_string().contains(error),
                "{error}"
            );
        }
        let strings = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        for case in reference["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let text = case["text"].as_str().unwrap();
            let labels = strings(&case["labels"]);
            let experts = case["experts"]
                .is_array()
                .then(|| strings(&case["experts"]));

            // Words, prompt and collation match the reference collator token for token.
            let expected = &case["collated"];
            let spans = words::split(text);
            let found: Vec<[usize; 2]> = spans.iter().map(|r| [r.start, r.end]).collect();
            assert_eq!(
                serde_json::to_value(&found).unwrap(),
                expected["words"],
                "{name}: words"
            );
            if !spans.is_empty() {
                let tokens: Vec<Vec<u32>> = spans
                    .iter()
                    .map(|r| model.tokens(&text[r.clone()]))
                    .collect();
                let pieces: Vec<&[u32]> = tokens.iter().map(Vec::as_slice).collect();
                let collated =
                    windows::collate(&model.prompt(&labels).unwrap(), model.specials, &pieces)
                        .unwrap();
                assert_eq!(
                    serde_json::to_value(&collated.input_ids).unwrap(),
                    expected["input_ids"],
                    "{name}"
                );
                assert_eq!(
                    serde_json::to_value(&collated.words).unwrap(),
                    expected["word_positions"],
                    "{name}"
                );
                assert_eq!(
                    serde_json::to_value(&collated.labels).unwrap(),
                    expected["label_positions"],
                    "{name}"
                );
            }

            // The reference loader's cut, for every label.
            let query = model
                .query(&labels, experts.as_deref(), None, vec![0.5; labels.len()])
                .unwrap();
            // Routing gives every label the reference's expert, at the BIO tag of its name.
            let routing = routing::describe(&PINNED, &labels, &query.routes);
            for (label, route) in labels.iter().zip(&routing) {
                let expert = route.as_ref().map(|assignment| {
                    assert_eq!(&assignment.tag, label, "{name}");
                    assignment.expert.as_str()
                });
                assert_eq!(expert, case["routes"][label].as_str(), "{name}: {label}");
            }

            // The same mentions, with scores within the FP16 tolerance.
            let document = model.document(text);
            let found = model
                .predict(&document, 0..document.words.len(), &query, &control)
                .unwrap();
            let expected = case["spans"].as_array().unwrap();
            assert_eq!(found.len(), expected.len(), "{name}: {found:?}");
            for (entity, span) in found.iter().zip(expected) {
                assert_eq!(
                    (entity.start, entity.end, entity.label.as_str()),
                    (
                        span["start"].as_u64().unwrap() as usize,
                        span["end"].as_u64().unwrap() as usize,
                        span["label"].as_str().unwrap()
                    ),
                    "{name}: {found:?}"
                );
                let score = span["score"].as_f64().unwrap();
                assert!(
                    (f64::from(entity.score) - score).abs() < 0.02,
                    "{name}: {entity:?} vs {score}"
                );
            }
            // One window of the whole text gives the same mentions.
            let whole = model
                .predict_document(text, &query, 256, 32, &control)
                .unwrap();
            assert_eq!(whole, found, "{name}");
            if name == "english_contact" {
                long_documents_are_read_in_windows(&model, text, &query, &found);
            }
        }
    }

    /// Forty copies of a text, read in windows of 64 words: every copy keeps its mentions.
    #[cfg(feature = "download")]
    fn long_documents_are_read_in_windows(
        model: &Mglinerx,
        text: &str,
        query: &Query,
        once: &[Entity],
    ) {
        let copies = 40;
        let long = vec![text; copies].join(" ");
        let document = model.document(&long);
        let windows = model
            .windows(&document, 0..document.words.len(), query, 64, 16)
            .unwrap();
        assert!(windows.len() > copies / 2, "{} windows", windows.len());
        let found = model
            .predict_document(&long, query, 64, 16, &ScanControl::default())
            .unwrap();
        let expected: std::collections::HashSet<(&str, &str)> = once
            .iter()
            .map(|e| (&text[e.start..e.end], e.label.as_str()))
            .collect();
        // A mention a window boundary cuts may be found in part only.
        let exact = found
            .iter()
            .filter(|e| expected.contains(&(&long[e.start..e.end], e.label.as_str())))
            .count();
        assert!(
            exact >= (copies - 1) * once.len(),
            "{exact} of {}",
            copies * once.len()
        );
        assert!(
            found.len() - exact <= windows.len(),
            "{} partial",
            found.len() - exact
        );
    }
}
