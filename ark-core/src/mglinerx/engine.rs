// SPDX-License-Identifier: MIT OR Apache-2.0
//! The mGLiNERx ONNX engine: the shared graph, one BIO graph and one fusion graph per
//! expert, run on one window at a time as the reference's `OrtRecognizer`. In process each
//! window runs on a set of sessions of its own in the process's L3 pool ([`crate::l3_pool`]),
//! so windows and texts run side by side on free places.
use super::{
    decode::{
        self, Candidates, Entity, ExpertOutputs, Shared, ENDPOINTS, FEATURES, HIDDEN, MAX_WIDTH,
    },
    routing::{self, Assignment, Assignments, Inventory, Route, PINNED},
    windows::{self, Collated, Prompt, Specials},
    words,
};
use crate::{
    ml::{mmbert_tokenizer::MmbertPairTokenizer, tokenizer_store::global_tokenizer_store},
    model_assets::ModelSpec,
    ExecutionBackend, OnnxRuntimeOptions, ScanControl, ScanError,
};
use ort::{
    session::{Session, SessionOutputs},
    value::{DynValue, Tensor},
};
use std::{
    ops::Range,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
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

/// The files of the model: configs, tokenizer, the shared graph and both graphs of every expert
/// of [`routing::EXPERT_IDS`].
pub const FILES: [&str; 24] = [
    "experts.json",
    "gliner_config.json",
    "tokenizer.json",
    SHARED_GRAPH,
    "onnx/fp16/A.onnx",
    "onnx/fusion/A.onnx",
    "onnx/fp16/B.onnx",
    "onnx/fusion/B.onnx",
    "onnx/fp16/C.onnx",
    "onnx/fusion/C.onnx",
    "onnx/fp16/D.onnx",
    "onnx/fusion/D.onnx",
    "onnx/fp16/E.onnx",
    "onnx/fusion/E.onnx",
    "onnx/fp16/F.onnx",
    "onnx/fusion/F.onnx",
    "onnx/fp16/G.onnx",
    "onnx/fusion/G.onnx",
    "onnx/fp16/H.onnx",
    "onnx/fusion/H.onnx",
    "onnx/fp16/I.onnx",
    "onnx/fusion/I.onnx",
    "onnx/fp16/K.onnx",
    "onnx/fusion/K.onnx",
];

/// The files of [`FILES`] a model with `experts` loads: the configs, the tokenizer, the shared
/// graph and both graphs of each of `experts`, and no other expert's.
pub fn files_for(experts: &[String]) -> Vec<&'static str> {
    FILES
        .into_iter()
        .filter(|file| {
            // An expert's graphs are `onnx/<kind>/<id>.onnx`.
            let expert = file
                .strip_prefix("onnx/")
                .filter(|_| *file != SHARED_GRAPH)
                .and_then(|graph| graph.rsplit_once('/'))
                .and_then(|(_, name)| name.strip_suffix(".onnx"));
            expert.is_none_or(|id| experts.iter().any(|expert| expert == id))
        })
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

/// The outputs of the shared graph.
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
        Ok(SharedOutputs {
            span_logits: output(&outputs, "span_logits")?,
            presence: output(&outputs, "presence_logits")?,
            hidden: output(&outputs, "shared")?,
            tail: output(&outputs, "tail")?,
        })
    }

    fn bio(
        &mut self,
        expert: &str,
        tail: &[f32],
        words: usize,
    ) -> Result<(Vec<f32>, Vec<f32>), ScanError> {
        let (_, bio, _) = self.expert(expert)?;
        let outputs = bio
            .run(vec![float_input(
                "tail",
                vec![5, 1, words, HIDDEN],
                tail.to_vec(),
            )?])
            .map_err(inference)?;
        Ok((output(&outputs, "state")?, output(&outputs, "bio")?))
    }

    fn fusion(&mut self, expert: &str, candidates: &Candidates) -> Result<Vec<f32>, ScanError> {
        let count = candidates.keys.len();
        let (_, _, fusion) = self.expert(expert)?;
        let outputs = fusion
            .run(vec![
                float_input(
                    "endpoints",
                    vec![count, ENDPOINTS],
                    candidates.endpoints.clone(),
                )?,
                input("tags", vec![count], candidates.tags.clone())?,
                float_input(
                    "features",
                    vec![count, FEATURES],
                    candidates.features.clone(),
                )?,
            ])
            .map_err(inference)?;
        output(&outputs, "scores")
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
    /// run holds a place and every set is busy; the sets of one graph share its prepacked
    /// weights.
    pub fn open(
        dir: &Path,
        experts: &[String],
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Result<Self, ScanError> {
        let loaded = expert_indices(experts)?;
        Self::check_dir(dir)?;
        let mut graphs = vec![SHARED_GRAPH.to_string()];
        for &index in &loaded {
            let id = &PINNED.experts[index].id;
            graphs.push(format!("onnx/fp16/{id}.onnx"));
            graphs.push(format!("onnx/fusion/{id}.onnx"));
        }
        // One container per graph, kept by the loader for every further set. ort rc.10 (the
        // macOS Intel wheel) cannot send them to another thread: each session packs its own.
        #[cfg(not(ort_rc_10))]
        let weights: Vec<ort::session::builder::PrepackedWeights> = graphs
            .iter()
            .map(|_| ort::session::builder::PrepackedWeights::new())
            .collect();
        let ids: Vec<String> = loaded
            .iter()
            .map(|&index| PINNED.experts[index].id.clone())
            .collect();
        let directory = dir.to_path_buf();
        let load = move || -> Result<(LocalGraphs, String), ScanError> {
            let mut provider = String::new();
            let mut sessions = Vec::with_capacity(graphs.len());
            for (_at, relative) in graphs.iter().enumerate() {
                let (builder, execution_provider) = crate::onnx::configured_session_builder(
                    backend,
                    Some(&directory),
                    options,
                    None,
                )
                .map_err(asset)?;
                #[cfg(not(ort_rc_10))]
                let builder = builder
                    .with_prepacked_weights(&weights[_at])
                    .map_err(asset)?;
                sessions.push(
                    crate::onnx::commit_session(builder, &directory.join(relative))
                        .map_err(asset)?,
                );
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
            None,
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
        let tokenizer = global_tokenizer_store()
            .load_mmbert(if compact.is_file() {
                compact
            } else {
                dir.join("tokenizer.json")
            })
            .map_err(asset)?;
        let special = |token: &str| match tokenizer.encode_window(token).as_slice() {
            [single] => Ok(single.id),
            _ => Err(asset(format!("the tokenizer has no single token {token}"))),
        };
        let specials = Specials {
            bos: tokenizer.bos(),
            eos: tokenizer.eos(),
            entity: special(ENTITY_TOKEN)?,
            separator: special(SEPARATOR_TOKEN)?,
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

    /// How many windows run at once: on in-process graphs as many as the L3 pool has places
    /// (one on an accelerator), on a caller's graphs one.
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

    /// The routes of `labels` over the loaded experts, or over `experts` when given (each must
    /// be loaded), with `assignments` in place of the match by name when given.
    pub fn routes(
        &self,
        labels: &[String],
        experts: Option<&[String]>,
        assignments: Option<&Assignments>,
    ) -> Result<Vec<Route>, ScanError> {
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
        routing::routes(&PINNED, labels, &active, assignments).map_err(ScanError::Config)
    }

    /// Which expert and BIO tag supplements the shared span head for each label (`None`: the
    /// shared head alone), as [`Self::routes`] routes them.
    pub fn routing(
        &self,
        labels: &[String],
        experts: Option<&[String]>,
        assignments: Option<&Assignments>,
    ) -> Result<Vec<Option<Assignment>>, ScanError> {
        let routes = self.routes(labels, experts, assignments)?;
        Ok(routing::describe(&PINNED, labels, &routes))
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

    /// The windows over the words `words` of `document` for `labels`: word ranges of at most
    /// `max_words` words that fit the model with the prompt, neighbours sharing up to `overlap`
    /// words.
    pub fn windows(
        &self,
        document: &Document,
        words: Range<usize>,
        labels: &[String],
        max_words: usize,
        overlap: usize,
    ) -> Result<Vec<Range<usize>>, ScanError> {
        let prompt = self.prompt(labels)?;
        let counts: Vec<usize> = document.tokens[words.clone()]
            .iter()
            .map(Vec::len)
            .collect();
        Ok(
            windows::plan(&counts, prompt.word_budget(), max_words, overlap)
                .map_err(ScanError::Config)?
                .into_iter()
                .map(|window| window.start + words.start..window.end + words.start)
                .collect(),
        )
    }

    /// The mentions of `document` at or above their label's cut (`cuts`, one per label), split
    /// into windows as [`Self::windows`] and merged by score ([`decode::flat`]).
    #[allow(clippy::too_many_arguments)]
    pub fn predict_document(
        &self,
        text: &str,
        labels: &[String],
        routes: &[Route],
        cuts: &[f32],
        max_words: usize,
        overlap: usize,
        control: &ScanControl,
    ) -> Result<Vec<Entity>, ScanError> {
        let document = self.document(text);
        let mut entities = Vec::new();
        for window in self.windows(
            &document,
            0..document.words.len(),
            labels,
            max_words,
            overlap,
        )? {
            entities.extend(self.predict(&document, window, labels, routes, cuts, control)?);
        }
        Ok(decode::flat(entities))
    }

    /// The mentions of the words `window` of `document` for `labels` on `routes`
    /// ([`Self::routes`]) at or above their label's probability cut (`cuts`, one per label, from
    /// 0 to 1; the reference loader's is 0.5): byte offsets into the document's text, at most
    /// one mention per word, in text order. Fails when the window does not fit the model
    /// ([`Self::windows`] plans ones that do). In process the window waits for a place of the
    /// L3 pool; the wait ends with `control`'s cancellation or deadline.
    pub fn predict(
        &self,
        document: &Document,
        window: Range<usize>,
        labels: &[String],
        routes: &[Route],
        cuts: &[f32],
        control: &ScanControl,
    ) -> Result<Vec<Entity>, ScanError> {
        let prompt = self.prompt(labels)?;
        let spans = &document.words[window.clone()];
        if spans.is_empty() {
            return Ok(Vec::new());
        }
        let pieces: Vec<&[u32]> = document.tokens[window].iter().map(Vec::as_slice).collect();
        let collated = windows::collate(&prompt, self.specials, &pieces).ok_or_else(|| {
            ScanError::Config(format!(
                "the mGLiNERx window of {} words exceeds {} tokens; split the text into windows",
                spans.len(),
                windows::MAX_TOKENS
            ))
        })?;
        let kept = match &self.graphs {
            GraphRunner::Local(sessions) => run(
                &mut *sessions.checkout(control)?,
                &self.loaded,
                &collated,
                labels.len(),
                routes,
                cuts,
            ),
            GraphRunner::Caller(graphs) => run(
                &mut **graphs.lock().unwrap_or_else(PoisonError::into_inner),
                &self.loaded,
                &collated,
                labels.len(),
                routes,
                cuts,
            ),
        }?;
        Ok(decode::flat(
            kept.into_iter()
                .map(|((first, last, label), score)| Entity {
                    start: spans[first].start,
                    end: spans[last].end,
                    label: labels[label].clone(),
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
    labels: usize,
    routes: &[Route],
    cuts: &[f32],
) -> Result<decode::Scores, ScanError> {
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
        labels,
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

fn input(name: &str, shape: Vec<usize>, values: Vec<i64>) -> Result<(String, DynValue), ScanError> {
    Ok((
        name.to_string(),
        Tensor::from_array((shape, values))
            .map_err(inference)?
            .into_dyn(),
    ))
}

fn float_input(
    name: &str,
    shape: Vec<usize>,
    values: Vec<f32>,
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
        for id in routing::EXPERT_IDS {
            expected.push(format!("onnx/fp16/{id}.onnx"));
            expected.push(format!("onnx/fusion/{id}.onnx"));
        }
        assert_eq!(FILES.to_vec(), expected);
    }

    #[test]
    fn a_model_with_some_experts_needs_only_their_graphs() {
        let base = [
            "experts.json",
            "gliner_config.json",
            "tokenizer.json",
            "onnx/fp16/model.onnx",
        ];
        assert_eq!(files_for(&[]), base);
        let experts = ["K".to_string(), "A".to_string()];
        let mut expected = base.to_vec();
        expected.extend(["onnx/fp16/A.onnx", "onnx/fusion/A.onnx"]);
        expected.extend(["onnx/fp16/K.onnx", "onnx/fusion/K.onnx"]);
        assert_eq!(files_for(&experts), expected);
        let all: Vec<String> = routing::EXPERT_IDS.map(String::from).to_vec();
        assert_eq!(files_for(&all), FILES);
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
        let all: Vec<String> = routing::EXPERT_IDS.map(String::from).to_vec();
        let dir = crate::warmup::prepare_mglinerx_assets(
            None,
            &all,
            &crate::WarmupOptions {
                download: crate::DownloadPolicy::Missing,
                ..Default::default()
            },
        )
        .unwrap();
        let model = Mglinerx::open(&dir, &all, Default::default(), Default::default()).unwrap();
        let control = ScanControl::default();
        assert_eq!(model.loaded().collect::<Vec<_>>(), routing::EXPERT_IDS);
        let reference: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/mglinerx_reference.json"))
                .unwrap();
        assert_eq!(reference["revision"], MGLINERX.revision);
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

            // Routing gives every label the reference's expert and tag.
            let routes = model.routes(&labels, experts.as_deref(), None).unwrap();
            let routing = model.routing(&labels, experts.as_deref(), None).unwrap();
            for (label, route) in labels.iter().zip(&routing) {
                let route = route
                    .as_ref()
                    .map_or(Value::Null, |a| serde_json::json!([a.expert, a.tag]));
                assert_eq!(route, case["routes"][label], "{name}: {label}");
            }

            // The same mentions, with scores within the FP16 tolerance.
            // The reference loader's cut, for every label.
            let cuts = vec![0.5; labels.len()];
            let document = model.document(text);
            let found = model
                .predict(
                    &document,
                    0..document.words.len(),
                    &labels,
                    &routes,
                    &cuts,
                    &control,
                )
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
                .predict_document(text, &labels, &routes, &cuts, 256, 32, &control)
                .unwrap();
            assert_eq!(whole, found, "{name}");
            if name == "english_contact" {
                long_documents_are_read_in_windows(&model, text, &labels, &routes, &found);
            }
        }
    }

    /// Forty copies of a text, read in windows of 64 words: every copy keeps its mentions.
    #[cfg(feature = "download")]
    fn long_documents_are_read_in_windows(
        model: &Mglinerx,
        text: &str,
        labels: &[String],
        routes: &[Route],
        once: &[Entity],
    ) {
        let copies = 40;
        let long = vec![text; copies].join(" ");
        let document = model.document(&long);
        let windows = model
            .windows(&document, 0..document.words.len(), labels, 64, 16)
            .unwrap();
        assert!(windows.len() > copies / 2, "{} windows", windows.len());
        let found = model
            .predict_document(
                &long,
                labels,
                routes,
                &vec![0.5; labels.len()],
                64,
                16,
                &ScanControl::default(),
            )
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
