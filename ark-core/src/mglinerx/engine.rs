// SPDX-License-Identifier: MIT OR Apache-2.0
//! The mGLiNERx ONNX engine: the shared graph, one BIO graph and one fusion graph per loaded
//! expert, run on one window at a time as the reference's `OrtRecognizer`.
use super::{
    decode::{
        self, Candidates, Entity, ExpertOutputs, Shared, ENDPOINTS, FEATURES, HIDDEN, MAX_WIDTH,
    },
    routing::{self, Inventory, Route},
    windows::{self, Collated, Prompt, Specials},
    words,
};
use crate::{
    ml::{mmbert_tokenizer::MmbertPairTokenizer, tokenizer_store::global_tokenizer_store},
    model_assets::ModelSpec,
    ExecutionBackend, OnnxRuntimeOptions, ScanError,
};
use ort::{
    session::{Session, SessionOutputs},
    value::{DynValue, Tensor},
};
use std::{
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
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

/// The files of the model with the experts `experts` (ids of [`routing::EXPERT_IDS`]).
pub fn files(experts: &[&str]) -> Vec<String> {
    let mut files: Vec<String> = [
        "experts.json",
        "gliner_config.json",
        "tokenizer.json",
        SHARED_GRAPH,
    ]
    .map(String::from)
    .to_vec();
    for id in experts {
        files.push(format!("onnx/fp16/{id}.onnx"));
        files.push(format!("onnx/fusion/{id}.onnx"));
    }
    files
}

struct ExpertSessions {
    bio: Session,
    fusion: Session,
}

/// A loaded mGLiNERx: tokenizer, shared graph and the sessions of the loaded experts.
pub struct Mglinerx {
    dir: PathBuf,
    tokenizer: Arc<MmbertPairTokenizer>,
    specials: Specials,
    inventory: Inventory,
    shared: Session,
    /// The sessions of each expert of the inventory, `None` when it is not loaded.
    experts: Vec<Option<ExpertSessions>>,
}

fn asset(error: impl std::fmt::Display) -> ScanError {
    ScanError::Asset(format!("mGLiNERx: {error}"))
}

fn inference(error: impl std::fmt::Display) -> ScanError {
    ScanError::Inference(format!("mGLiNERx: {error}"))
}

/// Refuse a model whose prompt or spans differ from the ones this engine builds.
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

impl Mglinerx {
    /// Load the model in `dir` with the experts `experts` (all of the inventory when `None`) on
    /// `backend`.
    pub fn open(
        dir: &Path,
        experts: Option<&[String]>,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Result<Self, ScanError> {
        check_config(dir)?;
        let inventory: Inventory = serde_json::from_str(
            &std::fs::read_to_string(dir.join("experts.json")).map_err(asset)?,
        )
        .map_err(asset)?;
        let wanted: Vec<usize> = match experts {
            None => (0..inventory.experts.len()).collect(),
            Some(ids) => ids
                .iter()
                .map(|id| {
                    inventory
                        .index(id)
                        .ok_or_else(|| asset(format!("unknown expert {id:?}")))
                })
                .collect::<Result<_, _>>()?,
        };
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
        let session = |relative: &str| -> Result<Session, ScanError> {
            let (builder, _) =
                crate::onnx::configured_session_builder(backend, Some(dir), options, None)
                    .map_err(asset)?;
            crate::onnx::commit_session(builder, &dir.join(relative)).map_err(asset)
        };
        let shared = session(SHARED_GRAPH)?;
        let mut sessions = Vec::with_capacity(inventory.experts.len());
        for (index, expert) in inventory.experts.iter().enumerate() {
            sessions.push(if wanted.contains(&index) {
                Some(ExpertSessions {
                    bio: session(&format!("onnx/fp16/{}.onnx", expert.id))?,
                    fusion: session(&format!("onnx/fusion/{}.onnx", expert.id))?,
                })
            } else {
                None
            });
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            tokenizer,
            specials,
            inventory,
            shared,
            experts: sessions,
        })
    }

    /// The model directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The experts of the model, loaded or not.
    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    /// The ids of the loaded experts, in inventory order.
    pub fn loaded_experts(&self) -> Vec<&str> {
        self.loaded()
            .map(|index| self.inventory.experts[index].id.as_str())
            .collect()
    }

    fn loaded(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.experts.len()).filter(|&index| self.experts[index].is_some())
    }

    /// The routes of `labels` over the loaded experts, limited to `experts` when given.
    pub fn routes(
        &self,
        labels: &[String],
        experts: Option<&[String]>,
    ) -> Result<Vec<Route>, ScanError> {
        let active: Vec<usize> = match experts {
            None => self.loaded().collect(),
            Some(ids) => ids
                .iter()
                .map(|id| {
                    self.inventory
                        .index(id)
                        .filter(|&index| self.experts[index].is_some())
                        .ok_or_else(|| {
                            ScanError::Config(format!("mGLiNERx expert {id:?} is not loaded"))
                        })
                })
                .collect::<Result<_, _>>()?,
        };
        routing::routes(&self.inventory, labels, &active).map_err(ScanError::Config)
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

    /// The windows of `text` for `labels`: byte ranges of at most `max_words` words that fit the
    /// model with the prompt, neighbours sharing up to `overlap` words.
    pub fn windows(
        &self,
        text: &str,
        labels: &[String],
        max_words: usize,
        overlap: usize,
    ) -> Result<Vec<Range<usize>>, ScanError> {
        let prompt = self.prompt(labels)?;
        let spans = words::split(text);
        let counts: Vec<usize> = spans
            .iter()
            .map(|range| self.tokens(&text[range.clone()]).len())
            .collect();
        Ok(
            windows::plan(&counts, prompt.word_budget(), max_words, overlap)
                .map_err(ScanError::Config)?
                .into_iter()
                .map(|window| spans[window.start].start..spans[window.end - 1].end)
                .collect(),
        )
    }

    /// The mentions of `text`, split into windows as [`Self::windows`] and merged by score
    /// ([`decode::flat`]).
    pub fn predict_document(
        &mut self,
        text: &str,
        labels: &[String],
        experts: Option<&[String]>,
        max_words: usize,
        overlap: usize,
    ) -> Result<Vec<Entity>, ScanError> {
        let mut entities = Vec::new();
        for window in self.windows(text, labels, max_words, overlap)? {
            entities.extend(
                self.predict(&text[window.clone()], labels, experts)?
                    .into_iter()
                    .map(|entity| Entity {
                        start: entity.start + window.start,
                        end: entity.end + window.start,
                        ..entity
                    }),
            );
        }
        Ok(decode::flat(entities))
    }

    /// The mentions of one window `text` for `labels` with the loaded experts, limited to
    /// `experts` when given: byte offsets into `text`, at most one mention per word, in text
    /// order. Fails when the window does not fit the model ([`Self::windows`] plans ones that do).
    pub fn predict(
        &mut self,
        text: &str,
        labels: &[String],
        experts: Option<&[String]>,
    ) -> Result<Vec<Entity>, ScanError> {
        let routes = self.routes(labels, experts)?;
        let prompt = self.prompt(labels)?;
        let spans = words::split(text);
        if spans.is_empty() {
            return Ok(Vec::new());
        }
        let tokens: Vec<Vec<u32>> = spans
            .iter()
            .map(|range| self.tokens(&text[range.clone()]))
            .collect();
        let pieces: Vec<&[u32]> = tokens.iter().map(Vec::as_slice).collect();
        let collated = windows::collate(&prompt, self.specials, &pieces).ok_or_else(|| {
            ScanError::Config(format!(
                "the mGLiNERx window of {} words exceeds {} tokens; split the text into windows",
                spans.len(),
                windows::MAX_TOKENS
            ))
        })?;
        let kept = self.run(&collated, labels.len(), &routes)?;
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

    fn run(
        &mut self,
        collated: &Collated,
        labels: usize,
        routes: &[Route],
    ) -> Result<decode::Scores, ScanError> {
        let words = collated.words.len();
        let (spans, valid) = windows::span_inputs(words);
        let outputs = self
            .shared
            .run(vec![
                input(
                    "input_ids",
                    vec![1, collated.input_ids.len()],
                    collated.input_ids.clone(),
                )?,
                input("words", vec![words], collated.words.clone())?,
                input("labels", vec![labels], collated.labels.clone())?,
                input("spans", vec![1, words * MAX_WIDTH, 2], spans)?,
                input("mask", vec![1, words * MAX_WIDTH], valid)?,
            ])
            .map_err(inference)?;
        let span_logits = output(&outputs, "span_logits")?;
        let presence = output(&outputs, "presence_logits")?;
        let hidden = output(&outputs, "shared")?;
        let tail = output(&outputs, "tail")?;
        drop(outputs);
        let mut experts = Vec::with_capacity(routes.len());
        for route in routes {
            let sessions = self.expert(route.expert)?;
            let outputs = sessions
                .bio
                .run(vec![float_input(
                    "tail",
                    vec![5, 1, words, HIDDEN],
                    tail.clone(),
                )?])
                .map_err(inference)?;
            experts.push((output(&outputs, "state")?, output(&outputs, "bio")?));
        }
        let shared = Shared {
            words,
            labels,
            span_logits: &span_logits,
            presence: &presence,
            hidden: &hidden,
        };
        let views: Vec<ExpertOutputs<'_>> = experts
            .iter()
            .map(|(state, bio)| ExpertOutputs { state, bio })
            .collect();
        let mut failure = None;
        let kept = decode::window_spans(&shared, routes, &views, |index, candidates| {
            self.fusion(routes[index].expert, candidates)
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

    fn expert(&mut self, index: usize) -> Result<&mut ExpertSessions, ScanError> {
        self.experts
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or_else(|| inference(format!("expert {index} is not loaded")))
    }

    fn fusion(&mut self, expert: usize, candidates: &Candidates) -> Result<Vec<f32>, ScanError> {
        let count = candidates.keys.len();
        let outputs = self
            .expert(expert)?
            .fusion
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
        assert_eq!(
            files(&["A", "K"]),
            [
                "experts.json",
                "gliner_config.json",
                "tokenizer.json",
                "onnx/fp16/model.onnx",
                "onnx/fp16/A.onnx",
                "onnx/fusion/A.onnx",
                "onnx/fp16/K.onnx",
                "onnx/fusion/K.onnx"
            ]
        );
        assert_eq!(
            files(&routing::EXPERT_IDS).len(),
            4 + 2 * routing::EXPERT_IDS.len()
        );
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
        let root = crate::warmup::model_cache_root(None).unwrap();
        let all = files(&routing::EXPERT_IDS);
        let dir = MGLINERX
            .prepare(
                &root,
                &all.iter().map(String::as_str).collect::<Vec<_>>(),
                &crate::model_assets::PrepareOptions {
                    download: crate::DownloadPolicy::Missing,
                    generate: true,
                    progress: None,
                },
            )
            .unwrap();
        let mut model = Mglinerx::open(&dir, None, Default::default(), Default::default()).unwrap();
        assert_eq!(model.loaded_experts(), routing::EXPERT_IDS);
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
            let routes = model.routes(&labels, experts.as_deref()).unwrap();
            for (index, label) in labels.iter().enumerate() {
                let route = routes.iter().find_map(|route| {
                    let tag = route.cols.iter().position(|&col| col == Some(index))?;
                    let expert = &model.inventory().experts[route.expert];
                    Some(serde_json::json!([expert.id, expert.tags[tag]]))
                });
                assert_eq!(
                    route.unwrap_or(Value::Null),
                    case["routes"][label],
                    "{name}: {label}"
                );
            }

            // The same mentions, with scores within the FP16 tolerance.
            let found = model.predict(text, &labels, experts.as_deref()).unwrap();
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
            let document = model
                .predict_document(text, &labels, experts.as_deref(), 256, 32)
                .unwrap();
            assert_eq!(document, found, "{name}");
            if name == "english_contact" {
                long_documents_are_read_in_windows(&mut model, text, &labels, &found);
            }
        }
    }

    /// Forty copies of a text, read in windows of 64 words: every copy keeps its mentions.
    #[cfg(feature = "download")]
    fn long_documents_are_read_in_windows(
        model: &mut Mglinerx,
        text: &str,
        labels: &[String],
        once: &[Entity],
    ) {
        let copies = 40;
        let long = vec![text; copies].join(" ");
        let windows = model.windows(&long, labels, 64, 16).unwrap();
        assert!(windows.len() > copies / 2, "{} windows", windows.len());
        let found = model.predict_document(&long, labels, None, 64, 16).unwrap();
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
