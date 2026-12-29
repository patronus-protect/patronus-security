// SPDX-License-Identifier: MIT OR Apache-2.0
//! Dynamic PII on mGLiNERx: the groups a [`DynamicPiiConfig`] resolves to, run on one loaded
//! model. Only the experts the groups run are loaded; the model is reopened when a group needs
//! another expert and dropped when it was idle longer than its TTL. Each text is split and
//! tokenized once for all groups and windows. Ark's gateway and Ark Core's scanner both run
//! dynamic PII through this runtime; a caller may run the graphs elsewhere (its opener) and
//! keep an exact cache per window ([`WindowCache`]).
use std::{
    ops::Range,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use super::{decode::flat, Assignments, Entity, Mglinerx, MGLINERX};
use crate::{
    DynamicPiiConfig, DynamicPiiInferenceGroup, EvidenceSpan, ExecutionBackend, OnnxRuntimeOptions,
    ScanControl, ScanError,
};

/// Opens the model in a directory with the experts named: in process or on a server.
pub type Opener = Box<dyn FnMut(&Path, &[String]) -> Result<Mglinerx, ScanError> + Send>;

/// What a window's mentions depend on besides its text: the model, the labels as mGLiNERx
/// reads them and their thresholds, the experts that run and the assignments.
#[derive(Clone, Copy)]
pub struct WindowKey<'a> {
    pub revision: &'a str,
    pub labels: &'a [String],
    /// The threshold of each of `labels`, the cut mGLiNERx decodes with.
    pub cuts: &'a [f32],
    pub experts: &'a [String],
    pub assignments: Option<&'a Assignments>,
}

/// An exact cache of a window's mentions, with offsets in the window.
pub trait WindowCache {
    fn get(&self, key: &WindowKey<'_>, window: &str) -> Option<Vec<Entity>>;
    fn put(&self, key: &WindowKey<'_>, window: &str, entities: &[Entity]);
}

/// The mentions of one text and what it took.
pub struct Inference {
    /// The mentions at or above their label's threshold, merged by score ([`flat`]).
    pub evidence_spans: Vec<EvidenceSpan>,
    /// Windows answered from the cache.
    pub cache_hits: usize,
    /// Windows planned (answered by the model or the cache).
    pub windows: usize,
}

/// mGLiNERx with the experts its groups have run so far, until it is idle for its TTL.
pub struct Runtime {
    dir: PathBuf,
    open: Opener,
    engine: Option<Mglinerx>,
    ttl: Duration,
    last_used: Option<Instant>,
}

impl Runtime {
    /// The runtime of the model in `dir`, opened by `open` when a group needs it and dropped
    /// after `ttl` without use (`Duration::MAX` keeps it).
    pub fn new(dir: PathBuf, ttl: Duration, open: Opener) -> Self {
        Self {
            dir,
            open,
            engine: None,
            ttl,
            last_used: None,
        }
    }

    /// [`Self::new`] with the graphs run in process.
    pub fn in_process(
        dir: PathBuf,
        ttl: Duration,
        backend: ExecutionBackend,
        options: OnnxRuntimeOptions,
    ) -> Self {
        Self::new(
            dir,
            ttl,
            Box::new(move |dir, experts| Mglinerx::open(dir, experts, backend, options)),
        )
    }

    /// The model directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The experts loaded now; empty when the model is not loaded.
    pub fn loaded(&self) -> Vec<&'static str> {
        self.engine
            .as_ref()
            .map(|engine| engine.loaded().collect())
            .unwrap_or_default()
    }

    /// Load the experts `config` runs and run each of its groups once.
    pub fn warmup(&mut self, config: &DynamicPiiConfig) -> Result<(), ScanError> {
        let engine = self.engine(&config.loaded_experts())?;
        let document = engine.document("Patronus security runtime warmup.");
        for group in config.warmup_group_configs() {
            let query = engine.query(
                &group.inference_labels(),
                Some(&group.experts),
                group.inference_assignments().as_ref(),
                group.label_cuts(),
            )?;
            engine.predict(&document, 0..document.words.len(), &query)?;
        }
        self.last_used = Some(Instant::now());
        Ok(())
    }

    /// The mentions of `text` for `groups` (of `config`): each group on the whole text or its
    /// ranges, window by window, from `cache` where it holds the window. `on_entity` sees each
    /// mention at or above its threshold as it is found, before the mentions are merged.
    pub fn infer(
        &mut self,
        text: &str,
        config: &DynamicPiiConfig,
        groups: &[DynamicPiiInferenceGroup],
        cache: Option<&dyn WindowCache>,
        control: &ScanControl,
        mut on_entity: impl FnMut(&EvidenceSpan),
    ) -> Result<Inference, ScanError> {
        self.evict_expired();
        if text.len() > config.max_text_bytes {
            return Err(ScanError::InputLimit {
                limit: config.max_text_bytes,
            });
        }
        let mut experts = Vec::new();
        for group in groups {
            for expert in &group.config.experts {
                if !experts.contains(expert) {
                    experts.push(expert.clone());
                }
            }
        }
        let engine = self.engine(&experts)?;
        // One split and tokenization of the text for every group and window.
        let document = engine.document(text);
        let mut candidates = Vec::new();
        let (mut cache_hits, mut windows) = (0, 0);
        let mut chars = CharCursor::default();
        for group in groups {
            let group_config = &group.config;
            let labels = group_config.inference_labels();
            let assignments = group_config.inference_assignments();
            let cuts = group_config.label_cuts();
            let query = engine.query(
                &labels,
                Some(&group_config.experts),
                assignments.as_ref(),
                cuts.clone(),
            )?;
            let key = WindowKey {
                revision: MGLINERX.revision,
                labels: &labels,
                cuts: &cuts,
                experts: &group_config.experts,
                assignments: assignments.as_ref(),
            };
            for range in group_ranges(group, text)? {
                for window in engine.windows(
                    &document,
                    document.words_in(range),
                    &query,
                    group_config.chunk_size_words,
                    group_config.chunk_overlap_words,
                )? {
                    control.check()?;
                    windows += 1;
                    let bytes = document.bytes(window.clone());
                    let window_text = &text[bytes.clone()];
                    let cached = cache.and_then(|cache| cache.get(&key, window_text));
                    let entities = match cached {
                        Some(entities) => {
                            cache_hits += 1;
                            entities
                        }
                        None => {
                            // Offsets in the window, so a window of the same text elsewhere
                            // reuses them.
                            let entities: Vec<Entity> = engine
                                .predict(&document, window, &query)?
                                .into_iter()
                                .map(|entity| Entity {
                                    start: entity.start - bytes.start,
                                    end: entity.end - bytes.start,
                                    ..entity
                                })
                                .collect();
                            if let Some(cache) = cache {
                                cache.put(&key, window_text, &entities);
                            }
                            entities
                        }
                    };
                    for entity in entities {
                        let label =
                            group_config
                                .canonical_label_for(&entity.label)
                                .ok_or_else(|| {
                                    ScanError::Inference(format!(
                                        "mGLiNERx returned unknown label {:?}",
                                        entity.label
                                    ))
                                })?;
                        let entity = Entity {
                            start: entity.start + bytes.start,
                            end: entity.end + bytes.start,
                            label: label.to_string(),
                            score: entity.score,
                        };
                        on_entity(&evidence(text, &entity, &mut chars));
                        candidates.push(entity);
                    }
                }
            }
        }
        self.last_used = Some(Instant::now());
        Ok(Inference {
            evidence_spans: flat(candidates)
                .iter()
                .map(|entity| evidence(text, entity, &mut chars))
                .collect(),
            cache_hits,
            windows,
        })
    }

    /// The engine with at least `experts` loaded: the one loaded, or a new one with those it
    /// had and `experts`.
    fn engine(&mut self, experts: &[String]) -> Result<&mut Mglinerx, ScanError> {
        self.last_used = Some(Instant::now());
        let loaded: Option<Vec<String>> = self
            .engine
            .as_ref()
            .map(|engine| engine.loaded().map(String::from).collect());
        if loaded
            .as_ref()
            .is_none_or(|loaded| experts.iter().any(|expert| !loaded.contains(expert)))
        {
            let mut wanted = loaded.unwrap_or_default();
            for expert in experts {
                if !wanted.contains(expert) {
                    wanted.push(expert.clone());
                }
            }
            self.engine = None;
            self.engine = Some((self.open)(&self.dir, &wanted)?);
        }
        Ok(self
            .engine
            .as_mut()
            .expect("the mGLiNERx engine was just loaded"))
    }

    /// Drop the model when it was idle longer than its TTL.
    pub fn evict_expired(&mut self) {
        if self
            .last_used
            .is_some_and(|last_used| last_used.elapsed() > self.ttl)
        {
            self.unload();
        }
    }

    /// Drop the model; the next group loads it again.
    pub fn unload(&mut self) {
        self.engine = None;
        self.last_used = None;
    }
}

/// The char offset of a byte offset of one text, counted from the last one asked for: mentions
/// come in about text order, so each count covers the distance from the one before, not the
/// text before it.
#[derive(Default)]
struct CharCursor {
    byte: usize,
    char: usize,
}

impl CharCursor {
    fn at(&mut self, text: &str, byte: usize) -> usize {
        if byte >= self.byte {
            self.char += text[self.byte..byte].chars().count();
        } else {
            self.char -= text[byte..self.byte].chars().count();
        }
        self.byte = byte;
        self.char
    }
}

/// The evidence of a mention of `text`, with its char offsets.
fn evidence(text: &str, entity: &Entity, chars: &mut CharCursor) -> EvidenceSpan {
    let start_char = chars.at(text, entity.start);
    EvidenceSpan {
        label: entity.label.clone(),
        text: text[entity.start..entity.end].to_string(),
        score: f64::from(entity.score),
        start_byte: entity.start,
        end_byte: entity.end,
        start_char,
        end_char: start_char + text[entity.start..entity.end].chars().count(),
    }
}

/// The byte ranges `group` scans: the whole text, or its ranges, empty ones skipped.
fn group_ranges(
    group: &DynamicPiiInferenceGroup,
    text: &str,
) -> Result<Vec<Range<usize>>, ScanError> {
    let Some(ranges) = &group.ranges else {
        return Ok(std::iter::once(0..text.len()).collect());
    };
    let mut scoped = Vec::new();
    for range in ranges {
        if range.start_byte == range.end_byte {
            continue;
        }
        if range.start_byte > range.end_byte
            || range.end_byte > text.len()
            || !text.is_char_boundary(range.start_byte)
            || !text.is_char_boundary(range.end_byte)
        {
            return Err(ScanError::Config(format!(
                "dynamic-pii group range {}..{} is not valid for {} input bytes",
                range.start_byte,
                range.end_byte,
                text.len()
            )));
        }
        scoped.push(range.start_byte..range.end_byte);
    }
    Ok(scoped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DynamicPiiTextRange;

    #[test]
    fn the_char_cursor_counts_from_the_last_offset_either_way() {
        let text = "Grüße an Jürgen, née Müller";
        let mut cursor = CharCursor::default();
        for byte in [10, 3, 0, 27, 10, 10] {
            let byte = text.floor_char_boundary(byte);
            assert_eq!(
                cursor.at(text, byte),
                text[..byte].chars().count(),
                "{byte}"
            );
        }
    }

    fn group(ranges: Option<Vec<(usize, usize)>>) -> DynamicPiiInferenceGroup {
        DynamicPiiInferenceGroup {
            rule_index: None,
            config: DynamicPiiConfig::default(),
            ranges: ranges.map(|ranges| {
                ranges
                    .into_iter()
                    .map(|(start_byte, end_byte)| DynamicPiiTextRange {
                        start_byte,
                        end_byte,
                    })
                    .collect()
            }),
        }
    }

    #[test]
    fn a_group_scans_the_whole_text_or_its_valid_ranges() {
        let text = "Hey. Employee 123.";
        let ranges = |group| {
            group_ranges(&group, text)
                .unwrap()
                .into_iter()
                .map(|range| (range.start, range.end))
                .collect::<Vec<_>>()
        };
        assert_eq!(ranges(group(None)), [(0, 18)]);
        assert_eq!(ranges(group(Some(vec![(5, 18), (3, 3)]))), [(5, 18)]);
        assert!(group_ranges(&group(Some(vec![(5, 19)])), text).is_err());
        assert!(group_ranges(&group(Some(vec![(6, 5)])), text).is_err());
        assert!(group_ranges(&group(Some(vec![(1, 2)])), "äb").is_err());
    }

    #[test]
    fn evidence_carries_byte_and_char_offsets() {
        let text = "Grüße an Jörg Müller";
        let start = text.find("Jörg").unwrap();
        let span = evidence(
            text,
            &Entity {
                start,
                end: text.len(),
                label: "person".into(),
                score: 0.75,
            },
            &mut CharCursor::default(),
        );
        assert_eq!(span.text, "Jörg Müller");
        assert_eq!((span.start_char, span.end_char), (9, 20));
        assert_eq!(span.score, 0.75);
    }

    #[test]
    fn warmup_opens_only_the_experts_a_config_runs_and_a_long_text_is_refused() {
        use std::sync::{Arc, Mutex};
        let opened: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
        let seen = opened.clone();
        let mut runtime = Runtime::new(
            PathBuf::from("unused"),
            Duration::ZERO,
            Box::new(move |_, experts| {
                seen.lock().unwrap().push(experts.to_vec());
                Err(ScanError::Asset("no model in this test".into()))
            }),
        );
        let config = DynamicPiiConfig {
            experts: vec!["A".into()],
            conditional_experts: vec![crate::DynamicPiiConditionalExperts {
                experts: vec!["K".into()],
                when: crate::DynamicPiiResultCondition {
                    pipeline: "injection".into(),
                    results: vec!["attack".into()],
                },
            }],
            ..DynamicPiiConfig::default()
        };
        // Warmup opens the model with every expert the config can run, and no other.
        assert!(runtime.warmup(&config).is_err());
        assert_eq!(*opened.lock().unwrap(), [vec!["A", "K"]]);
        assert!(runtime.loaded().is_empty());
        // A text over the config's limit is refused before the model opens.
        let small = DynamicPiiConfig {
            max_text_bytes: 3,
            ..config
        };
        let error = runtime
            .infer("four", &small, &[], None, &ScanControl::default(), |_| {})
            .err()
            .unwrap();
        assert!(
            matches!(error, ScanError::InputLimit { limit: 3 }),
            "{error}"
        );
        assert_eq!(opened.lock().unwrap().len(), 1);
    }
}
