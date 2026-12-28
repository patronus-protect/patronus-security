// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's dynamic PII L3: Ark Core's mGLiNERx ([`Mglinerx`]) on each inference group, with the
//! group's labels, experts, assignments and text ranges, an exact cache per window and the
//! label thresholds. It loads only the experts its jobs run, in process or on mGLiNERx's
//! Triton server (`triton.mglinerx`), and splits and tokenizes each text once for all groups.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use patronus_ark_core::{
    mglinerx::{self, Entity, Mglinerx},
    wolf::TritonConfig,
    ExecutionBackend, OnnxRuntimeOptions,
};

use crate::{
    cache::PiiChunkCache,
    dynamic_pii::{DynamicPiiConfig, DynamicPiiInferenceGroup, EvidenceSpan},
};

use super::{l3_settings::L3ModelSettings, remote_mglinerx::RemoteMglinerx};

pub(crate) struct DynamicPiiRuntime {
    model_dir: PathBuf,
    triton: TritonConfig,
    engine: Option<Mglinerx>,
    ttl: Duration,
    last_used: Option<Instant>,
}

pub(crate) struct DynamicPiiOutput {
    pub evidence_spans: Vec<EvidenceSpan>,
    pub duration_ms: f64,
    pub model_path: PathBuf,
    pub chunk_cache_hits: usize,
    pub inference_calls: usize,
}

/// The files of the model directory `dir` lack one of [`mglinerx::FILES`].
pub(crate) fn validate_path(dir: &Path) -> Result<(), String> {
    match mglinerx::FILES
        .iter()
        .find(|file| !dir.join(file).is_file())
    {
        Some(missing) => Err(format!(
            "missing mGLiNERx asset {}",
            dir.join(missing).display()
        )),
        None => Ok(()),
    }
}

impl DynamicPiiRuntime {
    pub(crate) fn from_path(
        path: impl AsRef<Path>,
        settings: &L3ModelSettings,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let model_dir = path.as_ref().to_path_buf();
        validate_path(&model_dir)?;
        Ok(Self {
            model_dir,
            triton: settings.triton.mglinerx.clone(),
            engine: None,
            ttl: settings.ttl()?,
            last_used: None,
        })
    }

    /// Load the experts `config` runs and run each of its groups once.
    pub(crate) fn warmup(
        &mut self,
        config: &DynamicPiiConfig,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let engine = self.engine(&config.loaded_experts())?;
        let document = engine.document("Patronus security runtime warmup.");
        for group in config.warmup_group_configs() {
            let labels = group.inference_labels();
            let routes = engine.routes(
                &labels,
                Some(&group.experts),
                group.inference_assignments().as_ref(),
            )?;
            engine.predict(&document, 0..document.words.len(), &labels, &routes)?;
        }
        self.last_used = Some(Instant::now());
        Ok(())
    }

    pub(crate) fn infer_grouped_with_callback(
        &mut self,
        text: &str,
        config: &DynamicPiiConfig,
        groups: &[DynamicPiiInferenceGroup],
        chunk_cache: Arc<PiiChunkCache>,
        mut on_entity: impl FnMut(&EvidenceSpan),
    ) -> Result<DynamicPiiOutput, Box<dyn std::error::Error>> {
        self.evict_expired();
        if text.len() > config.max_text_bytes {
            return Err(format!(
                "dynamic-pii input has {} bytes; configured maximum is {}",
                text.len(),
                config.max_text_bytes
            )
            .into());
        }
        let started = Instant::now();
        let model_path = self.model_dir.clone();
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
        let (mut chunk_cache_hits, mut inference_calls) = (0, 0);
        for group in groups {
            let group_config = &group.config;
            let labels = group_config.inference_labels();
            let assignments = group_config.inference_assignments();
            let routes =
                engine.routes(&labels, Some(&group_config.experts), assignments.as_ref())?;
            let cache_key = crate::cache::PiiChunkKey {
                revision: mglinerx::MGLINERX.revision,
                labels: &labels,
                experts: &group_config.experts,
                assignments: assignments.as_ref(),
            };
            for range in group_ranges(group, text)? {
                for window in engine.windows(
                    &document,
                    document.words_in(range),
                    &labels,
                    group_config.chunk_size_words,
                    group_config.chunk_overlap_words,
                )? {
                    inference_calls += 1;
                    let bytes = document.bytes(window.clone());
                    let window_text = &text[bytes.clone()];
                    let entities = match chunk_cache.get(&cache_key, window_text) {
                        Some(entities) => {
                            chunk_cache_hits += 1;
                            entities
                        }
                        None => {
                            let entities = engine.predict(&document, window, &labels, &routes)?;
                            // The cache holds offsets in the window, so a window of the same
                            // text elsewhere reuses them.
                            let entities: Vec<Entity> = entities
                                .into_iter()
                                .map(|entity| Entity {
                                    start: entity.start - bytes.start,
                                    end: entity.end - bytes.start,
                                    ..entity
                                })
                                .collect();
                            chunk_cache.put(&cache_key, window_text, &entities);
                            entities
                        }
                    };
                    let offset = bytes.start;
                    for entity in entities {
                        let label =
                            group_config
                                .canonical_label_for(&entity.label)
                                .ok_or_else(|| {
                                    format!("mGLiNERx returned unknown label {:?}", entity.label)
                                })?;
                        if entity.score < group_config.threshold_for(label) {
                            continue;
                        }
                        let entity = Entity {
                            start: entity.start + offset,
                            end: entity.end + offset,
                            label: label.to_string(),
                            score: entity.score,
                        };
                        on_entity(&evidence(text, &entity));
                        candidates.push(entity);
                    }
                }
            }
        }
        let evidence_spans = mglinerx::flat(candidates)
            .iter()
            .map(|entity| evidence(text, entity))
            .collect();
        self.last_used = Some(Instant::now());
        Ok(DynamicPiiOutput {
            evidence_spans,
            duration_ms: started.elapsed().as_secs_f64() * 1_000.0,
            model_path,
            chunk_cache_hits,
            inference_calls,
        })
    }

    /// The engine with at least `experts` loaded: the one loaded, or a new one with those it
    /// had and `experts`, in process or on Triton.
    fn engine(&mut self, experts: &[String]) -> Result<&mut Mglinerx, Box<dyn std::error::Error>> {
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
            self.engine = Some(match RemoteMglinerx::new(&self.triton, &wanted)? {
                Some(remote) => Mglinerx::with_graphs(&self.model_dir, &wanted, Box::new(remote))?,
                None => Mglinerx::open(
                    &self.model_dir,
                    &wanted,
                    ExecutionBackend::Auto,
                    OnnxRuntimeOptions::default(),
                )?,
            });
        }
        Ok(self
            .engine
            .as_mut()
            .expect("the mGLiNERx engine was just loaded"))
    }

    pub(crate) fn evict_expired(&mut self) {
        if self
            .last_used
            .is_some_and(|last_used| last_used.elapsed() > self.ttl)
        {
            self.force_unload();
        }
    }

    pub(crate) fn force_unload(&mut self) {
        self.engine = None;
        self.last_used = None;
    }
}

/// The evidence of a mention of `text`, with its char offsets.
fn evidence(text: &str, entity: &Entity) -> EvidenceSpan {
    let start_char = text[..entity.start].chars().count();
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
) -> Result<Vec<std::ops::Range<usize>>, String> {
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
            return Err(format!(
                "dynamic-pii group range {}..{} is not valid for {} input bytes",
                range.start_byte,
                range.end_byte,
                text.len()
            ));
        }
        scoped.push(range.start_byte..range.end_byte);
    }
    Ok(scoped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dynamic_pii::DynamicPiiTextRange;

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
        );
        assert_eq!(span.text, "Jörg Müller");
        assert_eq!((span.start_char, span.end_char), (9, 20));
        assert_eq!(span.score, 0.75);
    }

    #[test]
    fn a_directory_without_every_model_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("ark-mglinerx-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let error = validate_path(&dir).unwrap_err();
        assert!(error.contains("experts.json"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
