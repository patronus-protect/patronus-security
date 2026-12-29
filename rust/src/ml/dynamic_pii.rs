// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use regex::Regex;

use crate::{
    cache::PiiChunkCache,
    gliner_onnx_engine::{Entity, GlinerEngine},
};
use patronus_ark_core::{DynamicPiiConfig, DynamicPiiInferenceGroup, EvidenceSpan};

use super::l3_settings::L3ModelSettings;

pub(crate) struct DynamicPiiRuntime {
    model_dir: PathBuf,
    engine: Option<GlinerEngine>,
    /// The bundle's `max_len`: the most words one GLiNER inference reads.
    max_words: usize,
    splitter: Regex,
    /// The gateway's `l3_precision` and `triton.gliner`, for each load of the engine.
    settings: L3ModelSettings,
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

impl DynamicPiiRuntime {
    pub(crate) fn from_path(
        path: impl AsRef<Path>,
        settings: &L3ModelSettings,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let model_dir = path.as_ref().to_path_buf();
        let max_words = GlinerEngine::validate_path_with(&model_dir, settings)?;
        Ok(Self {
            model_dir,
            engine: None,
            max_words,
            splitter: Regex::new(r"\w+(?:[-_]\w+)*|\S")?,
            settings: settings.clone(),
            ttl: settings.ttl()?,
            last_used: None,
        })
    }

    pub(crate) fn warmup(
        &mut self,
        config: &DynamicPiiConfig,
    ) -> Result<(), Box<dyn std::error::Error>> {
        check_chunk_size(config, self.max_words)?;
        self.initialize_engine()?;
        let engine = self.engine.as_mut().expect("GLiNER engine was initialized");
        for group in config.warmup_group_configs() {
            engine.extract_entity_candidates(
                "Patronus security runtime warmup.",
                &group.inference_labels(),
                inference_threshold(&group),
            )?;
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
        self.initialize_engine()?;
        self.last_used = Some(Instant::now());
        let calls = planned_inference_calls(&self.splitter, text, groups, self.max_words)?;
        let inference_calls = calls.len();
        let engine = self.engine.as_mut().expect("GLiNER engine was initialized");
        let mut candidates = Vec::new();
        let mut chunk_cache_hits = 0usize;
        for call in calls {
            let chunk_text = &text[call.range.clone()];
            let labels = call.config.inference_labels();
            let inference_threshold = inference_threshold(call.config);
            let chunk_entities = if let Some(entities) = chunk_cache.get(
                crate::assets::DYNAMIC_PII_ASSET.spec.revision,
                chunk_text,
                &labels,
                inference_threshold,
            ) {
                chunk_cache_hits += 1;
                entities
            } else {
                let entities =
                    engine.extract_entity_candidates(chunk_text, &labels, inference_threshold)?;
                chunk_cache.put(
                    crate::assets::DYNAMIC_PII_ASSET.spec.revision,
                    chunk_text,
                    &labels,
                    inference_threshold,
                    &entities,
                );
                entities
            };
            for mut entity in chunk_entities {
                let canonical_label = call
                    .config
                    .canonical_label_for(&entity.label)
                    .ok_or_else(|| format!("GLiNER returned unknown label {:?}", entity.label))?;
                if entity.score < call.config.threshold_for(canonical_label) {
                    continue;
                }
                entity.label = canonical_label.to_string();
                entity.start_byte += call.range.start;
                entity.end_byte += call.range.start;
                entity.start_char = text[..entity.start_byte].chars().count();
                entity.end_char = text[..entity.end_byte].chars().count();
                entity.text = text[entity.start_byte..entity.end_byte].to_string();
                on_entity(&EvidenceSpan {
                    label: entity.label.clone(),
                    text: entity.text.clone(),
                    score: f64::from(entity.score),
                    start_byte: entity.start_byte,
                    end_byte: entity.end_byte,
                    start_char: entity.start_char,
                    end_char: entity.end_char,
                });
                candidates.push(entity);
            }
        }
        let evidence_spans = merge_flat_entities(candidates)
            .into_iter()
            .map(|entity| EvidenceSpan {
                label: entity.label,
                text: entity.text,
                score: f64::from(entity.score),
                start_byte: entity.start_byte,
                end_byte: entity.end_byte,
                start_char: entity.start_char,
                end_char: entity.end_char,
            })
            .collect();
        self.last_used = Some(Instant::now());
        Ok(DynamicPiiOutput {
            evidence_spans,
            duration_ms: started.elapsed().as_secs_f64() * 1_000.0,
            model_path: self.model_dir.clone(),
            chunk_cache_hits,
            inference_calls,
        })
    }

    fn initialize_engine(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if self.engine.is_none() {
            self.engine = Some(GlinerEngine::with_settings(
                &self.model_dir,
                &self.settings,
            )?);
        }
        Ok(())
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

struct DynamicPiiInferenceCall<'a> {
    config: &'a DynamicPiiConfig,
    range: std::ops::Range<usize>,
}

fn planned_inference_calls<'a>(
    splitter: &Regex,
    text: &str,
    groups: &'a [DynamicPiiInferenceGroup],
    max_words: usize,
) -> Result<Vec<DynamicPiiInferenceCall<'a>>, Box<dyn std::error::Error>> {
    let mut calls = Vec::new();
    for group in groups {
        check_chunk_size(&group.config, max_words)?;
        let ranges = group.ranges.clone().unwrap_or_else(|| {
            vec![patronus_ark_core::DynamicPiiTextRange {
                start_byte: 0,
                end_byte: text.len(),
            }]
        });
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
                )
                .into());
            }
            let scoped_text = &text[range.start_byte..range.end_byte];
            for chunk in chunk_ranges(
                splitter,
                scoped_text,
                group.config.chunk_size_words,
                group.config.chunk_overlap_words,
            ) {
                calls.push(DynamicPiiInferenceCall {
                    config: &group.config,
                    range: (range.start_byte + chunk.start)..(range.start_byte + chunk.end),
                });
            }
        }
    }
    Ok(calls)
}

/// The threshold GLiNER decodes a group at: the lowest of its thresholds, each label's own
/// applied to the candidates afterwards.
fn inference_threshold(config: &DynamicPiiConfig) -> f32 {
    config
        .label_thresholds
        .values()
        .copied()
        .fold(config.threshold, f32::min)
}

/// GLiNER reads at most `max_words` words per inference and ignores the rest, so a longer chunk
/// would leave its tail unscanned without an error.
fn check_chunk_size(config: &DynamicPiiConfig, max_words: usize) -> Result<(), String> {
    if config.chunk_size_words > max_words {
        return Err(format!(
            "dynamic-pii chunk_size_words {} exceeds the GLiNER bundle's max_len {max_words}; \
             the words after it would not be scanned",
            config.chunk_size_words
        ));
    }
    Ok(())
}

fn chunk_ranges(
    splitter: &Regex,
    text: &str,
    chunk_size: usize,
    overlap: usize,
) -> Vec<std::ops::Range<usize>> {
    let words = splitter
        .find_iter(text)
        .map(|matched| (matched.start(), matched.end()))
        .collect::<Vec<_>>();
    if words.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut start = 0;
    loop {
        let end = (start + chunk_size).min(words.len());
        ranges.push(words[start].0..words[end - 1].1);
        if end == words.len() {
            break;
        }
        start = end - overlap;
    }
    ranges
}

fn merge_flat_entities(mut candidates: Vec<Entity>) -> Vec<Entity> {
    candidates.sort_by(|left, right| right.score.total_cmp(&left.score));
    let mut entities = Vec::new();
    for candidate in candidates {
        let overlaps = entities.iter().any(|selected: &Entity| {
            candidate.label == selected.label
                && candidate.start_byte < selected.end_byte
                && candidate.end_byte > selected.start_byte
        });
        if !overlaps {
            entities.push(candidate);
        }
    }
    entities.sort_by_key(|entity| (entity.start_byte, entity.end_byte));
    entities
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_ark_core::{DynamicPiiInferenceGroup, DynamicPiiTextRange};

    #[test]
    fn base_and_conditional_labels_produce_separate_scoped_model_calls() {
        let text = "Hey. Employee 123.";
        let groups = vec![
            DynamicPiiInferenceGroup {
                rule_index: None,
                config: DynamicPiiConfig {
                    labels: vec!["person".to_string()],
                    ..DynamicPiiConfig::default()
                },
                ranges: None,
            },
            DynamicPiiInferenceGroup {
                rule_index: Some(0),
                config: DynamicPiiConfig {
                    labels: vec!["employee_id".to_string()],
                    ..DynamicPiiConfig::default()
                },
                ranges: Some(vec![DynamicPiiTextRange {
                    start_byte: 5,
                    end_byte: text.len(),
                }]),
            },
        ];
        let splitter = Regex::new(r"\w+(?:[-_]\w+)*|\S").unwrap();

        let calls = planned_inference_calls(&splitter, text, &groups, 384).unwrap();
        let observed = calls
            .iter()
            .map(|call| {
                (
                    call.config.labels.clone(),
                    text[call.range.clone()].to_string(),
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(
            observed,
            vec![
                (vec!["person".to_string()], text.to_string()),
                (vec!["employee_id".to_string()], "Employee 123.".to_string(),),
            ]
        );
        assert!(calls.iter().all(|call| call.config.labels.len() == 1));
    }

    /// Regression: a chunk longer than the bundle's `max_len` was planned as one call, and
    /// GLiNER silently skipped every word after `max_len`, so PII there was missed.
    #[test]
    fn a_chunk_longer_than_the_bundle_word_limit_is_refused() {
        let text = "one two three four five";
        let groups = vec![DynamicPiiInferenceGroup {
            rule_index: None,
            config: DynamicPiiConfig {
                chunk_size_words: 4,
                chunk_overlap_words: 1,
                ..DynamicPiiConfig::default()
            },
            ranges: None,
        }];
        let splitter = Regex::new(r"\w+(?:[-_]\w+)*|\S").unwrap();

        let error = planned_inference_calls(&splitter, text, &groups, 3)
            .err()
            .expect("a chunk above the word limit must be refused")
            .to_string();
        assert!(
            error.contains("exceeds the GLiNER bundle's max_len 3"),
            "{error}"
        );
        assert_eq!(
            planned_inference_calls(&splitter, text, &groups, 4)
                .unwrap()
                .len(),
            2
        );
        assert!(check_chunk_size(&groups[0].config, 3).is_err());
        assert!(check_chunk_size(&groups[0].config, 4).is_ok());
    }
}
