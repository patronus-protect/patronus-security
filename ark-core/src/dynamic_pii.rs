// SPDX-License-Identifier: MIT OR Apache-2.0
//! The config of dynamic PII (mGLiNERx): labels, thresholds, experts, assignments and the
//! conditional rules, and how a scan's results resolve it into inference groups. Ark's gateway
//! and Ark Core's [`crate::Scanner`] read the same config.
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{HashMap, HashSet};

use crate::scan_request::inference_label;
#[allow(deprecated)] // `execution_gate`, removed in 0.3.0
use crate::RemovedExecutionGate;
use crate::{
    deprecation::map_without_removed_keys,
    mglinerx::{
        routing::{self, PINNED},
        Assignment, Assignments,
    },
    DynamicPiiConditionalExperts, DynamicPiiConditionalLabels, DynamicPiiRequestConfig,
    DynamicPiiResultCondition, EvidenceSpan, LabelScore, LayerResult, NativeResult,
    SecurityCategory, DYNAMIC_PII_REMOVED_KEYS,
};

#[allow(deprecated)] // `execution_gate`, removed in 0.3.0
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", default, deny_unknown_fields)]
/// The config of the L3-only `dynamic-pii` category (mGLiNERx), the same in Ark's gateway
/// (its `dynamic_pii` key) and in Ark Core's [`crate::Scanner`].
///
/// `labels` form the stable base mGLiNERx group for the full input. Conditional
/// labels are never concatenated with that group: every matching rule runs its
/// extra labels separately and only on chunks whose final source-pipeline class
/// matches. Base labels repeated by a conditional rule are removed from its
/// extra call. Dynamic PII waits for referenced source pipelines to reach a
/// terminal result (including L2 results that do not promote), instead of
/// resolving against an interim L2 class. Conditional gates on `dynamic-pii`
/// decide whether it runs; it waits for the pipelines they read as well. Ark Core's scanner
/// has no L3 queue and no job budget: it reads the results of the scan's categories once they
/// are decided, and ignores the timeouts (`timeout_ms`, `queue_timeout_ms`,
/// `timeout_per_chunk_ms`, `max_timeout_ms`), which bound Ark's L3 jobs; a scan's
/// `ScanControl` bounds it.
pub struct DynamicPiiConfig {
    /// Canonical entity labels; mGLiNERx receives underscores as spaces in this order.
    pub labels: Vec<String>,
    /// Default entity score threshold, 0 to 1: mGLiNERx decodes at each label's threshold
    /// ([`Self::label_cuts`]), so a threshold below 0.5 keeps mentions scored below it too.
    pub threshold: f32,
    /// Optional threshold overrides keyed by entity label.
    #[serde(default)]
    pub label_thresholds: HashMap<String, f32>,
    /// Additional labels activated by final source-pipeline results.
    #[serde(default)]
    pub conditional_labels: Vec<DynamicPiiConditionalLabels>,
    /// The mGLiNERx experts that run; none by default (the shared span head alone). A gateway
    /// or scanner loads these and those of `conditional_experts`, and no other. A label is scored
    /// by a running expert with a BIO tag of its name, or by the one `assignments` names.
    #[serde(default)]
    pub experts: Vec<String>,
    /// Additional experts activated by final source-pipeline results.
    #[serde(default)]
    pub conditional_experts: Vec<DynamicPiiConditionalExperts>,
    /// The expert and BIO tag of a label, keyed by label: set, it replaces the match by name.
    #[serde(default)]
    pub assignments: Option<Assignments>,
    /// Maximum accepted UTF-8 input size.
    pub max_text_bytes: usize,
    /// Most words per mGLiNERx window; a window also ends at the model's 8,192 tokens.
    pub chunk_size_words: usize,
    /// Repeated whitespace-token count between neighboring chunks.
    pub chunk_overlap_words: usize,
    /// mGLiNERx's sessions and windows in the process's L3 pool, set as for every L3 model.
    pub execution: crate::L3PoolOptions,
    /// Minimum inference deadline for one resolved L3 job ([`Self::inference_timeout_ms`]).
    pub timeout_ms: u64,
    /// Maximum time the resolved job may wait in Ark's shared L3 queue.
    pub queue_timeout_ms: u64,
    /// Additional inference budget granted for every planned mGLiNERx window.
    pub timeout_per_chunk_ms: u64,
    /// Upper bound for the adaptive inference budget.
    pub max_timeout_ms: u64,
    /// Removed: the key is refused with its migration
    /// ([`DYNAMIC_PII_REMOVED_KEYS`]); the field goes in 0.3.0.
    #[deprecated(
        since = "0.2.0",
        note = "`execution_gate` was removed; the field goes in 0.3.0"
    )]
    #[doc(hidden)]
    #[serde(skip)]
    pub execution_gate: RemovedExecutionGate,
}

/// Refuses the removed keys ([`DYNAMIC_PII_REMOVED_KEYS`]) with their
/// migration, then reads the config.
impl<'de> Deserialize<'de> for DynamicPiiConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let keys = map_without_removed_keys(deserializer, &DYNAMIC_PII_REMOVED_KEYS)?;
        DynamicPiiConfig::deserialize(serde_json::Value::Object(keys))
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for DynamicPiiConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        DynamicPiiConfig::serialize(self, serializer)
    }
}

#[allow(deprecated)] // `execution_gate`, removed in 0.3.0
impl Default for DynamicPiiConfig {
    fn default() -> Self {
        Self {
            // Keep the always-on bundle small and semantic. In particular, do
            // not submit `person` together with its `first_name`/`last_name`
            // children: the model makes those labels compete for the same span.
            labels: ["organization", "date", "person", "city", "country"]
                .map(String::from)
                .to_vec(),
            threshold: 0.5,
            label_thresholds: HashMap::new(),
            conditional_labels: Vec::new(),
            experts: Vec::new(),
            conditional_experts: Vec::new(),
            assignments: None,
            max_text_bytes: 1024 * 1024,
            chunk_size_words: 256,
            chunk_overlap_words: 32,
            execution: crate::L3PoolOptions::default(),
            timeout_ms: 5_000,
            queue_timeout_ms: 5_000,
            timeout_per_chunk_ms: 500,
            max_timeout_ms: 120_000,
            execution_gate: RemovedExecutionGate,
        }
    }
}

impl DynamicPiiConfig {
    /// Validate and normalize this configuration.
    pub fn validated(mut self) -> Result<Self, String> {
        #[allow(deprecated)] // `execution_gate`, removed in 0.3.0
        let entities = DynamicPiiRequestConfig {
            labels: std::mem::take(&mut self.labels),
            threshold: Some(self.threshold),
            label_thresholds: std::mem::take(&mut self.label_thresholds),
            conditional_labels: std::mem::take(&mut self.conditional_labels),
            experts: Some(std::mem::take(&mut self.experts)),
            conditional_experts: std::mem::take(&mut self.conditional_experts),
            assignments: self.assignments.take(),
            execution_gate: RemovedExecutionGate,
        }
        .validated()?;
        self.labels = entities.labels;
        self.label_thresholds = entities.label_thresholds;
        self.conditional_labels = entities.conditional_labels;
        self.experts = entities.experts.unwrap_or_default();
        self.conditional_experts = entities.conditional_experts;
        self.assignments = entities.assignments;
        if self.max_text_bytes == 0 {
            return Err("dynamic-pii max_text_bytes must be greater than zero".to_string());
        }
        if !(1..=768).contains(&self.chunk_size_words) {
            return Err("dynamic-pii chunk_size_words must be between 1 and 768".to_string());
        }
        if self.chunk_overlap_words >= self.chunk_size_words {
            return Err(
                "dynamic-pii chunk_overlap_words must be smaller than chunk_size_words".to_string(),
            );
        }
        if self.timeout_ms == 0 {
            return Err("dynamic-pii timeout_ms must be greater than zero".to_string());
        }
        if self.queue_timeout_ms == 0 {
            return Err("dynamic-pii queue_timeout_ms must be greater than zero".to_string());
        }
        if self.timeout_per_chunk_ms == 0 {
            return Err("dynamic-pii timeout_per_chunk_ms must be greater than zero".to_string());
        }
        if self.max_timeout_ms < self.timeout_ms {
            return Err("dynamic-pii max_timeout_ms must be at least timeout_ms".to_string());
        }
        Ok(self)
    }

    /// Apply a request-local configuration to this gateway configuration and
    /// validate the result. A request's experts (its `experts`, or the gateway's when unset,
    /// and those of its `conditional_experts`) must be ones the gateway loads.
    pub fn with_request(&self, request: DynamicPiiRequestConfig) -> Result<Self, String> {
        let request = request.validated_request()?;
        let loaded = self.loaded_experts();
        if let Some(expert) = request
            .possible_experts()
            .into_iter()
            .find(|expert| !loaded.contains(expert))
        {
            return Err(format!(
                "dynamic-pii expert {expert:?} is not loaded by this gateway: it loads {loaded:?} \
                 (its `experts` and `conditional_experts`)"
            ));
        }
        DynamicPiiConfig {
            labels: request.labels,
            threshold: request.threshold.unwrap_or(self.threshold),
            label_thresholds: request.label_thresholds,
            conditional_labels: request.conditional_labels,
            experts: request.experts.unwrap_or_else(|| self.experts.clone()),
            conditional_experts: request.conditional_experts,
            assignments: request.assignments,
            ..self.clone()
        }
        .validated()
    }

    /// The experts this config runs at all, in first-seen order: `experts` and those
    /// `conditional_experts` add. A gateway loads these.
    pub fn loaded_experts(&self) -> Vec<String> {
        union_experts(&self.experts, &self.conditional_experts)
    }

    /// Drop the experts whose `models` gate (`mglinerx:<id>`) `gates` turns off from `experts`,
    /// `conditional_experts` and `assignments`: a label assigned to one falls back to the
    /// shared span head.
    pub fn without_experts_gated_by(mut self, gates: &crate::cascade::ScanGateMatrix) -> Self {
        let allowed =
            |expert: &str| gates.allows_model(&crate::mglinerx::routing::expert_gate(expert));
        self.experts.retain(|expert| allowed(expert));
        for rule in &mut self.conditional_experts {
            rule.experts.retain(|expert| allowed(expert));
        }
        self.conditional_experts
            .retain(|rule| !rule.experts.is_empty());
        if let Some(assignments) = &mut self.assignments {
            assignments.retain(|_, assignment| allowed(&assignment.expert));
        }
        self
    }

    /// For each label of this group config, the expert and BIO tag that supplements the shared
    /// span head (`None`: the head alone), as mGLiNERx routes them.
    pub fn routing(&self) -> Vec<(String, Option<Assignment>)> {
        let labels = self.inference_labels();
        let active: Vec<usize> = self
            .experts
            .iter()
            .filter_map(|expert| PINNED.index(expert))
            .collect();
        let assignments = self.inference_assignments();
        let routes =
            routing::routes(&PINNED, &labels, &active, assignments.as_ref()).unwrap_or_default();
        self.labels
            .iter()
            .cloned()
            .zip(routing::describe(&PINNED, &labels, &routes))
            .collect()
    }

    /// The assignments of this group config's labels to its running experts, keyed by the
    /// label mGLiNERx reads (underscores as spaces).
    pub fn inference_assignments(&self) -> Option<Assignments> {
        self.assignments.as_ref().map(|assignments| {
            assignments
                .iter()
                .filter(|(label, assignment)| {
                    self.labels.contains(label) && self.experts.contains(&assignment.expert)
                })
                .map(|(label, assignment)| (inference_label(label), assignment.clone()))
                .collect()
        })
    }

    /// The groups this config runs on a text whose pipelines answered `pipeline_results`
    /// (pipeline → final classes) and, chunk by chunk, `pipeline_chunks`; `None` when no group
    /// has a label.
    pub fn resolve(
        &self,
        pipeline_results: &HashMap<String, Vec<String>>,
        pipeline_chunks: &HashMap<String, Vec<DynamicPiiSourceChunk>>,
    ) -> Option<DynamicPiiResolution> {
        // Conditional experts that hold for the whole text join every group; those that hold
        // on some chunks rescore the base labels there.
        let mut base = self.clone();
        let mut scoped_experts = Vec::new();
        for rule in &self.conditional_experts {
            match matching_chunk_ranges(&rule.when, pipeline_chunks) {
                Some(ranges) if ranges.is_empty() => {}
                Some(ranges) => scoped_experts.push((rule, ranges)),
                None if result_condition_matches(&rule.when, pipeline_results) => {
                    add_experts(&mut base.experts, &rule.experts);
                }
                None => {}
            }
        }
        let mut inference_groups = Vec::new();
        if !self.labels.is_empty() {
            inference_groups.push(DynamicPiiInferenceGroup {
                rule_index: None,
                config: base.inference_group_config(self.labels.clone()),
                ranges: None,
            });
            for (rule, ranges) in scoped_experts {
                let mut config = base.inference_group_config(self.labels.clone());
                add_experts(&mut config.experts, &rule.experts);
                if config.experts != base.experts {
                    inference_groups.push(DynamicPiiInferenceGroup {
                        rule_index: None,
                        config,
                        ranges: Some(ranges),
                    });
                }
            }
        }
        let mut activated_conditional_rules = Vec::new();
        for (index, rule) in self.conditional_labels.iter().enumerate() {
            let ranges = matching_chunk_ranges(&rule.when, pipeline_chunks);
            let scope = match ranges {
                Some(ranges) if ranges.is_empty() => continue,
                Some(ranges) => Some(ranges),
                None if result_condition_matches(&rule.when, pipeline_results) => None,
                None => continue,
            };
            activated_conditional_rules.push(index);
            let labels = self.conditional_extra_labels(rule);
            if labels.is_empty() {
                continue;
            }
            inference_groups.push(DynamicPiiInferenceGroup {
                rule_index: Some(index),
                config: base.inference_group_config(labels),
                ranges: scope,
            });
        }
        if inference_groups.is_empty() {
            return None;
        }
        Some(DynamicPiiResolution {
            inference_groups,
            activated_conditional_rules,
        })
    }

    /// The pipelines the conditional rules read.
    pub fn dependency_pipelines(&self) -> HashSet<&str> {
        self.conditional_labels
            .iter()
            .map(|rule| rule.when.pipeline.as_str())
            .chain(
                self.conditional_experts
                    .iter()
                    .map(|rule| rule.when.pipeline.as_str()),
            )
            .collect()
    }

    /// The configs of the groups this config can run, for warmup.
    pub fn warmup_group_configs(&self) -> Vec<DynamicPiiConfig> {
        let mut configs = Vec::new();
        if !self.labels.is_empty() {
            configs.push(self.inference_group_config(self.labels.clone()));
        }
        configs.extend(self.conditional_labels.iter().filter_map(|rule| {
            let labels = self.conditional_extra_labels(rule);
            (!labels.is_empty()).then(|| self.inference_group_config(labels))
        }));
        configs
    }

    fn conditional_extra_labels(&self, rule: &DynamicPiiConditionalLabels) -> Vec<String> {
        rule.labels
            .iter()
            .filter(|label| !self.labels.contains(label))
            .cloned()
            .collect()
    }

    fn inference_group_config(&self, labels: Vec<String>) -> DynamicPiiConfig {
        let mut config = self.clone();
        config.labels = labels;
        config.conditional_labels.clear();
        config.conditional_experts.clear();
        config
            .label_thresholds
            .retain(|label, _| config.labels.contains(label));
        config
    }

    /// The score a mention of `label` needs.
    pub fn threshold_for(&self, label: &str) -> f32 {
        self.label_thresholds
            .get(label)
            .copied()
            .unwrap_or(self.threshold)
    }

    /// The threshold of each label, in the order of `labels` ([`Self::threshold_for`]): the
    /// cuts mGLiNERx decodes with.
    pub fn label_cuts(&self) -> Vec<f32> {
        self.labels
            .iter()
            .map(|label| self.threshold_for(label))
            .collect()
    }

    /// The labels as mGLiNERx reads them (underscores as spaces).
    pub fn inference_labels(&self) -> Vec<String> {
        self.labels
            .iter()
            .map(|label| inference_label(label))
            .collect()
    }

    /// The configured label of a label mGLiNERx returned.
    pub fn canonical_label_for(&self, model_label: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|label| inference_label(label) == model_label)
            .map(String::as_str)
    }

    /// How many windows of `chunk_size_words` cover `text`, as
    /// [`crate::mglinerx::windows::plan`] plans them before the words are tokenized: by words
    /// alone, so a window the token budget splits counts once.
    pub fn planned_chunk_count(&self, text: &str) -> usize {
        let words = crate::mglinerx::words::split(text).len();
        crate::mglinerx::windows::plan(
            &vec![0; words],
            0,
            self.chunk_size_words,
            self.chunk_overlap_words,
        )
        .map_or(0, |windows| windows.len())
    }

    /// The inference budget of `text`: `timeout_ms`, or more per planned window, at most
    /// `max_timeout_ms`.
    pub fn inference_timeout_ms(&self, text: &str) -> u64 {
        let chunk_budget =
            (self.planned_chunk_count(text) as u64).saturating_mul(self.timeout_per_chunk_ms);
        self.timeout_ms.max(chunk_budget).min(self.max_timeout_ms)
    }
}

/// `base` and the experts `rules` add, in first-seen order.
pub(crate) fn union_experts(
    base: &[String],
    rules: &[DynamicPiiConditionalExperts],
) -> Vec<String> {
    let mut experts = Vec::new();
    add_experts(&mut experts, base);
    for rule in rules {
        add_experts(&mut experts, &rule.experts);
    }
    experts
}

/// Add `extra` to the experts that run, each once, in order.
pub(crate) fn add_experts(experts: &mut Vec<String>, extra: &[String]) {
    for expert in extra {
        if !experts.contains(expert) {
            experts.push(expert.clone());
        }
    }
}

/// The classes each pipeline's gate results hold, each once, as `conditional_labels` and
/// `conditional_experts` read them ([`DynamicPiiConfig::resolve`]): Core's scanner and Ark's
/// queue group the cascade's gate results with it.
pub fn classes_by_pipeline<'r>(
    results: impl IntoIterator<Item = &'r crate::cascade::GateResult>,
) -> HashMap<String, Vec<String>> {
    let mut classes = HashMap::<String, Vec<String>>::new();
    for result in results {
        let pipeline = classes.entry(result.pipeline.clone()).or_default();
        if !pipeline.contains(&result.class_name) {
            pipeline.push(result.class_name.clone());
        }
    }
    classes
}

/// What a config runs on one text ([`DynamicPiiConfig::resolve`]).
pub struct DynamicPiiResolution {
    /// The mGLiNERx calls: the base group, chunk-scoped expert groups and conditional labels.
    pub inference_groups: Vec<DynamicPiiInferenceGroup>,
    /// The indices of the `conditional_labels` rules whose condition held.
    pub activated_conditional_rules: Vec<usize>,
}

#[derive(Debug, Clone)]
/// One mGLiNERx call: its labels, experts and thresholds, on the whole text or on ranges.
pub struct DynamicPiiInferenceGroup {
    /// The `conditional_labels` rule of the group; `None` for the base labels.
    pub rule_index: Option<usize>,
    /// The group's config: its labels, experts, assignments and thresholds.
    pub config: DynamicPiiConfig,
    /// `None` scans the complete input; conditional groups carry exact final
    /// source-classification ranges.
    pub ranges: Option<Vec<DynamicPiiTextRange>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// A byte range of the scanned text.
pub struct DynamicPiiTextRange {
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// A chunk of a source pipeline's result, with its final class.
pub struct DynamicPiiSourceChunk {
    pub class_name: String,
    pub range: DynamicPiiTextRange,
}

fn result_condition_matches(
    condition: &DynamicPiiResultCondition,
    pipeline_results: &HashMap<String, Vec<String>>,
) -> bool {
    pipeline_results
        .get(&condition.pipeline)
        .is_some_and(|actual| actual.iter().any(|value| condition.results.contains(value)))
}

fn matching_chunk_ranges(
    condition: &DynamicPiiResultCondition,
    pipeline_chunks: &HashMap<String, Vec<DynamicPiiSourceChunk>>,
) -> Option<Vec<DynamicPiiTextRange>> {
    let chunks = pipeline_chunks.get(&condition.pipeline)?;
    let mut ranges = chunks
        .iter()
        .filter(|chunk| condition.results.contains(&chunk.class_name))
        .map(|chunk| chunk.range)
        .collect::<Vec<_>>();
    ranges.sort_by_key(|range| (range.start_byte, range.end_byte));
    let mut merged = Vec::<DynamicPiiTextRange>::new();
    for range in ranges {
        if let Some(previous) = merged.last_mut() {
            if range.start_byte <= previous.end_byte {
                previous.end_byte = previous.end_byte.max(range.end_byte);
                continue;
            }
        }
        merged.push(range);
    }
    Some(merged)
}

/// How one dynamic PII run went, for its result ([`dynamic_pii_result`]).
pub struct DynamicPiiRun {
    /// The model's id.
    pub model: String,
    /// The model's directory.
    pub model_path: String,
    pub duration_ms: f64,
    /// Windows answered from a window cache.
    pub cache_hits: usize,
    /// Windows planned.
    pub windows: usize,
}

/// The result of category `dynamic-pii` on `text`: the mentions `spans` (at or above their
/// thresholds, as [`crate::mglinerx::Runtime::infer`] merged them) filtered by the
/// post-prediction hooks; class
/// `entities` with the best score, or `no_entities`; the best score per label; and one L3 layer
/// whose details list the labels, each group of `groups` with its experts, routing and ranges,
/// the `activated` conditional label rules and how the run went.
pub fn dynamic_pii_result(
    text: &str,
    config: &DynamicPiiConfig,
    groups: &[DynamicPiiInferenceGroup],
    activated: &[usize],
    spans: Vec<EvidenceSpan>,
    run: DynamicPiiRun,
) -> NativeResult {
    let spans = crate::post_prediction::filter_evidence(SecurityCategory::DynamicPii, text, spans);
    let confidence = spans
        .iter()
        .map(|span| span.score)
        .max_by(f64::total_cmp)
        .unwrap_or(0.0);
    let mut label_scores: Vec<LabelScore> = Vec::new();
    for span in &spans {
        match label_scores
            .iter_mut()
            .find(|score| score.label == span.label)
        {
            Some(score) => score.confidence = score.confidence.max(span.score),
            None => label_scores.push(LabelScore {
                label: span.label.clone(),
                confidence: span.score,
                matched: true,
            }),
        }
    }
    label_scores.sort_by(|left, right| left.label.cmp(&right.label));
    let class_name = if spans.is_empty() {
        "no_entities"
    } else {
        "entities"
    };
    let inference_groups: Vec<serde_json::Value> = groups
        .iter()
        .map(|group| {
            serde_json::json!({
                "kind": if group.rule_index.is_some() { "conditional" } else { "base" },
                "rule_index": group.rule_index,
                "labels": group.config.labels,
                "experts": group.config.experts,
                "routing": group.config.routing().into_iter().map(|(label, route)| {
                    serde_json::json!({
                        "label": label,
                        "expert": route.as_ref().map(|route| &route.expert),
                        "tag": route.as_ref().map(|route| &route.tag),
                    })
                }).collect::<Vec<_>>(),
                "ranges": group.ranges.as_ref().map(|ranges| {
                    ranges.iter().map(|range| serde_json::json!({
                        "start_byte": range.start_byte,
                        "end_byte": range.end_byte,
                    })).collect::<Vec<_>>()
                }),
            })
        })
        .collect();
    let entity_types: Vec<&str> = label_scores
        .iter()
        .map(|score| score.label.as_str())
        .collect();
    let layer = LayerResult {
        level: "L3".to_string(),
        layer_type: "dynamic_pii".to_string(),
        class_name: class_name.to_string(),
        confidence,
        matched: true,
        duration_ms: run.duration_ms,
        thresholds: HashMap::from([("default".to_string(), f64::from(config.threshold))]),
        details: HashMap::from([
            (
                "pipeline".to_string(),
                serde_json::json!(SecurityCategory::DynamicPii.as_str()),
            ),
            ("model".to_string(), serde_json::json!(run.model)),
            ("model_path".to_string(), serde_json::json!(run.model_path)),
            ("labels".to_string(), serde_json::json!(config.labels)),
            (
                "inference_groups".to_string(),
                serde_json::json!(inference_groups),
            ),
            (
                "activated_conditional_rules".to_string(),
                serde_json::json!(activated),
            ),
            ("entity_count".to_string(), serde_json::json!(spans.len())),
            ("entity_types".to_string(), serde_json::json!(entity_types)),
            (
                "chunk_cache_hits".to_string(),
                serde_json::json!(run.cache_hits),
            ),
            (
                "planned_chunk_count".to_string(),
                serde_json::json!(run.windows),
            ),
        ]),
    };
    NativeResult {
        category: SecurityCategory::DynamicPii.as_str().to_string(),
        class_name: class_name.to_string(),
        confidence,
        level: "L3".to_string(),
        model: run.model,
        duration_ms: run.duration_ms,
        layers: vec![layer],
        evidence_spans: spans,
        label_scores,
        decision: None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::{
        Assignment, Assignments, DynamicPiiConditionalExperts, DynamicPiiConditionalLabels,
        DynamicPiiConfig, DynamicPiiResultCondition, DynamicPiiSourceChunk, DynamicPiiTextRange,
    };

    #[test]
    fn snake_case_labels_use_natural_language_for_inference() {
        let config = DynamicPiiConfig {
            labels: ["medical_condition", "passport_number"]
                .map(String::from)
                .to_vec(),
            ..DynamicPiiConfig::default()
        }
        .validated()
        .unwrap();

        assert_eq!(
            config.inference_labels(),
            ["medical condition", "passport number"].map(String::from)
        );
        assert_eq!(
            config.canonical_label_for("medical condition"),
            Some("medical_condition")
        );
        assert_eq!(
            config.canonical_label_for("passport number"),
            Some("passport_number")
        );
    }

    #[test]
    fn default_core_bundle_avoids_competing_person_name_labels() {
        let config = DynamicPiiConfig::default().validated().unwrap();

        assert_eq!(
            config.labels,
            ["organization", "date", "person", "city", "country"].map(String::from)
        );
        assert!(!config.labels.iter().any(|label| label == "first_name"));
        assert!(!config.labels.iter().any(|label| label == "last_name"));
        assert_eq!(config.threshold, 0.5);
    }

    #[test]
    fn inference_timeout_scales_with_planned_chunks_and_is_capped() {
        let config = DynamicPiiConfig {
            chunk_size_words: 4,
            chunk_overlap_words: 1,
            timeout_ms: 1_000,
            timeout_per_chunk_ms: 600,
            max_timeout_ms: 2_000,
            ..DynamicPiiConfig::default()
        };

        assert_eq!(config.planned_chunk_count("one two three four"), 1);
        assert_eq!(config.inference_timeout_ms("one two three four"), 1_000);
        assert_eq!(
            config.planned_chunk_count("one two three four five six seven eight nine ten"),
            3
        );
        assert_eq!(
            config.inference_timeout_ms("one two three four five six seven eight nine ten"),
            1_800
        );
        assert_eq!(
            config.inference_timeout_ms(
                "one two three four five six seven eight nine ten eleven twelve thirteen"
            ),
            2_000
        );
    }

    #[test]
    fn base_labels_stay_stable_when_a_conditional_group_activates() {
        let config = DynamicPiiConfig {
            labels: vec!["person".to_string()],
            conditional_labels: vec![DynamicPiiConditionalLabels {
                labels: ["person", "employee_id", "salary"]
                    .map(String::from)
                    .to_vec(),
                when: DynamicPiiResultCondition {
                    pipeline: "sensitive_document".to_string(),
                    results: vec!["hr".to_string()],
                },
            }],
            ..DynamicPiiConfig::default()
        }
        .validated()
        .unwrap();
        let other = config
            .resolve(
                &HashMap::from([("sensitive_document".to_string(), vec!["other".to_string()])]),
                &HashMap::new(),
            )
            .unwrap();
        let hr = config
            .resolve(
                &HashMap::from([("sensitive_document".to_string(), vec!["hr".to_string()])]),
                &HashMap::new(),
            )
            .unwrap();

        assert_eq!(other.inference_groups.len(), 1);
        assert_eq!(other.inference_groups[0].config.labels, ["person"]);
        assert_eq!(hr.inference_groups[0].config.labels, ["person"]);
        assert_eq!(
            hr.inference_groups[1].config.labels,
            ["employee_id", "salary"]
        );
        assert!(hr
            .inference_groups
            .iter()
            .all(|group| group.config.labels != ["person", "employee_id", "salary"]));
    }

    #[test]
    fn conditional_experts_join_the_base_group_or_rescore_matching_chunks() {
        let config = DynamicPiiConfig {
            labels: vec!["person".to_string()],
            experts: vec!["A".to_string()],
            conditional_experts: vec![
                DynamicPiiConditionalExperts {
                    experts: vec!["K".to_string()],
                    when: DynamicPiiResultCondition {
                        pipeline: "injection".to_string(),
                        results: vec!["attack".to_string()],
                    },
                },
                DynamicPiiConditionalExperts {
                    experts: vec!["B".to_string(), "A".to_string()],
                    when: DynamicPiiResultCondition {
                        pipeline: "sensitive_document".to_string(),
                        results: vec!["hr".to_string()],
                    },
                },
            ],
            ..DynamicPiiConfig::default()
        }
        .validated()
        .unwrap();
        assert_eq!(
            config.dependency_pipelines(),
            HashSet::from(["injection", "sensitive_document"])
        );
        let chunks = HashMap::from([(
            "sensitive_document".to_string(),
            vec![DynamicPiiSourceChunk {
                class_name: "hr".to_string(),
                range: DynamicPiiTextRange {
                    start_byte: 4,
                    end_byte: 9,
                },
            }],
        )]);
        let resolution = config
            .resolve(
                &HashMap::from([("injection".to_string(), vec!["attack".to_string()])]),
                &chunks,
            )
            .unwrap();

        let groups = &resolution.inference_groups;
        assert_eq!(groups.len(), 2);
        // The whole-text rule joins the base group, which keeps its labels.
        assert_eq!(groups[0].config.labels, ["person"]);
        assert_eq!(groups[0].config.experts, ["A", "K"]);
        assert!(groups[0].config.conditional_experts.is_empty());
        assert_eq!(groups[0].ranges, None);
        // The chunk rule rescores the base labels on its chunks with its experts added.
        assert_eq!(groups[1].config.labels, ["person"]);
        assert_eq!(groups[1].config.experts, ["A", "K", "B"]);
        assert_eq!(
            groups[1].ranges,
            Some(vec![DynamicPiiTextRange {
                start_byte: 4,
                end_byte: 9,
            }])
        );

        assert_eq!(config.loaded_experts(), ["A", "K", "B"]);
    }

    fn experts_config() -> DynamicPiiConfig {
        DynamicPiiConfig {
            labels: vec!["person".into(), "birthday".into()],
            experts: vec!["A".into(), "I".into()],
            conditional_experts: vec![DynamicPiiConditionalExperts {
                experts: vec!["K".into()],
                when: DynamicPiiResultCondition {
                    pipeline: "injection".into(),
                    results: vec!["attack".into()],
                },
            }],
            ..DynamicPiiConfig::default()
        }
        .validated()
        .unwrap()
    }

    #[test]
    fn experts_default_to_none_and_requests_stay_within_the_loaded_ones() {
        assert!(DynamicPiiConfig::default().loaded_experts().is_empty());
        let config = experts_config();
        let request =
            |json: serde_json::Value| config.with_request(serde_json::from_value(json).unwrap());
        // Unset, the request runs the gateway's experts; set, its own within the loaded ones.
        let inherited = request(serde_json::json!({"labels": ["person"]})).unwrap();
        assert_eq!(inherited.experts, ["A", "I"]);
        let narrowed =
            request(serde_json::json!({"labels": ["person"], "experts": ["K"]})).unwrap();
        assert_eq!(narrowed.experts, ["K"]);
        let error =
            request(serde_json::json!({"labels": ["person"], "experts": ["B"]})).unwrap_err();
        assert!(error.contains("not loaded"), "{error}");
        let error = request(
            serde_json::json!({"labels": ["person"], "conditional_experts":
            [{"experts": ["D"], "when": {"pipeline": "routing", "classes": ["legal"]}}]}),
        )
        .unwrap_err();
        assert!(error.contains("not loaded"), "{error}");
    }

    proptest::proptest! {
        /// A caller's ceiling: whatever experts a config, its gates and a request name, a
        /// resolved request runs only experts the scanner loads, and none its gates switch off.
        #[test]
        fn a_request_runs_only_loaded_experts_its_gates_allow(
            configured in proptest::bits::u16::ANY,
            conditional in proptest::bits::u16::ANY,
            gated_off in proptest::bits::u16::ANY,
            requested in proptest::option::of(proptest::bits::u16::ANY),
            requested_conditional in proptest::bits::u16::ANY,
        ) {
            let ids = &*crate::mglinerx::routing::EXPERT_IDS;
            let pick = |mask: u16| -> Vec<String> {
                ids.iter()
                    .take(16)
                    .enumerate()
                    .filter(|(index, _)| mask >> index & 1 == 1)
                    .map(|(_, id)| id.to_string())
                    .collect()
            };
            let rule = |experts: Vec<String>| DynamicPiiConditionalExperts {
                experts,
                when: DynamicPiiResultCondition {
                    pipeline: "injection".into(),
                    results: vec!["attack".into()],
                },
            };
            let config = DynamicPiiConfig {
                labels: vec!["person".into()],
                experts: pick(configured),
                conditional_experts: Some(pick(conditional))
                    .filter(|experts| !experts.is_empty())
                    .map(rule)
                    .into_iter()
                    .collect(),
                ..DynamicPiiConfig::default()
            };
            let off = pick(gated_off);
            let gates = off.iter().fold(crate::cascade::ScanGateMatrix::default(), |gates, id| {
                gates.with_model(crate::mglinerx::routing::expert_gate(id), false)
            });
            let gated = config.without_experts_gated_by(&gates);
            let loaded = gated.loaded_experts();
            proptest::prop_assert!(loaded.iter().all(|expert| !off.contains(expert)));
            let mut request = serde_json::json!({"labels": ["person"]});
            if let Some(mask) = requested {
                request["experts"] = serde_json::json!(pick(mask));
            }
            let extra = pick(requested_conditional);
            if !extra.is_empty() {
                request["conditional_experts"] = serde_json::to_value([rule(extra)]).unwrap();
            }
            if let Ok(resolved) = gated.with_request(serde_json::from_value(request).unwrap()) {
                for expert in resolved.loaded_experts() {
                    proptest::prop_assert!(loaded.contains(&expert), "{expert} is not loaded");
                }
            }
        }
    }

    #[test]
    fn a_gated_off_expert_never_runs_and_its_labels_fall_back_to_the_shared_head() {
        let config = DynamicPiiConfig {
            assignments: Some(Assignments::from([(
                "birthday".to_string(),
                Assignment {
                    expert: "I".into(),
                    tag: "date".into(),
                },
            )])),
            ..experts_config()
        }
        .validated()
        .unwrap();
        let routing = |config: &DynamicPiiConfig| {
            config
                .routing()
                .into_iter()
                .map(|(label, route)| (label, route.map(|route| route.expert)))
                .collect::<Vec<_>>()
        };
        // Assignments replace the match by name: `person` is not listed, so the head scores it.
        assert_eq!(
            routing(&config),
            [
                ("person".to_string(), None),
                ("birthday".to_string(), Some("I".to_string()))
            ]
        );
        let by_name = DynamicPiiConfig {
            assignments: None,
            ..config.clone()
        };
        assert_eq!(
            routing(&by_name)[0],
            ("person".to_string(), Some("A".to_string()))
        );
        let gates = crate::cascade::ScanGateMatrix::default()
            .with_model(crate::mglinerx::routing::expert_gate("I"), false)
            .with_model(crate::mglinerx::routing::expert_gate("K"), false);
        let gated = config.without_experts_gated_by(&gates);
        assert_eq!(gated.loaded_experts(), ["A"]);
        assert!(gated.conditional_experts.is_empty());
        assert_eq!(gated.assignments, Some(Assignments::new()));
        assert_eq!(
            routing(&gated),
            [("person".to_string(), None), ("birthday".to_string(), None)]
        );
    }

    #[test]
    fn conditional_groups_use_only_chunks_with_the_final_matching_class() {
        let config = DynamicPiiConfig {
            labels: vec!["person".to_string()],
            conditional_labels: vec![
                DynamicPiiConditionalLabels {
                    labels: vec!["employee_id".to_string()],
                    when: DynamicPiiResultCondition {
                        pipeline: "sensitive_document".to_string(),
                        results: vec!["hr".to_string()],
                    },
                },
                DynamicPiiConditionalLabels {
                    labels: vec!["medical_condition".to_string()],
                    when: DynamicPiiResultCondition {
                        pipeline: "sensitive_document".to_string(),
                        results: vec!["other".to_string()],
                    },
                },
            ],
            ..DynamicPiiConfig::default()
        }
        .validated()
        .unwrap();
        let source_chunks = HashMap::from([(
            "sensitive_document".to_string(),
            vec![
                DynamicPiiSourceChunk {
                    class_name: "other".to_string(),
                    range: DynamicPiiTextRange {
                        start_byte: 0,
                        end_byte: 10,
                    },
                },
                DynamicPiiSourceChunk {
                    class_name: "hr".to_string(),
                    range: DynamicPiiTextRange {
                        start_byte: 10,
                        end_byte: 20,
                    },
                },
            ],
        )]);

        let resolution = config
            .resolve(
                &HashMap::from([("sensitive_document".to_string(), vec!["other".to_string()])]),
                &source_chunks,
            )
            .unwrap();

        assert_eq!(resolution.activated_conditional_rules, [0, 1]);
        assert_eq!(
            resolution.inference_groups[1].config.labels,
            ["employee_id"]
        );
        assert_eq!(
            resolution.inference_groups[1].ranges,
            Some(vec![DynamicPiiTextRange {
                start_byte: 10,
                end_byte: 20,
            }])
        );
        assert_eq!(
            resolution.inference_groups[2].config.labels,
            ["medical_condition"]
        );
        assert_eq!(
            resolution.inference_groups[2].ranges,
            Some(vec![DynamicPiiTextRange {
                start_byte: 0,
                end_byte: 10,
            }])
        );
    }

    fn span(label: &str, text: &str, score: f64) -> crate::EvidenceSpan {
        crate::EvidenceSpan {
            label: label.to_string(),
            text: text.to_string(),
            score,
            start_byte: 0,
            end_byte: text.len(),
            start_char: 0,
            end_char: text.chars().count(),
        }
    }

    #[test]
    fn a_result_lists_its_groups_routing_and_best_score_per_label() {
        let config = experts_config();
        let resolution = config.resolve(&HashMap::new(), &HashMap::new()).unwrap();
        let text = "Alexandr Stone, born 1 May 1990";
        let mut person = span("person", "Alexandr Stone", 0.91);
        person.end_byte = 14;
        let mut birthday = span("birthday", "1 May 1990", 0.7);
        (birthday.start_byte, birthday.end_byte) = (21, 31);
        let result = super::dynamic_pii_result(
            text,
            &config,
            &resolution.inference_groups,
            &resolution.activated_conditional_rules,
            vec![birthday, person],
            super::DynamicPiiRun {
                model: "mglinerx".into(),
                model_path: "/models/mglinerx".into(),
                duration_ms: 1.0,
                cache_hits: 0,
                windows: 1,
            },
        );
        assert_eq!(result.category, "dynamic-pii");
        assert_eq!(
            (result.class_name.as_str(), result.confidence),
            ("entities", 0.91)
        );
        assert_eq!(result.evidence_spans.len(), 2);
        let labels: Vec<_> = result
            .label_scores
            .iter()
            .map(|score| score.label.as_str())
            .collect();
        assert_eq!(labels, ["birthday", "person"]);
        let groups = &result.layers[0].details["inference_groups"];
        assert_eq!(groups[0]["experts"], serde_json::json!(["A", "I"]));
        assert_eq!(groups[0]["routing"][0]["expert"], "A");
    }
}
