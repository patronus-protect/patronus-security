//! Request-local scan options: chunk overlap, the NTDB operating point,
//! `dynamic-pii` labels and the ceiling an API key sets on its requests
//! ([`ScanCeiling`]). Core's tokenizer chunks with [`ChunkOverlapTokens`];
//! Ark and the model-free distributed coordinator parse and validate the other
//! options with these types.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::cascade::SecurityLevel;
use crate::SecurityCategory;

/// Largest overlap, in tokens, between neighbouring model chunks.
pub const MAX_CHUNK_OVERLAP_TOKENS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// Token overlap between neighbouring model chunks, at most
/// [`MAX_CHUNK_OVERLAP_TOKENS`].
pub struct ChunkOverlapTokens(usize);

impl ChunkOverlapTokens {
    pub const ZERO: Self = Self(0);

    pub fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<i64> for ChunkOverlapTokens {
    type Error = String;

    fn try_from(overlap: i64) -> Result<Self, Self::Error> {
        if !(0..=MAX_CHUNK_OVERLAP_TOKENS as i64).contains(&overlap) {
            return Err(chunk_overlap_error());
        }
        Ok(Self(overlap as usize))
    }
}

impl TryFrom<usize> for ChunkOverlapTokens {
    type Error = String;

    fn try_from(overlap: usize) -> Result<Self, Self::Error> {
        if overlap > MAX_CHUNK_OVERLAP_TOKENS {
            return Err(chunk_overlap_error());
        }
        Ok(Self(overlap))
    }
}

fn chunk_overlap_error() -> String {
    format!("chunk_overlap_tokens must be between 0 and {MAX_CHUNK_OVERLAP_TOKENS}")
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
/// Calibrated NTDB operating point selected from each package manifest.
pub enum NtdbOperatingPoint {
    BestF1,
    #[default]
    BestPromote,
    BestFprInF1,
    BestFnrInF1,
    BestLatencyInF1,
}

impl NtdbOperatingPoint {
    /// Return the manifest key for this operating point.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BestF1 => "best_f1",
            Self::BestPromote => "best_promote",
            Self::BestFprInF1 => "best_fpr_in_f1",
            Self::BestFnrInF1 => "best_fnr_in_f1",
            Self::BestLatencyInF1 => "best_latency_in_f1",
        }
    }
}

/// The error for the removed operating point `ark_api_short_injection_utility`,
/// refused with this migration through the 0.2.x releases; 0.3.0 drops the
/// message at the earliest, and the name becomes an unknown point.
const SHORT_INJECTION_UTILITY_REMOVED: &str = "ntdb_operating_point \
     `ark_api_short_injection_utility` was removed: it switched the promoter plan by the \
     document's chunk count, a second meaning of one point. Use `best_promote` (the default) or \
     `best_f1` (the utility promoter for every document)";

/// The error for the short names `best_fpr` and `best_fnr` of the points
/// `best_fpr_in_f1` and `best_fnr_in_f1` (one name per point). Kept until
/// 0.3.0 at the earliest, like [`SHORT_INJECTION_UTILITY_REMOVED`].
fn renamed_point(short: &str) -> String {
    format!(
        "ntdb_operating_point `{short}` is named `{short}_in_f1`: one name per point; \
         use `{short}_in_f1`"
    )
}

crate::deserialize_from_str!(NtdbOperatingPoint);
crate::serialize_as_str!(NtdbOperatingPoint);

impl std::str::FromStr for NtdbOperatingPoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().replace('-', "_").as_str() {
            "best_f1" => Ok(Self::BestF1),
            "best_promote" => Ok(Self::BestPromote),
            "ark_api_short_injection_utility" => Err(SHORT_INJECTION_UTILITY_REMOVED.to_string()),
            "best_fpr_in_f1" => Ok(Self::BestFprInF1),
            "best_fnr_in_f1" => Ok(Self::BestFnrInF1),
            short @ ("best_fpr" | "best_fnr") => Err(renamed_point(short)),
            "best_latency_in_f1" => Ok(Self::BestLatencyInF1),
            _ => Err(format!("Unknown NTDB operating point: {s}")),
        }
    }
}

/// The error for the removed key `dynamic_pii.execution_gate`.
const EXECUTION_GATE_REMOVED: &str = "dynamic_pii.execution_gate was removed: gate mGLiNERx \
     with a conditional gate on `dynamic-pii` (it runs only when the gate allows it, read after \
     the pipelines the gate reads answered): `if_result_in` becomes `conditional: [{\"level\": \
     \"l3\", \"pipeline\": \"dynamic-pii\", \"when\": {\"result\": {\"pipeline\": P, \
     \"classes\": R}}}]`, `if_no_result` becomes `\"when\": {\"not\": {\"result\": \
     {\"pipeline\": P}}}`; drop `always`. `if_result_in` read P's final answer (L3's once L3 \
     answered); a `result` condition without `level` holds on a match at any level, so an L2 \
     answer in R lets mGLiNERx run even when L3 then answers otherwise; add `\"level\": \"l3\"` to \
     read L3's answer only. Setting `conditional` replaces Ark's default conditional gates (the \
     `cancel_l3` gates of `default_conditional_gates`, listed in the configuration reference): \
     list them next to yours to keep them";

/// The removed keys of a `dynamic_pii` config (the gateway's and a
/// request's), refused with their migration through
/// [`crate::deprecation::map_without_removed_keys`].
pub const DYNAMIC_PII_REMOVED_KEYS: [(&str, &str); 1] =
    [("execution_gate", EXECUTION_GATE_REMOVED)];

/// The type of the removed field `execution_gate`; it holds nothing. The key
/// is refused before the config is read ([`DYNAMIC_PII_REMOVED_KEYS`]).
#[deprecated(
    since = "0.2.0",
    note = "`execution_gate` was removed; the field goes in 0.3.0. Gate `dynamic-pii` with a conditional gate"
)]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemovedExecutionGate;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DynamicPiiResultConditionInput")]
/// Positive source-result condition used by a conditional label rule.
pub struct DynamicPiiResultCondition {
    pub pipeline: String,
    /// The source pipeline's classes that match; the key is `classes`, as in a gate's result
    /// condition, and the deprecated `results` still reads.
    #[serde(rename = "classes")]
    pub results: Vec<String>,
}

/// [`DynamicPiiResultCondition`] as written: `classes` or its deprecated alias `results`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DynamicPiiResultConditionInput {
    pipeline: String,
    classes: Option<Vec<String>>,
    results: Option<Vec<String>>,
}

impl TryFrom<DynamicPiiResultConditionInput> for DynamicPiiResultCondition {
    type Error = String;

    fn try_from(input: DynamicPiiResultConditionInput) -> Result<Self, String> {
        let results = match (input.classes, input.results) {
            (Some(classes), None) => classes,
            (None, Some(results)) => {
                crate::deprecation::warn_deprecated(
                    "conditional_labels[].when.results",
                    "conditional_labels[].when.classes",
                );
                results
            }
            (Some(_), Some(_)) => {
                return Err("set `classes` or its deprecated alias `results`, not both".into())
            }
            (None, None) => return Err("missing field `classes`".into()),
        };
        Ok(Self {
            pipeline: input.pipeline,
            results,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Extra label group activated on chunks with a matching final source result.
pub struct DynamicPiiConditionalLabels {
    pub labels: Vec<String>,
    pub when: DynamicPiiResultCondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Extra mGLiNERx experts activated on chunks with a matching final source result.
pub struct DynamicPiiConditionalExperts {
    pub experts: Vec<String>,
    pub when: DynamicPiiResultCondition,
}

/// Longest label, in bytes, that a request-local configuration may name.
pub const MAX_REQUEST_LABEL_BYTES: usize = 64;

/// Most unique labels (base and conditional) one `dynamic-pii` configuration may name.
const MAX_POSSIBLE_LABELS: usize = 30;

#[allow(deprecated)] // `execution_gate`, removed in 0.3.0
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
/// Request-local labels and thresholds for `dynamic-pii`.
///
/// For one request it replaces the entity fields of the gateway's
/// `DynamicPiiConfig`: `labels`, `label_thresholds`, `conditional_labels`,
/// `experts`, `conditional_experts` and `assignments`, and `threshold` when given. Conditional gates on
/// `dynamic-pii` decide whether it runs. Input limits, chunking and
/// timeouts stay those of the gateway.
pub struct DynamicPiiRequestConfig {
    /// Canonical entity labels of the base mGLiNERx group.
    pub labels: Vec<String>,
    /// Default entity score threshold; the gateway's threshold when absent.
    #[serde(default)]
    pub threshold: Option<f32>,
    /// Optional threshold overrides keyed by entity label.
    #[serde(default)]
    pub label_thresholds: HashMap<String, f32>,
    /// Additional labels activated by final source-pipeline results.
    #[serde(default)]
    pub conditional_labels: Vec<DynamicPiiConditionalLabels>,
    /// The mGLiNERx experts that run ([`crate::mglinerx::EXPERT_IDS`]). A gateway loads these
    /// and those `conditional_experts` add, and no other: unset or empty, only the shared span
    /// head runs. A request's list replaces the gateway's and must lie within what the gateway
    /// loaded. A label is scored by the running expert that has a BIO tag of its name (or the
    /// one `assignments` names), else by the shared span head alone.
    #[serde(default)]
    pub experts: Option<Vec<String>>,
    /// Additional experts activated by final source-pipeline results, as `conditional_labels`
    /// adds labels.
    #[serde(default)]
    pub conditional_experts: Vec<DynamicPiiConditionalExperts>,
    /// The expert and BIO tag of a requested label, keyed by label; set, it replaces the
    /// match of labels to tags by name, and labels it does not list use the shared head alone.
    #[serde(default)]
    pub assignments: Option<crate::mglinerx::routing::Assignments>,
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
impl<'de> Deserialize<'de> for DynamicPiiRequestConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let keys =
            crate::deprecation::map_without_removed_keys(deserializer, &DYNAMIC_PII_REMOVED_KEYS)?;
        DynamicPiiRequestConfig::deserialize(serde_json::Value::Object(keys))
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for DynamicPiiRequestConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        DynamicPiiRequestConfig::serialize(self, serializer)
    }
}

impl DynamicPiiRequestConfig {
    /// Normalize and validate the entity fields: labels, thresholds and
    /// conditional label rules. The gateway's
    /// `DynamicPiiConfig` validates its entity fields with this as well.
    pub fn validated(mut self) -> Result<Self, String> {
        normalize_labels(&mut self.labels, "labels")?;
        for (index, rule) in self.conditional_labels.iter_mut().enumerate() {
            normalize_labels(
                &mut rule.labels,
                &format!("conditional_labels[{index}].labels"),
            )?;
            normalize_pipeline(
                &mut rule.when.pipeline,
                &format!("conditional_labels[{index}].when.pipeline"),
            )?;
            normalize_classes(
                &mut rule.when.results,
                &format!("conditional_labels[{index}].when.classes"),
            )?;
        }
        if let Some(experts) = &mut self.experts {
            normalize_experts(experts, "experts", true)?;
        }
        for (index, rule) in self.conditional_experts.iter_mut().enumerate() {
            normalize_experts(
                &mut rule.experts,
                &format!("conditional_experts[{index}].experts"),
                false,
            )?;
            normalize_pipeline(
                &mut rule.when.pipeline,
                &format!("conditional_experts[{index}].when.pipeline"),
            )?;
            normalize_classes(
                &mut rule.when.results,
                &format!("conditional_experts[{index}].when.classes"),
            )?;
        }
        let possible_labels = self.possible_labels();
        if let Some(assignments) = &self.assignments {
            let mut tags = HashSet::new();
            for (label, assignment) in assignments {
                if !possible_labels.contains(label) {
                    return Err(format!(
                        "dynamic-pii assignments name {label:?}, which is not a configured label"
                    ));
                }
                crate::mglinerx::routing::PINNED
                    .check_assignment(label, assignment)
                    .map_err(|error| format!("dynamic-pii {error}"))?;
                if !tags.insert(assignment) {
                    return Err(format!(
                        "dynamic-pii assignments give BIO tag {:?} of expert {:?} to two labels",
                        assignment.tag, assignment.expert
                    ));
                }
                if self.experts.is_some() && !self.possible_experts().contains(&assignment.expert) {
                    return Err(format!(
                        "dynamic-pii assignment of {label:?} names expert {:?}, which neither \
                         `experts` nor `conditional_experts` runs",
                        assignment.expert
                    ));
                }
            }
        }
        if possible_labels.is_empty() {
            return Err("dynamic-pii must configure at least one possible label".to_string());
        }
        if possible_labels.len() > MAX_POSSIBLE_LABELS {
            return Err(format!(
                "dynamic-pii supports at most {MAX_POSSIBLE_LABELS} possible unique labels, got {}",
                possible_labels.len()
            ));
        }
        let mut inference_labels = HashMap::new();
        for label in &possible_labels {
            let inference_label = gliner_inference_label(label);
            if let Some(existing) = inference_labels.insert(inference_label.clone(), label) {
                return Err(format!(
                    "dynamic-pii labels {existing:?} and {label:?} both map to mGLiNERx label {inference_label:?}"
                ));
            }
        }
        if let Some(threshold) = self.threshold {
            validate_threshold("threshold", threshold)?;
        }
        for (label, threshold) in &self.label_thresholds {
            if !possible_labels.contains(label) {
                return Err(format!(
                    "dynamic-pii threshold override references unknown label {label:?}"
                ));
            }
            validate_threshold(&format!("label_thresholds.{label}"), *threshold)?;
        }
        Ok(self)
    }

    /// [`Self::validated`] plus the request-only limit of
    /// [`MAX_REQUEST_LABEL_BYTES`] per label.
    pub fn validated_request(self) -> Result<Self, String> {
        let config = self.validated()?;
        if let Some(label) = config
            .possible_labels()
            .into_iter()
            .find(|label| label.len() > MAX_REQUEST_LABEL_BYTES)
        {
            return Err(format!(
                "dynamic-pii label {label:?} is longer than {MAX_REQUEST_LABEL_BYTES} bytes"
            ));
        }
        Ok(config)
    }

    /// Unique base and conditional experts in first-seen order: the experts a gateway loads.
    pub fn possible_experts(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.experts
            .iter()
            .flatten()
            .chain(
                self.conditional_experts
                    .iter()
                    .flat_map(|rule| &rule.experts),
            )
            .filter(|expert| seen.insert(expert.as_str()))
            .cloned()
            .collect()
    }

    /// Unique base and conditional labels in first-seen order.
    fn possible_labels(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.labels
            .iter()
            .chain(self.conditional_labels.iter().flat_map(|rule| &rule.labels))
            .filter(|label| seen.insert(label.as_str()))
            .cloned()
            .collect()
    }
}

/// mGLiNERx, like every GLiNER model, receives a canonical label with underscores as spaces.
pub fn gliner_inference_label(label: &str) -> String {
    label.replace('_', " ")
}

fn normalize_pipeline(pipeline: &mut String, name: &str) -> Result<(), String> {
    let category = pipeline.trim().parse::<SecurityCategory>()?;
    if category == SecurityCategory::DynamicPii {
        return Err(format!("dynamic-pii {name} must not reference dynamic-pii"));
    }
    *pipeline = category.as_str().to_string();
    Ok(())
}

fn normalize_labels(labels: &mut Vec<String>, name: &str) -> Result<(), String> {
    for label in labels.iter_mut() {
        *label = label.trim().to_string();
    }
    if labels.iter().any(String::is_empty) {
        return Err(format!("dynamic-pii {name} must not contain empty values"));
    }
    let mut seen = HashSet::new();
    labels.retain(|label| seen.insert(label.clone()));
    Ok(())
}

/// Trim, check and deduplicate expert ids; `allow_empty` permits a list that runs no expert.
fn normalize_experts(
    experts: &mut Vec<String>,
    name: &str,
    allow_empty: bool,
) -> Result<(), String> {
    for expert in experts.iter_mut() {
        *expert = expert.trim().to_string();
    }
    if !allow_empty && experts.is_empty() {
        return Err(format!("dynamic-pii {name} must name at least one expert"));
    }
    if let Some(unknown) = experts
        .iter()
        .find(|expert| !crate::mglinerx::EXPERT_IDS.contains(&expert.as_str()))
    {
        return Err(format!(
            "dynamic-pii {name} names unknown expert {unknown:?}; the experts are {:?}",
            crate::mglinerx::EXPERT_IDS
        ));
    }
    let mut seen = HashSet::new();
    experts.retain(|expert| seen.insert(expert.clone()));
    Ok(())
}

fn normalize_classes(classes: &mut Vec<String>, name: &str) -> Result<(), String> {
    for class in classes.iter_mut() {
        *class = class.trim().to_string();
    }
    if classes.is_empty() || classes.iter().any(String::is_empty) {
        return Err(format!("dynamic-pii {name} must contain non-empty values"));
    }
    let mut seen = HashSet::new();
    classes.retain(|class| seen.insert(class.clone()));
    Ok(())
}

fn validate_threshold(name: &str, threshold: f32) -> Result<(), String> {
    if threshold.is_finite() && (0.0..=1.0).contains(&threshold) {
        Ok(())
    } else {
        Err(format!("dynamic-pii {name} must be between 0 and 1"))
    }
}

/// A ceiling of categories whose L3 may run: the gateway's `l3_categories`,
/// an API key's and a request's. Unset allows every category; a ceiling only lowers
/// another ([`Self::limit`]). Cloning shares the list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L3Categories(Option<Arc<[SecurityCategory]>>);

impl L3Categories {
    /// The categories under this ceiling; `None` allows every category.
    pub fn categories(&self) -> Option<&[SecurityCategory]> {
        self.0.as_deref()
    }

    /// Whether `category`'s L3 may run under this ceiling.
    pub fn allows(&self, category: SecurityCategory) -> bool {
        self.0
            .as_ref()
            .is_none_or(|categories| categories.contains(&category))
    }

    /// Lower this ceiling to `other`: the categories both allow, never one
    /// more. Sharing `other`'s list when it lies within this one, so a
    /// request under a key that stays within the gateway's ceiling copies
    /// nothing.
    pub fn limit(&mut self, other: &Self) {
        let Some(lower) = &other.0 else {
            return;
        };
        self.0 = Some(match self.0.take() {
            Some(kept) if !lower.iter().all(|category| kept.contains(category)) => kept
                .iter()
                .filter(|category| lower.contains(category))
                .copied()
                .collect(),
            _ => Arc::clone(lower),
        });
    }
}

impl From<Option<Vec<SecurityCategory>>> for L3Categories {
    fn from(categories: Option<Vec<SecurityCategory>>) -> Self {
        Self(categories.map(Into::into))
    }
}

/// Ceilings a service sets on its requests from outside them (an API key's):
/// the deepest layer and the categories whose L3 may run. Each only lowers
/// the gateway's, as a request's own `max_level` does. Build it once per key;
/// cloning shares the category list.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScanCeiling {
    /// The deepest layer; `None`: no ceiling.
    pub max_level: Option<SecurityLevel>,
    /// The categories whose L3 may run.
    pub l3_categories: L3Categories,
}

/// Refuse an `l3_categories` list (a gateway's or an API key's, on Ark or
/// the coordinator) with a
/// category outside `allowed` (named `allowed_name` in the error) or one
/// listed twice.
pub fn check_l3_categories(
    l3_categories: &[SecurityCategory],
    allowed: &[SecurityCategory],
    allowed_name: &str,
) -> Result<(), String> {
    for (index, category) in l3_categories.iter().enumerate() {
        if !allowed.contains(category) {
            return Err(format!("'{}' is outside {allowed_name}", category.as_str()));
        }
        if l3_categories[..index].contains(category) {
            return Err(format!("'{}' is listed twice", category.as_str()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One name, one meaning: the point that switched the promoter plan
    /// by the document's chunk count is refused with its migration.
    #[test]
    fn the_removed_short_injection_point_is_refused_with_its_migration() {
        let error = "ark_api_short_injection_utility"
            .parse::<NtdbOperatingPoint>()
            .unwrap_err();
        assert!(
            error.contains("best_promote") && error.contains("best_f1"),
            "{error}"
        );
        let error = serde_json::from_value::<NtdbOperatingPoint>(serde_json::json!(
            "ark-api-short-injection-utility"
        ))
        .unwrap_err()
        .to_string();
        assert!(error.contains("was removed"), "{error}");
    }

    /// Regression: the bundled thresholds named the points `best_fpr_in_f1`
    /// and `best_fnr_in_f1` `best_fpr` and `best_fnr`. One name per point;
    /// the short names are refused with their migration.
    #[test]
    fn the_short_point_names_are_refused_with_their_migration() {
        for (short, point) in [
            ("best_fpr", NtdbOperatingPoint::BestFprInF1),
            ("best_fnr", NtdbOperatingPoint::BestFnrInF1),
        ] {
            let error = short.parse::<NtdbOperatingPoint>().unwrap_err();
            assert!(error.contains(point.as_str()), "{error}");
            assert_eq!(point.as_str().parse::<NtdbOperatingPoint>(), Ok(point));
        }
    }

    /// A result condition names the classes `classes`, as a gate's does; the deprecated
    /// `results` still reads, and the config writes `classes`.
    #[test]
    fn result_conditions_read_classes_and_the_deprecated_results() {
        let config = |when: serde_json::Value| {
            serde_json::from_value::<DynamicPiiRequestConfig>(serde_json::json!({
                "labels": ["person"],
                "conditional_labels": [{"labels": ["city"], "when": when}],
            }))
            .map_err(|error| error.to_string())
        };
        for when in [
            serde_json::json!({"pipeline": "routing", "classes": ["hr"]}),
            serde_json::json!({"pipeline": "routing", "results": ["hr"]}),
        ] {
            let parsed = config(when).unwrap();
            assert_eq!(parsed.conditional_labels[0].when.results, ["hr"]);
            assert_eq!(
                serde_json::to_value(&parsed.conditional_labels[0].when).unwrap(),
                serde_json::json!({"pipeline": "routing", "classes": ["hr"]})
            );
        }
        let both = config(
            serde_json::json!({"pipeline": "routing", "classes": ["hr"], "results": ["hr"]}),
        );
        assert!(both.unwrap_err().contains("not both"));
        let neither = config(serde_json::json!({"pipeline": "routing"}));
        assert!(neither.unwrap_err().contains("missing field `classes`"));
        let unknown =
            config(serde_json::json!({"pipeline": "routing", "classes": ["hr"], "class": 1}));
        assert!(unknown.unwrap_err().contains("unknown field `class`"));
    }

    #[test]
    fn the_removed_execution_gate_is_refused_with_its_migration() {
        for gate in [
            serde_json::json!({"type": "always"}),
            serde_json::json!({"type": "if_result_in", "pipeline": "injection", "results": ["attack"]}),
            serde_json::json!({"type": "if_no_result", "pipeline": "dlp"}),
        ] {
            let error = serde_json::from_value::<DynamicPiiRequestConfig>(
                serde_json::json!({"labels": ["person"], "execution_gate": gate}),
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("dynamic_pii.execution_gate was removed")
                    && error.contains("\"pipeline\": \"dynamic-pii\""),
                "{error}"
            );
        }
        let config: DynamicPiiRequestConfig =
            serde_json::from_value(serde_json::json!({"labels": ["person"]})).unwrap();
        assert_eq!(
            serde_json::to_value(&config).unwrap(),
            serde_json::json!({"labels": ["person"], "threshold": null,
                "label_thresholds": {}, "conditional_labels": [], "experts": null,
                "conditional_experts": [], "assignments": null})
        );
    }

    fn experts_config(json: serde_json::Value) -> Result<DynamicPiiRequestConfig, String> {
        serde_json::from_value::<DynamicPiiRequestConfig>(json)
            .map_err(|error| error.to_string())?
            .validated()
    }

    #[test]
    fn experts_default_to_none_and_are_named_from_the_inventory() {
        let none = experts_config(serde_json::json!({"labels": ["person"]})).unwrap();
        assert_eq!(none.experts, None);
        assert!(none.possible_experts().is_empty());
        let some = experts_config(serde_json::json!({
            "labels": ["person"], "experts": [" K", "A", "K"]}))
        .unwrap();
        assert_eq!(some.experts, Some(vec!["K".to_string(), "A".to_string()]));
        let none =
            experts_config(serde_json::json!({"labels": ["person"], "experts": []})).unwrap();
        assert_eq!(none.experts, Some(Vec::new()));
        let error = experts_config(serde_json::json!({"labels": ["person"], "experts": ["J"]}))
            .unwrap_err();
        assert!(error.contains("unknown expert \"J\""), "{error}");
    }

    #[test]
    fn conditional_experts_add_experts_on_a_source_result() {
        let rule = serde_json::json!([{"experts": ["B"],
            "when": {"pipeline": "routing", "classes": [" medical "]}}]);
        let config = experts_config(serde_json::json!({
            "labels": ["disease"], "experts": ["A"], "conditional_experts": rule}))
        .unwrap();
        assert_eq!(config.conditional_experts[0].experts, ["B"]);
        assert_eq!(config.conditional_experts[0].when.results, ["medical"]);
        assert_eq!(config.possible_experts(), ["A", "B"]);
        let without_base = experts_config(serde_json::json!({
            "labels": ["disease"], "conditional_experts": rule}))
        .unwrap();
        assert_eq!(without_base.possible_experts(), ["B"]);
        let error = experts_config(serde_json::json!({
            "labels": ["disease"], "experts": [], "conditional_experts": [{"experts": [],
                "when": {"pipeline": "routing", "classes": ["medical"]}}]}))
        .unwrap_err();
        assert!(error.contains("at least one expert"), "{error}");
        let error = experts_config(serde_json::json!({
            "labels": ["disease"], "experts": [], "conditional_experts": [{"experts": ["B"],
                "when": {"pipeline": "dynamic-pii", "classes": ["x"]}}]}))
        .unwrap_err();
        assert!(error.contains("must not reference dynamic-pii"), "{error}");
    }

    #[test]
    fn assignments_name_a_configured_label_and_a_tag_of_a_running_expert() {
        let config = |assignments: serde_json::Value| {
            experts_config(serde_json::json!({
                "labels": ["birthday", "court"], "experts": ["I"],
                "conditional_experts": [{"experts": ["D"],
                    "when": {"pipeline": "routing", "classes": ["legal"]}}],
                "assignments": assignments}))
        };
        let ok = config(serde_json::json!({
            "birthday": {"expert": "I", "tag": "date"},
            "court": {"expert": "D", "tag": "Gericht"}}))
        .unwrap();
        assert_eq!(ok.assignments.unwrap()["birthday"].tag, "date");
        for (assignments, error) in [
            (
                serde_json::json!({"city": {"expert": "I", "tag": "date"}}),
                "not a configured label",
            ),
            (
                serde_json::json!({"birthday": {"expert": "Z", "tag": "date"}}),
                "unknown",
            ),
            (
                serde_json::json!({"birthday": {"expert": "I", "tag": "Gericht"}}),
                "no BIO tag",
            ),
            (
                serde_json::json!({"birthday": {"expert": "A", "tag": "person"}}),
                "neither",
            ),
            (
                serde_json::json!({"birthday": {"expert": "I", "tag": "date"},
                    "court": {"expert": "I", "tag": "date"}}),
                "two labels",
            ),
            (
                serde_json::json!({"birthday": {"expert": "I"}}),
                "missing field `tag`",
            ),
        ] {
            let found = config(assignments).unwrap_err();
            assert!(found.contains(error), "{found}");
        }
        // A request without `experts` takes the gateway's: its assignments are checked there.
        assert!(experts_config(serde_json::json!({
            "labels": ["birthday"], "assignments": {"birthday": {"expert": "I", "tag": "date"}}}))
        .is_ok());
    }
}
