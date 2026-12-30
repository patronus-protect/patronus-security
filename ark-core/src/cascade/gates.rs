//! Layer gates: the maximum level, the per-level switches, conditional
//! pipeline gates and the L3 scheduling policy, plus their evaluation.
//!
//! The schema is model-agnostic. Hosts that run their own L2/L3 models keep
//! their model tables (priorities, timeouts, costs) on their side; empty maps
//! here mean "use the host default".
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::detectors::facts_common::thresholds::L1Thresholds;
use crate::detectors::orca::TextKind;
use crate::native::ScoreMode;
use crate::SecurityCategory;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Maximum scanner depth to run.
pub enum SecurityLevel {
    /// Native rule-based checks only.
    L1 = 1,
    /// Native checks plus L2 model-backed classifiers when assets are available.
    L2 = 2,
    /// Native, L2, and L3 model-backed classifiers when assets are available.
    L3 = 3,
}

impl SecurityLevel {
    /// Return the canonical uppercase level string.
    pub fn as_str(self) -> &'static str {
        match self {
            SecurityLevel::L1 => "L1",
            SecurityLevel::L2 => "L2",
            SecurityLevel::L3 => "L3",
        }
    }
}

// Serialized as the canonical name; read from every name [`str::parse`]
// accepts (`L1`, `l1`, `1`, ...).
crate::serialize_as_str!(SecurityLevel);
crate::deserialize_from_str!(SecurityLevel);

impl std::str::FromStr for SecurityLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "1" | "l1" => Ok(SecurityLevel::L1),
            "2" | "l2" => Ok(SecurityLevel::L2),
            "3" | "l3" => Ok(SecurityLevel::L3),
            _ => Err(format!("Unknown security level: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(remote = "Self", default, deny_unknown_fields)]
/// Caller-controlled execution gates for one scanner execution profile.
///
/// Unspecified rules use the shared credentials/secrets-only DLP default;
/// other execution gates default to enabled. Diagnostic `explain` and the
/// scored PII and DLP modes are opt-in. The maximum level is still enforced by
/// [`LayerExecution`], so a gate can only further restrict the configured scanner.
///
/// Deserializes from the one gate schema of every host (Python
/// `execution_gates`, Ark API `gates`): the native keys `rules`, `models`,
/// `pii_mode`, `dlp_mode`, the attack-class `<category>_mode` keys and
/// `explain`, the level switches `l1`, `l2` and
/// `l3`, `conditional`, the L3 worker policy `l3_policy` and the
/// `cascade` settings (per-module L1 cuts and L1 models). Unknown keys and
/// out-of-range values are refused.
pub struct ScanGateMatrix {
    /// Per-rule overrides keyed by stable public rule id.
    pub rules: HashMap<String, bool>,
    /// Per-model or per-native-scanner overrides keyed by result model names
    /// such as `native:mcp_runtime_risk`.
    pub models: HashMap<String, bool>,
    /// Native PII output mode.
    pub pii_mode: ScoreMode,
    /// Native DLP output mode.
    pub dlp_mode: ScoreMode,
    /// Output modes of the attack classes. `strict` keeps each producer's own
    /// acceptance; `balanced`/`recall` also drop evidence scoring below
    /// [`ScoreMode::min_score`].
    pub injection_mode: ScoreMode,
    pub jailbreak_mode: ScoreMode,
    pub prompt_extraction_mode: ScoreMode,
    pub tool_poisoning_mode: ScoreMode,
    pub agent_config_tampering_mode: ScoreMode,
    pub memory_poisoning_mode: ScoreMode,
    pub exfiltration_mode: ScoreMode,
    pub unsafe_action_mode: ScoreMode,
    pub resource_exhaustion_mode: ScoreMode,
    pub harmful_content_mode: ScoreMode,
    pub toxic_language_mode: ScoreMode,
    /// Least repetition count (`500000 times`, `2 million words`) that makes
    /// an output request a `resource_exhaustion` finding; unset means
    /// [`DEFAULT_RESOURCE_EXHAUSTION_COUNT_THRESHOLD`](crate::native::DEFAULT_RESOURCE_EXHAUSTION_COUNT_THRESHOLD).
    pub resource_exhaustion_count_threshold: Option<NonZeroU64>,
    /// Least score of an accepted Threat points rule; unset means
    /// [`DEFAULT_POINTS_ACCEPTANCE`](crate::detectors::threat::DEFAULT_POINTS_ACCEPTANCE) (0.5).
    #[serde(deserialize_with = "crate::native::policy::probability")]
    pub threat_points_acceptance: Option<f64>,
    /// Include bounded diagnostic anchor metadata. Disabled by default.
    pub explain: bool,
    /// Optional L1 override. `None` means enabled.
    pub l1: Option<bool>,
    /// Optional L2 override. `None` means enabled.
    pub l2: Option<bool>,
    /// Optional L3 override. `None` means enabled.
    pub l3: Option<bool>,
    /// Request-context and prior-result conditions applied before L2 or L3.
    #[serde(deserialize_with = "conditional_gates")]
    pub conditional: Vec<ConditionalPipelineGate>,
    /// Ark's L3 worker scheduling policy; each serialized key overrides its
    /// default. Core runs no L3 worker: it accepts the key and ignores it.
    #[serde(deserialize_with = "l3_policy")]
    pub l3_policy: L3SchedulerPolicy,
    /// The cascade's settings: its `modules` set the per-module L1 cuts and
    /// L1 models, `long_text` how they read long texts. The cascade always
    /// runs: a module L1 decides (or no later layer can run for) skips L2
    /// and L3, and results carry `decided_by`. Unset, `{}` and `null` are its
    /// defaults (the scorers' shipped cuts, no L1 model). The levels that run
    /// are the keys above.
    #[serde(deserialize_with = "cascade")]
    pub cascade: super::Cascade,
}

#[derive(Debug, Clone, Serialize)]
/// Priority and timeout policy for centrally scheduled L3 work. Serializes
/// as the `l3_policy` keys it is read from.
///
/// `priority`, `ttl_ms` and `estimated_cost_ms` start empty: a host resolves
/// a pipeline missing from them against its own model table.
pub struct L3SchedulerPolicy {
    /// Ordered category/model priority list. Earlier entries run first.
    /// Empty means the host's default order.
    pub priority: Vec<String>,
    /// Per category/model timeout before an unstarted L3 job degrades.
    pub ttl_ms: HashMap<String, u64>,
    /// Initial execution-cost estimate per category/model. The worker replaces
    /// this gradually with observed wall time while it is running.
    pub estimated_cost_ms: HashMap<String, u64>,
    /// Compute-time credit granted during one fair-scheduling round.
    pub fairness_quantum_ms: u64,
    /// Maximum queue wait before the oldest job bypasses priority and cost.
    pub max_wait_ms: u64,
    /// The default early-exit scope of every pipeline: `class_stable` means
    /// [`L3PipelineEarlyExit::HeadStable`], `disabled` means
    /// [`L3PipelineEarlyExit::Disabled`]. A pipeline's own
    /// [`L3PipelinePolicy::early_exit`] overrides it.
    pub early_exit: L3EarlyExitMode,
    /// Whether L3 should emit non-authoritative progress/provisional events.
    pub progress: L3ProgressMode,
    /// Logical chunk ordering strategy. This does not enable tensor batching.
    pub clustering: L3ClusteringStrategy,
    /// Number of high-priority members inferred per similarity cluster for
    /// representative scheduling. Values below 1 are treated as 1.
    pub representatives_per_cluster: usize,
    /// Number of least-similar verification members inferred per cluster for
    /// verify-representative scheduling. Values below 1 are treated as 1.
    pub verify_representatives_per_cluster: usize,
    /// Minimum request-local similarity required to place two chunks in the
    /// same representative cluster.
    pub min_cluster_similarity: f64,
    /// Maximum number of chunks assigned to one representative cluster.
    pub max_cluster_size: usize,
    /// Optional execution-policy overrides keyed by pipeline category or model.
    /// Model keys take precedence over category keys.
    pub pipelines: HashMap<String, L3PipelinePolicy>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
/// Optional per-pipeline overrides for L3 chunk execution.
pub struct L3PipelinePolicy {
    /// Chunk execution strategy. `None` inherits the request-wide default.
    #[serde(default)]
    pub clustering: Option<L3ClusteringStrategy>,
    /// Representatives inferred from the high-priority side of each cluster.
    #[serde(default)]
    pub representatives_per_cluster: Option<usize>,
    /// Least-similar members used to verify a representative cluster.
    #[serde(default)]
    pub verify_representatives_per_cluster: Option<usize>,
    /// Minimum request-local similarity required for cluster membership.
    #[serde(default)]
    pub min_cluster_similarity: Option<f64>,
    /// Maximum number of members allowed in one cluster.
    #[serde(default)]
    pub max_cluster_size: Option<usize>,
    /// Chunk-output aggregation. `None` keeps the pipeline's built-in rule.
    #[serde(default)]
    pub aggregation: Option<L3AggregationStrategy>,
    /// Early-exit scope of this pipeline. `None` inherits the request-wide
    /// [`L3SchedulerPolicy::early_exit`]; a value here wins over it, so
    /// `head_stable` stops this pipeline early even when the request-wide one
    /// is `disabled`.
    #[serde(default)]
    pub early_exit: Option<L3PipelineEarlyExit>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
/// Configurable aggregation for one L3 pipeline.
pub enum L3AggregationStrategy {
    AnyPositiveOrHighest {
        positive_class: String,
        threshold: f64,
    },
    HighestRiskAboveThresholdOrConfidence {
        threshold: f64,
    },
    MajorityVoteOrHighest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
/// Whether a stable per-pipeline L3 decision stops that pipeline's remaining
/// chunks. Stopping the request's other L3 work is a conditional gate with
/// [`GateAction::CancelL3`].
pub enum L3PipelineEarlyExit {
    Disabled,
    HeadStable,
}

/// The error for the removed value `early_exit: request_wide_positive`,
/// refused with this migration through the 0.2.x releases (0.3.0 drops it at
/// the earliest, and the value becomes unknown).
const REQUEST_WIDE_POSITIVE_REMOVED: &str = "early_exit `request_wide_positive` was removed: a \
     request-wide stop is a conditional gate with `action: cancel_l3` (Ark's default gate \
     cancels the request's L3 work on an L3 `injection` or `unsafe_action` attack at >= 0.93); \
     use `head_stable` here";

/// Deserializes `disabled` and `head_stable`; refuses the removed
/// `request_wide_positive` with its migration.
impl<'de> Deserialize<'de> for L3PipelineEarlyExit {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "disabled" => Ok(Self::Disabled),
            "head_stable" => Ok(Self::HeadStable),
            "request_wide_positive" => Err(serde::de::Error::custom(REQUEST_WIDE_POSITIVE_REMOVED)),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["disabled", "head_stable"],
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
/// Fully resolved execution settings for one pipeline and request.
pub struct EffectiveL3PipelinePolicy {
    pub clustering: L3ClusteringStrategy,
    pub representatives_per_cluster: usize,
    pub verify_representatives_per_cluster: usize,
    pub min_cluster_similarity: f64,
    pub max_cluster_size: usize,
    pub aggregation: Option<L3AggregationStrategy>,
    pub early_exit: L3PipelineEarlyExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L3EarlyExitMode {
    Disabled,
    ClassStable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L3ProgressMode {
    Disabled,
    Progress,
    Provisional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L3ClusteringStrategy {
    Disabled,
    RankOnly,
    Representative,
    VerifyRepresentative,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One conditional pipeline gate.
pub struct ConditionalPipelineGate {
    /// Phase controlled by this gate. At L1 a gate controls a category's L1
    /// model, never its rules: a normal gate lets the model run only while
    /// `when` holds, a [`GateAction::Profile`] gate sets the model's cuts
    /// ([`LayerExecution::l1_route`]).
    pub level: SecurityLevel,
    /// Optional category/model selector. `None` applies to every pipeline at the level.
    #[serde(default)]
    pub pipeline: Option<String>,
    /// Condition that enables a normal gate, activates an `l3_policy`
    /// override or cancels L3 work (`action: cancel_l3`).
    pub when: GateExpression,
    /// What the gate does; default [`GateAction::Allow`].
    #[serde(default, skip_serializing_if = "GateAction::is_allow")]
    pub action: GateAction,
    /// Optional L3 execution-policy override applied when `when` matches.
    /// Policy gates do not suppress the pipeline when the condition is false.
    #[serde(default)]
    pub l3_policy: Option<L3PipelinePolicy>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// What a conditional gate does when its `when` holds.
pub enum GateAction {
    /// The gated pipeline's work at the gate's level (its L1 model, L2 or
    /// L3) runs only while `when` holds (with `l3_policy`: the override
    /// applies while `when` holds, and the work always runs).
    #[default]
    Allow,
    /// While `when` holds, the gated category's L1 model runs at this
    /// profile's cuts (`{"profile": {...}}`). Level `l1` with a pipeline
    /// only; it never stops the model.
    Profile(L1Profile),
    /// Once `when` holds, the request's L3 work of the gated pipeline (every
    /// pipeline when unset) that has not answered yet is cancelled: the last
    /// layer that ran decides. Core evaluates the gate
    /// ([`l3_cancelled`]); the host cancels its jobs (Core's scanner skips
    /// the remaining L3 work of the scan). Level `l3` only.
    CancelL3,
}

impl GateAction {
    fn is_allow(&self) -> bool {
        *self == Self::Allow
    }
}

/// The cuts an L1 [`GateAction::Profile`] sets for its category's L1 model,
/// on the model's decision-score (logit) scale, as
/// `cascade.modules.<category>.l1_model` names them. An unset cut keeps the
/// cut in effect for the text (the model's own, the configured one, or the
/// text language's). A score above the detect cut is detected even where it
/// is not above the clear cut. `module` names one of the model's modules
/// (`l1_model.modules`, for the text kind the gate's `when` requires): the
/// model then scores with the module's table at the module's cuts, and the
/// profile's cuts apply over those.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L1Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect_threshold: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_threshold: Option<f64>,
    /// The module the model scores with; shared, so a route copies no text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<Arc<str>>,
}

impl L1Profile {
    /// The profile that sets no cut and no module.
    pub const NONE: Self = Self {
        detect_threshold: None,
        clear_threshold: None,
        module: None,
    };

    /// Whether the profile sets no cut and no module.
    pub fn is_none(&self) -> bool {
        *self == Self::NONE
    }

    /// `cuts` with the cuts this profile sets.
    pub fn apply(&self, cuts: L1Thresholds) -> L1Thresholds {
        L1Thresholds {
            detect_threshold: self.detect_threshold.unwrap_or(cuts.detect_threshold),
            clear_threshold: self.clear_threshold.or(cuts.clear_threshold),
        }
    }

    /// This profile with the cuts and the module `later` sets over it.
    fn merge(&mut self, later: &Self) {
        self.detect_threshold = later.detect_threshold.or(self.detect_threshold);
        self.clear_threshold = later.clear_threshold.or(self.clear_threshold);
        if later.module.is_some() {
            self.module.clone_from(&later.module);
        }
    }

    /// Refuse a profile that sets no cut and no module, an empty module
    /// name, a cut that is not finite and a clear cut above the detect cut.
    fn validate(&self) -> Result<(), String> {
        if self.is_none() {
            return Err("conditional profile sets no cut and no module".to_string());
        }
        if self
            .module
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err("conditional profile module must not be empty".to_string());
        }
        if [self.detect_threshold, self.clear_threshold]
            .into_iter()
            .flatten()
            .any(|cut| !cut.is_finite())
        {
            return Err("conditional profile cuts must be finite".to_string());
        }
        if let (Some(detect), Some(clear)) = (self.detect_threshold, self.clear_threshold) {
            if clear > detect {
                return Err(
                    "conditional profile clear_threshold must not exceed detect_threshold"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

/// How one category's L1 model runs in one scan ([`LayerExecution::l1_route`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct L1Route {
    /// Whether the L1 model runs: not when the `models` gate
    /// `l1_model:<category>` is off or a normal L1 gate's `when` fails.
    pub l1_model: bool,
    /// The cuts and the module of the matching L1 profile gates, the later
    /// ones over the earlier ones; no module where the `models` gate
    /// `l1_module:<category>` is off.
    #[serde(default, skip_serializing_if = "L1Profile::is_none")]
    pub profile: L1Profile,
}

impl L1Route {
    /// The route without L1 gates: the model runs at its cuts.
    pub const DEFAULT: Self = Self {
        l1_model: true,
        profile: L1Profile::NONE,
    };

    /// Whether this is [`Self::DEFAULT`].
    pub fn is_default(&self) -> bool {
        *self == Self::DEFAULT
    }
}

impl Default for L1Route {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The `models` gate key prefix of a category's L1 model:
/// `l1_model:<category>` (for example `l1_model:injection`).
pub const L1_MODEL_GATE: &str = "l1_model:";

/// The `models` gate key prefix of a category's L1 modules:
/// `l1_module:<category>` off keeps the category's L1 model on its own table.
pub const L1_MODULE_GATE: &str = "l1_module:";

/// The pipeline of the scan's text kind in the gate results
/// ([`text_kind_result`]), which `text_kind` conditions read.
pub const TEXT_KIND_PIPELINE: &str = "text_kind";

/// The gate result of a text of `kind` (at L1, with `confidence`, the
/// probability of the label it comes from).
pub fn text_kind_result(kind: TextKind, confidence: f64) -> GateResult {
    GateResult {
        pipeline: TEXT_KIND_PIPELINE.to_string(),
        class_name: kind.as_str().to_string(),
        confidence,
        level: SecurityLevel::L1,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Recursive expression over enqueue metadata and completed results.
pub enum GateExpression {
    All(Vec<GateExpression>),
    Any(Vec<GateExpression>),
    Not(Box<GateExpression>),
    Metadata(MetadataCondition),
    Result(ResultCondition),
    /// The scan's text kind is one of these ([`text_kind_result`]); without
    /// a text kind (routing off) it never holds, and an L1 gate that reads
    /// it does nothing ([`LayerExecution::l1_route`]).
    TextKind(Vec<TextKind>),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Predicate over a dotted path in request metadata.
pub struct MetadataCondition {
    pub path: String,
    #[serde(default)]
    pub equals: Option<Value>,
    #[serde(default, rename = "in")]
    pub in_values: Option<Vec<Value>>,
    #[serde(default)]
    pub exists: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Predicate over a completed result of a pipeline in the request: the
/// results of every level (L1 rules and models, L2, and the L3 answers of
/// pipelines decided before), or of `level` only.
pub struct ResultCondition {
    pub pipeline: String,
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub min_confidence: Option<f64>,
    /// Only results of this level; unset: every level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<SecurityLevel>,
}

#[derive(Debug, Clone, PartialEq)]
/// Minimal result view exposed to conditional gate evaluation.
pub struct GateResult {
    pub pipeline: String,
    pub class_name: String,
    pub confidence: f64,
    pub level: SecurityLevel,
}

impl Default for L3SchedulerPolicy {
    fn default() -> Self {
        Self {
            priority: Vec::new(),
            ttl_ms: HashMap::new(),
            estimated_cost_ms: HashMap::new(),
            fairness_quantum_ms: 50,
            max_wait_ms: 2_000,
            early_exit: L3EarlyExitMode::ClassStable,
            progress: L3ProgressMode::Disabled,
            clustering: L3ClusteringStrategy::RankOnly,
            representatives_per_cluster: 1,
            verify_representatives_per_cluster: 1,
            min_cluster_similarity: 0.90,
            max_cluster_size: 8,
            pipelines: HashMap::new(),
        }
    }
}

impl L3SchedulerPolicy {
    /// Resolve request-wide defaults and a model or, failing that, category
    /// override; under [`L3EarlyExitMode::ClassStable`] a pipeline inherits
    /// [`L3PipelineEarlyExit::HeadStable`].
    pub fn pipeline_policy(&self, category: &str, model: &str) -> EffectiveL3PipelinePolicy {
        let pipeline = self
            .pipelines
            .get(model)
            .or_else(|| self.pipelines.get(category));
        let inherited_early_exit = match self.early_exit {
            L3EarlyExitMode::Disabled => L3PipelineEarlyExit::Disabled,
            L3EarlyExitMode::ClassStable => L3PipelineEarlyExit::HeadStable,
        };
        EffectiveL3PipelinePolicy {
            clustering: pipeline
                .and_then(|policy| policy.clustering)
                .unwrap_or(self.clustering),
            representatives_per_cluster: pipeline
                .and_then(|policy| policy.representatives_per_cluster)
                .unwrap_or(self.representatives_per_cluster)
                .max(1),
            verify_representatives_per_cluster: pipeline
                .and_then(|policy| policy.verify_representatives_per_cluster)
                .unwrap_or(self.verify_representatives_per_cluster)
                .max(1),
            min_cluster_similarity: pipeline
                .and_then(|policy| policy.min_cluster_similarity)
                .unwrap_or(self.min_cluster_similarity)
                .clamp(0.0, 1.0),
            max_cluster_size: pipeline
                .and_then(|policy| policy.max_cluster_size)
                .unwrap_or(self.max_cluster_size)
                .max(1),
            aggregation: pipeline.and_then(|policy| policy.aggregation.clone()),
            early_exit: pipeline
                .and_then(|policy| policy.early_exit)
                .unwrap_or(inherited_early_exit),
        }
    }

    /// Refuse out-of-range values: zero counts, costs and fairness quantum,
    /// fractions outside `0..=1` and invalid pipeline overrides.
    pub fn validate(&self) -> Result<(), String> {
        check_count(
            usize::try_from(self.fairness_quantum_ms).unwrap_or(usize::MAX),
            "l3_policy.fairness_quantum_ms",
        )?;
        check_count(
            self.representatives_per_cluster,
            "l3_policy.representatives_per_cluster",
        )?;
        check_count(
            self.verify_representatives_per_cluster,
            "l3_policy.verify_representatives_per_cluster",
        )?;
        check_count(self.max_cluster_size, "l3_policy.max_cluster_size")?;
        check_fraction(
            self.min_cluster_similarity,
            "l3_policy.min_cluster_similarity",
        )?;
        if let Some(name) = self.estimated_cost_ms.iter().find(|(_, &cost)| cost == 0) {
            return Err(format!(
                "l3_policy.estimated_cost_ms.{} must be >= 1",
                name.0
            ));
        }
        for (name, pipeline) in &self.pipelines {
            if name.trim().is_empty() {
                return Err("l3_policy.pipelines keys must not be empty".to_string());
            }
            pipeline
                .validate()
                .map_err(|error| format!("l3_policy.pipelines.{name}.{error}"))?;
        }
        Ok(())
    }
}

impl ScanGateMatrix {
    /// Where Wolf answers what the cascade escalates for injection: the
    /// injection module's L1 model runs at its cuts in front of Wolf
    /// ([`crate::detectors::text::L1Cuts::Wolf`]) unless the cascade names its
    /// own cuts (`l1_model.cuts`) or the model has none for Wolf. Only that
    /// model is loaded again, shared with every cascade of the process under
    /// the same config ([`crate::shared_models`]).
    #[cfg(feature = "wolf")]
    pub fn l1_cuts_before_wolf(&mut self) -> Result<(), crate::ScanError> {
        self.cascade.default_l1_cuts(
            crate::SecurityCategory::Injection,
            crate::detectors::text::L1Cuts::Wolf,
        )?;
        Ok(())
    }

    /// Create a matrix with explicit level gates.
    pub fn levels(l1: bool, l2: bool, l3: bool) -> Self {
        Self {
            l1: Some(l1),
            l2: Some(l2),
            l3: Some(l3),
            ..Self::default()
        }
    }

    /// Set one level gate.
    pub fn set_level(&mut self, level: SecurityLevel, enabled: bool) {
        match level {
            SecurityLevel::L1 => self.l1 = Some(enabled),
            SecurityLevel::L2 => self.l2 = Some(enabled),
            SecurityLevel::L3 => self.l3 = Some(enabled),
        }
    }

    /// Set one model/native scanner gate.
    pub fn set_model(&mut self, model: impl Into<String>, enabled: bool) {
        self.models.insert(model.into(), enabled);
    }

    /// Builder-style model/native scanner gate setter.
    pub fn with_model(mut self, model: impl Into<String>, enabled: bool) -> Self {
        self.set_model(model, enabled);
        self
    }

    /// Set one stable rule-id gate.
    pub fn set_rule(&mut self, rule_id: impl Into<String>, enabled: bool) {
        self.rules.insert(rule_id.into(), enabled);
    }

    /// Builder-style stable rule-id gate setter.
    pub fn with_rule(mut self, rule_id: impl Into<String>, enabled: bool) -> Self {
        self.set_rule(rule_id, enabled);
        self
    }

    /// Replace request-context and prior-result gates.
    pub fn set_conditional(&mut self, gates: Vec<ConditionalPipelineGate>) -> Result<(), String> {
        for gate in &gates {
            gate.validate()?;
        }
        check_l1_modules(&gates, &self.cascade)?;
        self.conditional = gates;
        Ok(())
    }

    /// Return whether the level is allowed by this matrix before max-level
    /// enforcement.
    pub fn allows_level(&self, level: SecurityLevel) -> bool {
        match level {
            SecurityLevel::L1 => self.l1,
            SecurityLevel::L2 => self.l2,
            SecurityLevel::L3 => self.l3,
        }
        .unwrap_or(true)
    }

    /// Whether the `models` gate lets `module`'s L1 model run: no
    /// `l1_model:<module>` entry turns it off.
    pub fn allows_l1_model(&self, module: SecurityCategory) -> bool {
        !self
            .models
            .iter()
            .any(|(id, &on)| !on && id.strip_prefix(L1_MODEL_GATE) == Some(module.as_str()))
    }

    /// Whether the `models` gate lets `module`'s L1 model score with a
    /// module: no `l1_module:<module>` entry turns them off.
    pub fn allows_l1_module(&self, module: SecurityCategory) -> bool {
        !self
            .models
            .iter()
            .any(|(id, &on)| !on && id.strip_prefix(L1_MODULE_GATE) == Some(module.as_str()))
    }

    /// Whether any gate can route the L1 model of one of `modules` away
    /// from [`L1Route::DEFAULT`]: an L1 conditional gate for it, a default
    /// L1 gate ([`super::Cascade::default_l1_gates`]) of it or an
    /// `l1_model:` entry of the `models` gate for it.
    pub fn routes_l1(&self, modules: &[SecurityCategory]) -> bool {
        modules.iter().any(|module| {
            let pipeline = module.as_str();
            self.cascade
                .default_l1_gates()
                .iter()
                .chain(&self.conditional)
                .any(|gate| gate.level == SecurityLevel::L1 && gate.targets(pipeline))
                || self
                    .models
                    .keys()
                    .any(|id| id.strip_prefix(L1_MODEL_GATE) == Some(pipeline))
        })
    }

    /// Whether Orca's labels are read for a scan of `modules`: a gate can
    /// route one of their L1 models ([`Self::routes_l1`]), or a conditional
    /// gate at any level reads the text kind for one of them (no pipeline,
    /// one of `modules`, or a model rather than a category).
    pub fn reads_text_kind(&self, modules: &[SecurityCategory]) -> bool {
        self.routes_l1(modules)
            || self.conditional.iter().any(|gate| {
                gate.when.reads_results_of(TEXT_KIND_PIPELINE)
                    && gate.pipeline.as_deref().is_none_or(|pipeline| {
                        pipeline
                            .parse::<SecurityCategory>()
                            .map_or(true, |category| modules.contains(&category))
                    })
            })
    }

    /// Replace Ark's L3 worker scheduling policy (Core ignores it).
    pub fn set_l3_policy(&mut self, policy: L3SchedulerPolicy) {
        self.l3_policy = policy;
    }

    /// Merge the `l3_policy` of every matching L3 policy gate into the
    /// per-pipeline overrides of [`Self::l3_policy`].
    pub fn apply_l3_policy_overrides(&mut self, metadata: &Value, results: &[GateResult]) {
        for gate in &self.conditional {
            let (Some(pipeline), Some(override_policy)) =
                (gate.pipeline.as_ref(), gate.l3_policy.as_ref())
            else {
                continue;
            };
            if gate.level != SecurityLevel::L3 || !gate.when.matches(metadata, results) {
                continue;
            }
            self.l3_policy
                .pipelines
                .entry(pipeline.clone())
                .or_default()
                .apply_override(override_policy);
        }
    }
}

/// Keep off in a request's gate keys (`keys`) what an API key's own gate
/// keys (`ceiling`, as written) turn off: `l1`, `l2` or `l3: false` and the
/// `false` entries of `rules` and `models`. The request can still turn more
/// off; what the key turns on or leaves unset stays the request's choice. A
/// non-object `rules` or `models` in `keys` is left to the gate schema to
/// refuse.
pub fn limit_gate_keys(
    keys: &mut serde_json::Map<String, Value>,
    ceiling: &serde_json::Map<String, Value>,
) {
    for level in ["l1", "l2", "l3"] {
        if ceiling.get(level) == Some(&Value::Bool(false)) {
            keys.insert(level.into(), Value::Bool(false));
        }
    }
    for map in ["rules", "models"] {
        let Some(Value::Object(off)) = ceiling.get(map) else {
            continue;
        };
        let Value::Object(entries) = keys
            .entry(map)
            .or_insert_with(|| Value::Object(Default::default()))
        else {
            continue;
        };
        for (id, _) in off.iter().filter(|(_, on)| **on == Value::Bool(false)) {
            entries.insert(id.clone(), Value::Bool(false));
        }
    }
}

/// Whether every normal gate of `conditional` for `level` that targets
/// `pipeline` (or every pipeline) matches `metadata` and the completed
/// `results`. Policy-override and `cancel_l3` gates never suppress a
/// pipeline before it starts.
pub fn pipeline_allowed(
    conditional: &[ConditionalPipelineGate],
    level: SecurityLevel,
    pipeline: &str,
    metadata: &Value,
    results: &[GateResult],
) -> bool {
    normal_gates(conditional, level, pipeline).all(|gate| gate.when.matches(metadata, results))
}

/// The normal gates of `conditional` for `level` that target `pipeline` (or
/// every pipeline): neither a policy override nor `cancel_l3`.
fn normal_gates<'a>(
    conditional: &'a [ConditionalPipelineGate],
    level: SecurityLevel,
    pipeline: &'a str,
) -> impl Iterator<Item = &'a ConditionalPipelineGate> {
    conditional.iter().filter(move |gate| {
        gate.level == level
            && gate.action == GateAction::Allow
            && gate.l3_policy.is_none()
            && gate.targets(pipeline)
    })
}

/// Whether a `cancel_l3` gate of `conditional` that targets `pipeline` (or
/// every pipeline) holds for `metadata` and the request's results so far
/// (`results`, L3 answers of other pipelines included): the request's L3
/// work of `pipeline` that has not answered yet is cancelled.
pub fn l3_cancelled(
    conditional: &[ConditionalPipelineGate],
    pipeline: &str,
    metadata: &Value,
    results: &[GateResult],
) -> bool {
    conditional.iter().any(|gate| {
        gate.action == GateAction::CancelL3
            && gate.targets(pipeline)
            && gate.when.matches(metadata, results)
    })
}

/// Whether a normal gate of `conditional` for `level` that targets
/// `pipeline` (or every pipeline) reads results of `source` in its `when`: a
/// host that starts `pipeline`'s work after other pipelines answered waits for
/// `source` before it evaluates the gate ([`pipeline_allowed`]).
pub fn gate_reads(
    conditional: &[ConditionalPipelineGate],
    level: SecurityLevel,
    pipeline: &str,
    source: &str,
) -> bool {
    normal_gates(conditional, level, pipeline).any(|gate| gate.when.reads_results_of(source))
}

/// The serialized [`L3SchedulerPolicy`]: each key overrides its default;
/// `ttl_ms` and `estimated_cost_ms` entries override the default per key.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct L3PolicyConfig {
    priority: Option<Vec<String>>,
    ttl_ms: HashMap<String, u64>,
    estimated_cost_ms: HashMap<String, u64>,
    fairness_quantum_ms: Option<u64>,
    max_wait_ms: Option<u64>,
    early_exit: Option<L3EarlyExitMode>,
    progress: Option<L3ProgressMode>,
    clustering: Option<L3ClusteringStrategy>,
    representatives_per_cluster: Option<usize>,
    verify_representatives_per_cluster: Option<usize>,
    min_cluster_similarity: Option<f64>,
    max_cluster_size: Option<usize>,
    pipelines: HashMap<String, L3PipelinePolicy>,
}

/// The error for the removed key `l3_policy.degraded_factor`.
const DEGRADED_FACTOR_REMOVED: &str = "l3_policy.degraded_factor was removed: when L3 does not \
     answer, the last layer that ran decides with its own cuts and the result is marked \
     degraded; remove the key";

/// Read as a map so that, flattened into a config, the gates receive every
/// key the config does not own and refuse the unknown ones.
impl<'de> Deserialize<'de> for ScanGateMatrix {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let keys = serde_json::Map::<String, Value>::deserialize(deserializer)?;
        let gates =
            ScanGateMatrix::deserialize(Value::Object(keys)).map_err(serde::de::Error::custom)?;
        check_l1_modules(&gates.conditional, &gates.cascade).map_err(serde::de::Error::custom)?;
        Ok(gates)
    }
}

/// Serializes as the gate keys it is read from.
impl Serialize for ScanGateMatrix {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ScanGateMatrix::serialize(self, serializer)
    }
}

/// Refuse an L1 profile gate of `conditional` whose module its category's L1
/// model in `cascade` does not have, or whose `when` can hold for a text of
/// another kind than the module's ([`GateExpression::only_for_text_kind`]).
fn check_l1_modules(
    conditional: &[ConditionalPipelineGate],
    cascade: &super::Cascade,
) -> Result<(), String> {
    for gate in conditional {
        let GateAction::Profile(L1Profile {
            module: Some(name), ..
        }) = &gate.action
        else {
            continue;
        };
        let pipeline = gate.pipeline.as_deref().unwrap_or_default();
        let kind = pipeline
            .parse::<SecurityCategory>()
            .ok()
            .and_then(|category| cascade.l1_model(category))
            .and_then(|model| model.module_kind(name))
            .ok_or_else(|| {
                format!(
                    "conditional profile module {name}: the {pipeline} L1 model has no such module"
                )
            })?;
        if !gate.when.only_for_text_kind(kind) {
            return Err(format!(
                "conditional profile module {name} is for {kind} text: its gate's when needs \
                 {{\"text_kind\": [\"{kind}\"]}}",
                kind = kind.as_str()
            ));
        }
    }
    Ok(())
}

fn conditional_gates<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<ConditionalPipelineGate>, D::Error> {
    let mut gates = Vec::<ConditionalPipelineGate>::deserialize(deserializer)?;
    for gate in &mut gates {
        gate.pipeline = gate.pipeline.take().map(canonical_pipeline);
        gate.when.canonicalize_pipelines();
        gate.validate().map_err(serde::de::Error::custom)?;
    }
    Ok(gates)
}

/// A configured pipeline name as hosts name the pipeline: a category under
/// any name it parses from (`dynamic_pii`, `Shell-Command`) becomes its
/// canonical [`SecurityCategory::as_str`](crate::SecurityCategory::as_str)
/// name; any other name (a model) stays as written.
fn canonical_pipeline(name: String) -> String {
    name.trim()
        .parse::<crate::SecurityCategory>()
        .map_or(name, |category| category.as_str().to_string())
}

/// `map` with [`canonical_pipeline`] keys; two keys naming the same
/// category are refused.
fn canonical_keys<V, E: serde::de::Error>(
    map: HashMap<String, V>,
    field: &str,
) -> Result<HashMap<String, V>, E> {
    let mut canonical = HashMap::with_capacity(map.len());
    for (name, value) in map {
        let name = canonical_pipeline(name);
        if canonical.contains_key(&name) {
            return Err(E::custom(format!(
                "l3_policy.{field} names the pipeline {name} twice"
            )));
        }
        canonical.insert(name, value);
    }
    Ok(canonical)
}

/// The error for the removed key `l3_policy.enabled`.
const L3_POLICY_ENABLED_REMOVED: &str = "`l3_policy.enabled` was removed: turn L3 on or off \
     with the `l3` switch (`\"l3\": false`) and limit it per category with `l3_categories`";

fn l3_policy<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<L3SchedulerPolicy, D::Error> {
    let keys = crate::deprecation::map_without_removed_keys(
        deserializer,
        &[
            ("enabled", L3_POLICY_ENABLED_REMOVED),
            ("degraded_factor", DEGRADED_FACTOR_REMOVED),
        ],
    )?;
    let raw = L3PolicyConfig::deserialize(Value::Object(keys)).map_err(serde::de::Error::custom)?;
    let mut policy = L3SchedulerPolicy::default();
    macro_rules! set {
        ($($field:ident),*) => {$(
            if let Some(value) = raw.$field {
                policy.$field = value;
            }
        )*};
    }
    if let Some(priority) = raw.priority {
        policy.priority = priority.into_iter().map(canonical_pipeline).collect();
    }
    set!(
        fairness_quantum_ms,
        max_wait_ms,
        early_exit,
        progress,
        clustering,
        representatives_per_cluster,
        verify_representatives_per_cluster,
        min_cluster_similarity,
        max_cluster_size
    );
    policy.ttl_ms.extend(canonical_keys(raw.ttl_ms, "ttl_ms")?);
    policy
        .estimated_cost_ms
        .extend(canonical_keys(raw.estimated_cost_ms, "estimated_cost_ms")?);
    policy.pipelines = canonical_keys(raw.pipelines, "pipelines")?;
    policy.validate().map_err(serde::de::Error::custom)?;
    Ok(policy)
}

/// The cascade's settings; `null` (as `{}`) keeps the defaults, so a config
/// that switched the former opt-in on with `cascade: {}` keeps working.
fn cascade<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<super::Cascade, D::Error> {
    super::Cascade::new(
        Option::<super::CascadeConfig>::deserialize(deserializer)?.unwrap_or_default(),
    )
    .map_err(serde::de::Error::custom)
}

fn check_fraction(value: f64, field: &str) -> Result<(), String> {
    if (0.0..=1.0).contains(&value) {
        Ok(())
    } else {
        Err(format!("{field} must be between 0.0 and 1.0"))
    }
}

fn check_count(value: usize, field: &str) -> Result<(), String> {
    if value == 0 {
        Err(format!("{field} must be >= 1"))
    } else {
        Ok(())
    }
}

impl L3PipelinePolicy {
    /// Refuse zero counts, fractions outside `0..=1` and an empty positive class.
    pub fn validate(&self) -> Result<(), String> {
        for (field, value) in [
            (
                "representatives_per_cluster",
                self.representatives_per_cluster,
            ),
            (
                "verify_representatives_per_cluster",
                self.verify_representatives_per_cluster,
            ),
            ("max_cluster_size", self.max_cluster_size),
        ] {
            value.map_or(Ok(()), |value| check_count(value, field))?;
        }
        if let Some(value) = self.min_cluster_similarity {
            check_fraction(value, "min_cluster_similarity")?;
        }
        match &self.aggregation {
            Some(L3AggregationStrategy::AnyPositiveOrHighest {
                positive_class,
                threshold,
            }) => {
                if positive_class.trim().is_empty() {
                    return Err("aggregation.positive_class must not be empty".to_string());
                }
                check_fraction(*threshold, "aggregation.threshold")
            }
            Some(L3AggregationStrategy::HighestRiskAboveThresholdOrConfidence { threshold }) => {
                check_fraction(*threshold, "aggregation.threshold")
            }
            Some(L3AggregationStrategy::MajorityVoteOrHighest) | None => Ok(()),
        }
    }

    fn apply_override(&mut self, override_policy: &Self) {
        if override_policy.clustering.is_some() {
            self.clustering = override_policy.clustering;
        }
        if override_policy.representatives_per_cluster.is_some() {
            self.representatives_per_cluster = override_policy.representatives_per_cluster;
        }
        if override_policy.verify_representatives_per_cluster.is_some() {
            self.verify_representatives_per_cluster =
                override_policy.verify_representatives_per_cluster;
        }
        if override_policy.min_cluster_similarity.is_some() {
            self.min_cluster_similarity = override_policy.min_cluster_similarity;
        }
        if override_policy.max_cluster_size.is_some() {
            self.max_cluster_size = override_policy.max_cluster_size;
        }
        if override_policy.aggregation.is_some() {
            self.aggregation = override_policy.aggregation.clone();
        }
        if override_policy.early_exit.is_some() {
            self.early_exit = override_policy.early_exit;
        }
    }
}

impl ConditionalPipelineGate {
    /// Whether the gate applies to `pipeline`: it names it, or no pipeline.
    fn targets(&self, pipeline: &str) -> bool {
        self.pipeline
            .as_deref()
            .is_none_or(|target| target == pipeline)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.level == SecurityLevel::L1
            && (self.action == GateAction::CancelL3 || self.l3_policy.is_some())
        {
            return Err(
                "conditional L1 gates take action allow or profile and no l3_policy".to_string(),
            );
        }
        if let GateAction::Profile(profile) = &self.action {
            if self.level != SecurityLevel::L1 || self.pipeline.is_none() {
                return Err("conditional profile gates require level l1 and a pipeline".to_string());
            }
            profile.validate()?;
        }
        if self.action == GateAction::CancelL3
            && (self.level != SecurityLevel::L3 || self.l3_policy.is_some())
        {
            return Err(
                "conditional cancel_l3 gates require level l3 and no l3_policy".to_string(),
            );
        }
        if self
            .pipeline
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err("conditional gate pipeline must not be empty".to_string());
        }
        if self.l3_policy.is_some() && (self.level != SecurityLevel::L3 || self.pipeline.is_none())
        {
            return Err(
                "conditional l3_policy overrides require level l3 and a pipeline".to_string(),
            );
        }
        if let Some(policy) = &self.l3_policy {
            policy
                .validate()
                .map_err(|error| format!("conditional l3_policy.{error}"))?;
        }
        self.when.validate()
    }
}

impl GateExpression {
    /// Rewrite the `pipeline` of every result condition to its
    /// [`canonical_pipeline`] name.
    fn canonicalize_pipelines(&mut self) {
        match self {
            Self::All(items) | Self::Any(items) => {
                items.iter_mut().for_each(Self::canonicalize_pipelines);
            }
            Self::Not(item) => item.canonicalize_pipelines(),
            Self::Metadata(_) | Self::TextKind(_) => {}
            Self::Result(condition) => {
                condition.pipeline = canonical_pipeline(std::mem::take(&mut condition.pipeline));
            }
        }
    }

    fn validate(&self) -> Result<(), String> {
        match self {
            Self::All(items) | Self::Any(items) => {
                if items.is_empty() {
                    return Err("conditional gate all/any must not be empty".to_string());
                }
                for item in items {
                    item.validate()?;
                }
                if let Self::All(items) = self {
                    check_no_contradicting_exists(items)?;
                }
                Ok(())
            }
            Self::Not(item) => item.validate(),
            Self::Metadata(condition) => condition.validate(),
            Self::Result(condition) => condition.validate(),
            Self::TextKind(kinds) if kinds.is_empty() => {
                Err("conditional gate text_kind must not be empty".to_string())
            }
            Self::TextKind(_) => Ok(()),
        }
    }

    /// Whether the expression holds only for a text of `kind`: a
    /// `text_kind` condition of that kind alone, or an `all` with one.
    fn only_for_text_kind(&self, kind: TextKind) -> bool {
        match self {
            Self::TextKind(kinds) => kinds.iter().all(|&own| own == kind),
            Self::All(items) => items.iter().any(|item| item.only_for_text_kind(kind)),
            Self::Any(_) | Self::Not(_) | Self::Metadata(_) | Self::Result(_) => false,
        }
    }

    /// Whether the expression reads results of `pipeline` anywhere.
    fn reads_results_of(&self, pipeline: &str) -> bool {
        match self {
            Self::All(items) | Self::Any(items) => {
                items.iter().any(|item| item.reads_results_of(pipeline))
            }
            Self::Not(item) => item.reads_results_of(pipeline),
            Self::Metadata(_) => false,
            Self::Result(condition) => condition.pipeline == pipeline,
            Self::TextKind(_) => pipeline == TEXT_KIND_PIPELINE,
        }
    }

    /// Evaluate the expression over request metadata and completed results.
    pub fn matches(&self, metadata: &Value, results: &[GateResult]) -> bool {
        match self {
            Self::All(items) => items.iter().all(|item| item.matches(metadata, results)),
            Self::Any(items) => items.iter().any(|item| item.matches(metadata, results)),
            Self::Not(item) => !item.matches(metadata, results),
            Self::Metadata(condition) => {
                let value = value_at_path(metadata, &condition.path);
                if let Some(expected) = condition.exists {
                    return value.is_some() == expected;
                }
                let Some(value) = value else {
                    return false;
                };
                if let Some(expected) = &condition.equals {
                    return value == expected;
                }
                condition
                    .in_values
                    .as_ref()
                    .is_some_and(|values| values.contains(value))
            }
            Self::Result(condition) => results.iter().any(|result| {
                result.pipeline == condition.pipeline
                    && condition.level.is_none_or(|level| level == result.level)
                    && (condition.classes.is_empty()
                        || condition.classes.contains(&result.class_name))
                    && condition
                        .min_confidence
                        .is_none_or(|minimum| result.confidence >= minimum)
            }),
            Self::TextKind(kinds) => results.iter().any(|result| {
                result.pipeline == TEXT_KIND_PIPELINE
                    && kinds.iter().any(|kind| kind.as_str() == result.class_name)
            }),
        }
    }
}

/// Refuse an `all` whose metadata conditions ask one path to exist and not
/// exist: such a gate can never hold.
fn check_no_contradicting_exists(items: &[GateExpression]) -> Result<(), String> {
    fn exists(item: &GateExpression) -> Option<(&str, bool)> {
        match item {
            GateExpression::Metadata(condition) => condition
                .exists
                .map(|exists| (condition.path.as_str(), exists)),
            _ => None,
        }
    }
    for (i, item) in items.iter().enumerate() {
        if let Some((path, true)) = exists(item) {
            if items[..i]
                .iter()
                .chain(&items[i + 1..])
                .any(|other| exists(other) == Some((path, false)))
            {
                return Err(format!(
                    "conditional gate all asks metadata path {path} to exist and not exist, \
                     so it can never hold; to turn a pipeline's level off, leave its category \
                     out of the config (for L3: l3_categories)"
                ));
            }
        }
    }
    Ok(())
}

fn value_at_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(root, |value, segment| {
        value.as_object().and_then(|object| object.get(segment))
    })
}

impl MetadataCondition {
    fn validate(&self) -> Result<(), String> {
        if self.path.trim().is_empty() {
            return Err("metadata gate path must not be empty".to_string());
        }
        let predicates = usize::from(self.equals.is_some())
            + usize::from(self.in_values.is_some())
            + usize::from(self.exists.is_some());
        if predicates != 1 {
            return Err(
                "metadata gate must configure exactly one of equals, in, or exists".to_string(),
            );
        }
        if self.in_values.as_ref().is_some_and(Vec::is_empty) {
            return Err("metadata gate in list must not be empty".to_string());
        }
        Ok(())
    }
}

impl ResultCondition {
    fn validate(&self) -> Result<(), String> {
        if self.pipeline.trim().is_empty() {
            return Err("result gate pipeline must not be empty".to_string());
        }
        if self
            .min_confidence
            .is_some_and(|value| !(0.0..=1.0).contains(&value))
        {
            return Err("result gate min_confidence must be between 0.0 and 1.0".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
/// The model-agnostic part of one scan's execution: the maximum level and
/// the gate matrix. Hosts add their runtime settings around it.
pub struct LayerExecution {
    max_level: SecurityLevel,
    gates: ScanGateMatrix,
}

impl LayerExecution {
    /// An execution with shared rule defaults up to `max_level`.
    pub fn new(max_level: SecurityLevel) -> Self {
        Self::with_gates(max_level, ScanGateMatrix::default())
    }

    /// An execution with explicit gates up to `max_level`.
    pub fn with_gates(max_level: SecurityLevel, gates: ScanGateMatrix) -> Self {
        Self { max_level, gates }
    }

    /// Replace the gate matrix.
    pub fn set_gates(&mut self, gates: ScanGateMatrix) {
        self.gates = gates;
    }

    /// Lower the deepest layer that may run to `max_level`: the cap is the
    /// minimum of every cap set (config, API key, request), so a request can
    /// only lower it.
    pub fn limit_max_level(&mut self, max_level: SecurityLevel) {
        self.max_level = self.max_level.min(max_level);
    }

    /// Whether a level is enabled after max-level enforcement.
    pub fn allows_level(&self, level: SecurityLevel) -> bool {
        level <= self.max_level && self.gates.allows_level(level)
    }

    /// Whether `pipeline`'s work at `level` (L2 or L3) runs: the level is
    /// enabled ([`Self::allows_level`]) and the conditional gates allow it
    /// ([`pipeline_allowed`]) for the request's `metadata` and `results`,
    /// the request's results so far.
    pub fn allows_pipeline(
        &self,
        level: SecurityLevel,
        pipeline: &str,
        metadata: &Value,
        results: &[GateResult],
    ) -> bool {
        self.allows_level(level)
            && pipeline_allowed(&self.gates.conditional, level, pipeline, metadata, results)
    }

    /// How `module`'s L1 model runs for the request's `metadata` and
    /// `results` (the L1 rule results and the text kind; L1 gates read no
    /// L1 model answer): it runs while the `models` gate `l1_model:<module>`
    /// is not off ([`ScanGateMatrix::allows_l1_model`]) and every normal L1
    /// gate of the module holds; the profiles of the module's L1 profile
    /// gates that hold set its cuts and module, in the gates' order, each
    /// later one over an earlier one, the default L1 gates
    /// ([`super::Cascade::default_l1_gates`]: the built-in module of each text
    /// kind) first; the `models` gate `l1_module:<module>` off drops the
    /// module. The rules run regardless. Without a text kind in `results`
    /// (routing off) an L1 gate that reads the text kind does nothing, so
    /// routing off runs every L1 model as without such gates.
    pub fn l1_route(
        &self,
        module: SecurityCategory,
        metadata: &Value,
        results: &[GateResult],
    ) -> L1Route {
        let gates = &self.gates;
        let pipeline = module.as_str();
        let kind = results
            .iter()
            .find(|result| result.pipeline == TEXT_KIND_PIPELINE)
            .map(|result| result.class_name.as_str());
        let kind_known = kind.is_some();
        let applies = |gate: &&ConditionalPipelineGate| {
            kind_known || !gate.when.reads_results_of(TEXT_KIND_PIPELINE)
        };
        let mut route = L1Route {
            l1_model: gates.allows_l1_model(module)
                && normal_gates(&gates.conditional, SecurityLevel::L1, pipeline)
                    .filter(applies)
                    .all(|gate| gate.when.matches(metadata, results)),
            profile: L1Profile::NONE,
        };
        let profiles = gates
            .cascade
            .default_l1_gates()
            .iter()
            .chain(&gates.conditional)
            .filter(applies)
            .filter(|gate| {
                gate.level == SecurityLevel::L1
                    && matches!(gate.action, GateAction::Profile(_))
                    && gate.targets(pipeline)
                    && gate.when.matches(metadata, results)
            });
        for gate in profiles {
            if let GateAction::Profile(profile) = &gate.action {
                route.profile.merge(profile);
            }
        }
        if !gates.allows_l1_module(module) {
            route.profile.module = None;
        }
        route
    }

    /// Whether a `cancel_l3` gate cancels `pipeline`'s remaining L3 work
    /// ([`l3_cancelled`]) for the request's `metadata` and `results`, the
    /// request's results so far.
    pub fn l3_cancelled(&self, pipeline: &str, metadata: &Value, results: &[GateResult]) -> bool {
        l3_cancelled(&self.gates.conditional, pipeline, metadata, results)
    }

    /// Whether the `when` of a `cancel_l3` gate reads results of `pipeline`:
    /// a host decides such a pipeline before the others, so a cancel does
    /// not depend on the order of the request's categories.
    pub fn cancel_reads(&self, pipeline: &str) -> bool {
        self.gates
            .conditional
            .iter()
            .any(|gate| gate.action == GateAction::CancelL3 && gate.when.reads_results_of(pipeline))
    }

    /// The order a host decides `pipelines` in, as indices into `pipelines`:
    /// each pipeline after the other ones whose results its L2 or L3 gates
    /// read ([`gate_reads`]), so a gate sees their answers whatever the order
    /// of the request's categories; among the pipelines ready, the ones a
    /// `cancel_l3` gate reads ([`Self::cancel_reads`]) first, the others in
    /// their order. Gates that read each other keep their pipelines' order.
    pub fn decision_order(&self, pipelines: &[&str]) -> Vec<usize> {
        let mut left = (0..pipelines.len()).collect::<Vec<_>>();
        if self.gates.conditional.is_empty() {
            return left;
        }
        let reads = |reader: &str, source: &str| {
            reader != source
                && [SecurityLevel::L2, SecurityLevel::L3]
                    .into_iter()
                    .any(|level| gate_reads(&self.gates.conditional, level, reader, source))
        };
        let mut order = Vec::with_capacity(left.len());
        while !left.is_empty() {
            let at = (0..left.len())
                .filter(|&at| {
                    !left
                        .iter()
                        .any(|&other| reads(pipelines[left[at]], pipelines[other]))
                })
                .min_by_key(|&at| !self.cancel_reads(pipelines[left[at]]))
                .unwrap_or(0);
            order.push(left.remove(at));
        }
        order
    }

    /// The matrix backing this execution.
    pub fn gates(&self) -> &ScanGateMatrix {
        &self.gates
    }

    /// Mutable access to the matrix, for request-local overrides.
    pub fn gates_mut(&mut self) -> &mut ScanGateMatrix {
        &mut self.gates
    }

    /// The L3 worker policy.
    pub fn l3_policy(&self) -> &L3SchedulerPolicy {
        &self.gates.l3_policy
    }

    /// The max-level cap backing this execution.
    pub fn max_level(&self) -> SecurityLevel {
        self.max_level
    }
}

impl Default for LayerExecution {
    fn default() -> Self {
        Self::new(SecurityLevel::L3)
    }
}

#[cfg(test)]
mod tests;
