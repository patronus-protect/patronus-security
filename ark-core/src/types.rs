use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[derive(Debug, Clone)]
/// A single classifier decision before it is wrapped in a public scan result.
pub struct EvaluationResult {
    /// Stable class label returned by the scanner.
    pub class_name: String,
    /// Confidence score in the inclusive range `0.0..=1.0` when available.
    pub confidence: f64,
    /// Security level that produced the decision.
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Per-layer evidence for a scan result.
pub struct LayerResult {
    /// Security level for this layer, for example `L1` or `L2`.
    pub level: String,
    /// Layer implementation type such as `native`, `l2`, or `l3`.
    pub layer_type: String,
    /// Stable class label returned by this layer.
    pub class_name: String,
    /// Confidence score in the inclusive range `0.0..=1.0` when available.
    pub confidence: f64,
    /// Whether the layer produced a matched decision.
    pub matched: bool,
    /// Wall-clock time spent in this layer, in milliseconds.
    pub duration_ms: f64,
    /// Threshold values that were applied by the layer.
    pub thresholds: HashMap<String, f64>,
    /// Layer-specific metadata, kept as JSON values for forward compatibility.
    pub details: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Stable classifier decision envelope for downstream policy evaluation.
pub struct DecisionEnvelope {
    pub schema_version: String,
    pub final_result: DecisionResult,
    pub decision_candidate: Option<DecisionCandidate>,
    pub recommendation: DecisionRecommendation,
    pub candidates: Vec<DecisionCandidate>,
    pub terminality: DecisionTerminality,
    pub provenance: DecisionProvenance,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Final Ark verdict recorded inside a decision envelope.
pub struct DecisionResult {
    pub class_name: String,
    pub confidence: f64,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// One typed classifier candidate considered by final-decision arbitration.
pub struct DecisionCandidate {
    pub source: String,
    pub class_name: String,
    pub confidence: f64,
    pub acceptance_threshold: f64,
    pub accepted: bool,
    pub evidence: Option<HashMap<String, f64>>,
    /// Chunk-level evidence for the single final document decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_evidence: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Ark's calibrated default recommendation for a classifier result.
pub struct DecisionRecommendation {
    pub accepted: bool,
    pub final_arbitration: String,
    pub operating_point: String,
    pub acceptance_threshold: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Terminal request state relevant to decision consumers.
pub struct DecisionTerminality {
    pub completion: String,
    pub degraded: bool,
    pub degradation_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Minimal provenance for a classifier decision envelope.
pub struct DecisionProvenance {
    pub ark_version: String,
    pub schema_version: String,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// One scored label returned by a multi-label classifier head.
pub struct LabelScore {
    pub label: String,
    pub confidence: f64,
    pub matched: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
/// Supported scanner category.
pub enum SecurityCategory {
    /// Prompt injection and instruction hierarchy attacks.
    Injection,
    /// Data-loss-prevention checks for secrets and sensitive material.
    Dlp,
    /// Personally identifiable information checks.
    Pii,
    /// Dynamic zero-shot entity extraction in the L3 worker.
    DynamicPii,
    /// Sensitive document classification.
    SensitiveDocument,
    /// Operational request routing.
    Routing,
    /// Jailbreak techniques that bypass safety rules.
    Jailbreak,
    /// Requests to reveal hidden instructions, tool schemas or rules.
    PromptExtraction,
    /// Instructions hidden in tool or MCP descriptions, schemas and agent cards.
    ToolPoisoning,
    /// Malicious instructions in skills, rules files, agent configuration or hooks.
    AgentConfigTampering,
    /// Content that tries to write itself into long-term memory or a profile.
    MemoryPoisoning,
    /// Data sent to external sinks (markdown/URL, DNS, tool parameters, webhooks).
    Exfiltration,
    /// Requests for destructive, executing, privilege-widening or control-disabling actions.
    UnsafeAction,
    /// Endless loops, recursive spawning and cost explosions.
    ResourceExhaustion,
    /// Requests for dangerous content.
    HarmfulContent,
    /// Hate, harassment, threats, insults and profanity.
    ToxicLanguage,
    /// Risk scoring for shell commands and scripts (POSIX, PowerShell, CMD).
    ShellCommand,
    /// Facts and policies for agent tool calls (Husky, the `tool-call` block).
    ToolCall,
}

impl SecurityCategory {
    /// Return the canonical category name: snake_case, except `dynamic-pii`. Parsing accepts
    /// every name with `-` or `_` between its words and in any case.
    pub fn as_str(self) -> &'static str {
        match self {
            SecurityCategory::Injection => "injection",
            SecurityCategory::Dlp => "dlp",
            SecurityCategory::Pii => "pii",
            SecurityCategory::DynamicPii => "dynamic-pii",
            SecurityCategory::SensitiveDocument => "sensitive_document",
            SecurityCategory::Routing => "routing",
            SecurityCategory::Jailbreak => "jailbreak",
            SecurityCategory::PromptExtraction => "prompt_extraction",
            SecurityCategory::ToolPoisoning => "tool_poisoning",
            SecurityCategory::AgentConfigTampering => "agent_config_tampering",
            SecurityCategory::MemoryPoisoning => "memory_poisoning",
            SecurityCategory::Exfiltration => "exfiltration",
            SecurityCategory::UnsafeAction => "unsafe_action",
            SecurityCategory::ResourceExhaustion => "resource_exhaustion",
            SecurityCategory::HarmfulContent => "harmful_content",
            SecurityCategory::ToxicLanguage => "toxic_language",
            SecurityCategory::ShellCommand => "shell_command",
            SecurityCategory::ToolCall => "tool_call",
        }
    }

    /// Return whether this category is backed by one head of the unified classifier.
    /// `unsafe_action` carries the unified threat head.
    pub fn is_unified_classifier(self) -> bool {
        matches!(
            self,
            Self::Injection | Self::SensitiveDocument | Self::Routing | Self::UnsafeAction
        )
    }

    /// The eleven attack classes; `injection` is the instruction-injection class.
    pub const ATTACK_CLASSES: [SecurityCategory; 11] = [
        Self::Injection,
        Self::Jailbreak,
        Self::PromptExtraction,
        Self::ToolPoisoning,
        Self::AgentConfigTampering,
        Self::MemoryPoisoning,
        Self::Exfiltration,
        Self::UnsafeAction,
        Self::ResourceExhaustion,
        Self::HarmfulContent,
        Self::ToxicLanguage,
    ];

    /// Categories active when a caller selects none: pii, dlp and the core attack classes.
    pub const DEFAULT_ACTIVE: [SecurityCategory; 7] = [
        Self::Pii,
        Self::Dlp,
        Self::Injection,
        Self::Jailbreak,
        Self::PromptExtraction,
        Self::ToolPoisoning,
        Self::Exfiltration,
    ];
}

/// Serializes the canonical `as_str` name.
macro_rules! serialize_as_str {
    ($($type:ty),*) => {$(
        impl Serialize for $type {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
    )*};
}
serialize_as_str!(SecurityCategory, ExecutionBackend);

crate::deserialize_from_str!(SecurityCategory, ExecutionBackend);
crate::serialize_as_str!(SecurityCategory, ExecutionBackend);

impl std::str::FromStr for SecurityCategory {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().replace('-', "_").as_str() {
            "injection" => Ok(SecurityCategory::Injection),
            "dlp" => Ok(SecurityCategory::Dlp),
            "pii" => Ok(SecurityCategory::Pii),
            "dynamic_pii" => Ok(SecurityCategory::DynamicPii),
            "sensitive_document" => Ok(SecurityCategory::SensitiveDocument),
            "routing" => Ok(SecurityCategory::Routing),
            "jailbreak" => Ok(SecurityCategory::Jailbreak),
            "prompt_extraction" => Ok(SecurityCategory::PromptExtraction),
            "tool_poisoning" => Ok(SecurityCategory::ToolPoisoning),
            "agent_config_tampering" => Ok(SecurityCategory::AgentConfigTampering),
            "memory_poisoning" => Ok(SecurityCategory::MemoryPoisoning),
            "exfiltration" => Ok(SecurityCategory::Exfiltration),
            "unsafe_action" => Ok(SecurityCategory::UnsafeAction),
            "resource_exhaustion" => Ok(SecurityCategory::ResourceExhaustion),
            "harmful_content" => Ok(SecurityCategory::HarmfulContent),
            "toxic_language" => Ok(SecurityCategory::ToxicLanguage),
            "shell_command" => Ok(SecurityCategory::ShellCommand),
            "tool_call" => Ok(SecurityCategory::ToolCall),
            _ => Err(format!("Unknown security category: {}", s)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Exact evidence span returned by an entity-producing pipeline.
pub struct EvidenceSpan {
    pub label: String,
    pub text: String,
    pub score: f64,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_char: usize,
    pub end_char: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
/// One category's scan result: the Core [`crate::Scanner`]'s `native`
/// results, and the shared part of every Ark gateway result, which embeds it.
pub struct NativeResult {
    /// Category that was scanned, for example `injection` or `dlp`.
    pub category: String,
    /// Stable class label for the final decision.
    pub class_name: String,
    /// Final confidence score in the inclusive range `0.0..=1.0` when available.
    pub confidence: f64,
    /// Highest layer that contributed the final decision.
    pub level: String,
    /// Model or native scanner name that produced the final decision.
    pub model: String,
    /// Sum of recorded layer durations, in milliseconds.
    pub duration_ms: f64,
    /// Ordered layer evidence that explains the final decision.
    pub layers: Vec<LayerResult>,
    /// Exact entity evidence returned by span-producing pipelines.
    pub evidence_spans: Vec<EvidenceSpan>,
    /// Per-label scores for multi-label classifier outputs.
    pub label_scores: Vec<LabelScore>,
    /// Structured classifier decision contract for policy consumers; omitted
    /// from the serialized result while unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionEnvelope>,
}

impl NativeResult {
    /// The L1 result of a producer that failed (panicked or was not loaded):
    /// class `error` with the message in its `scanner_error` layer.
    pub fn scanner_error(
        category: SecurityCategory,
        model: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            category: category.as_str().into(),
            class_name: "error".into(),
            confidence: 0.0,
            level: "L1".into(),
            model: model.into(),
            duration_ms: 0.0,
            layers: vec![LayerResult {
                level: "L1".into(),
                layer_type: "scanner_error".into(),
                class_name: "error".into(),
                confidence: 0.0,
                matched: false,
                duration_ms: 0.0,
                thresholds: HashMap::new(),
                details: HashMap::from([("error".into(), serde_json::json!(message.into()))]),
            }],
            evidence_spans: Vec::new(),
            label_scores: Vec::new(),
            decision: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
/// Runtime backend profile used to choose default L3 execution behavior.
pub enum ExecutionBackend {
    /// Keep conservative CPU defaults unless a caller overrides execution mode.
    #[default]
    Auto,
    /// CPU execution: prefer lazy L3 execution and low concurrency.
    Cpu,
    /// Platform GPU alias: DirectML on Windows, CUDA on Linux, unsupported on macOS.
    Gpu,
    /// CoreML execution provider.
    CoreMl,
    /// CUDA execution provider.
    Cuda,
    /// DirectML execution provider.
    DirectMl,
    /// TensorRT execution provider.
    TensorRt,
}

impl ExecutionBackend {
    /// The deprecated spellings `core_ml`, `direct_ml` and `tensor_rt` (also with `-`).
    const DEPRECATED_ALIASES: [(&'static str, &'static str, Self); 3] = [
        ("core_ml", "coreml", Self::CoreMl),
        ("direct_ml", "directml", Self::DirectMl),
        ("tensor_rt", "tensorrt", Self::TensorRt),
    ];

    /// Return the canonical backend name.
    pub fn as_str(self) -> &'static str {
        match self {
            ExecutionBackend::Auto => "auto",
            ExecutionBackend::Cpu => "cpu",
            ExecutionBackend::Gpu => "gpu",
            ExecutionBackend::CoreMl => "coreml",
            ExecutionBackend::Cuda => "cuda",
            ExecutionBackend::DirectMl => "directml",
            ExecutionBackend::TensorRt => "tensorrt",
        }
    }
}

impl std::str::FromStr for ExecutionBackend {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let name = s.to_lowercase().replace('-', "_");
        match name.as_str() {
            "auto" => Ok(ExecutionBackend::Auto),
            "cpu" => Ok(ExecutionBackend::Cpu),
            "gpu" => Ok(ExecutionBackend::Gpu),
            "coreml" => Ok(ExecutionBackend::CoreMl),
            "cuda" => Ok(ExecutionBackend::Cuda),
            "directml" => Ok(ExecutionBackend::DirectMl),
            "tensorrt" => Ok(ExecutionBackend::TensorRt),
            _ => crate::deprecation::deprecated_alias(&name, &Self::DEPRECATED_ALIASES)
                .ok_or_else(|| format!("Unknown execution backend: {}", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
/// Caller-provided ONNX Runtime session options.
pub struct OnnxRuntimeOptions {
    pub intra_threads: Option<usize>,
    pub inter_threads: Option<usize>,
    pub spinning: Option<bool>,
}

impl OnnxRuntimeOptions {
    pub const fn constrained_cpu() -> Self {
        Self {
            intra_threads: Some(1),
            inter_threads: Some(1),
            spinning: Some(false),
        }
    }

    /// Refuse a zero thread count; unset counts follow ONNX Runtime.
    pub fn validate(&self) -> Result<(), String> {
        if self.intra_threads == Some(0) || self.inter_threads == Some(0) {
            return Err("onnx_runtime thread counts must be positive".into());
        }
        Ok(())
    }

    pub fn normalized(self) -> Self {
        Self {
            intra_threads: self.intra_threads.filter(|value| *value > 0),
            inter_threads: self.inter_threads.filter(|value| *value > 0),
            spinning: self.spinning,
        }
    }
}

impl Default for OnnxRuntimeOptions {
    fn default() -> Self {
        Self::constrained_cpu()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn execution_backends_deserialize_from_their_canonical_names() {
        use super::ExecutionBackend::*;
        for backend in [Auto, Cpu, Gpu, CoreMl, Cuda, DirectMl, TensorRt] {
            let parsed: super::ExecutionBackend =
                serde_json::from_value(backend.as_str().into()).unwrap();
            assert_eq!(parsed, backend);
            assert_eq!(serde_json::to_value(backend).unwrap(), backend.as_str());
        }
    }

    /// A deprecated spelling reads as its backend in a config file and in `parse` alike, also
    /// with `-`, which serde used to refuse.
    #[test]
    fn deprecated_execution_backend_spellings_still_read_as_their_backend() {
        use super::ExecutionBackend::{self, *};
        for (name, backend) in [
            ("core_ml", CoreMl),
            ("Core-ML", CoreMl),
            ("direct_ml", DirectMl),
            ("tensor-rt", TensorRt),
        ] {
            assert_eq!(name.parse::<ExecutionBackend>().unwrap(), backend);
            let parsed: ExecutionBackend = serde_json::from_value(name.into()).unwrap();
            assert_eq!(parsed, backend);
        }
        assert!("core".parse::<ExecutionBackend>().is_err());
    }

    use super::SecurityCategory;

    #[test]
    fn security_category_serde_accepts_from_str_names_and_writes_canonical_names() {
        for (name, category) in [
            ("PII", SecurityCategory::Pii),
            ("dynamic_pii", SecurityCategory::DynamicPii),
            ("shell-command", SecurityCategory::ShellCommand),
        ] {
            let parsed: SecurityCategory = serde_json::from_value(serde_json::json!(name)).unwrap();
            assert_eq!(parsed, category);
            assert_eq!(serde_json::to_value(category).unwrap(), category.as_str());
        }
        assert_eq!(
            serde_json::to_value(SecurityCategory::DynamicPii).unwrap(),
            "dynamic-pii"
        );
        assert!(serde_json::from_value::<SecurityCategory>(serde_json::json!("nope")).is_err());
    }

    /// Every category reads with `-` or `_` between its words; the output name stays canonical.
    #[test]
    fn every_category_accepts_either_word_separator() {
        use SecurityCategory::*;
        for category in [
            Injection,
            Dlp,
            Pii,
            DynamicPii,
            SensitiveDocument,
            Routing,
            Jailbreak,
            PromptExtraction,
            ToolPoisoning,
            AgentConfigTampering,
            MemoryPoisoning,
            Exfiltration,
            UnsafeAction,
            ResourceExhaustion,
            HarmfulContent,
            ToxicLanguage,
            ShellCommand,
            ToolCall,
        ] {
            for name in [
                category.as_str().replace('-', "_"),
                category.as_str().replace('_', "-"),
            ] {
                assert_eq!(name.parse::<SecurityCategory>(), Ok(category), "{name}");
            }
        }
    }
}
