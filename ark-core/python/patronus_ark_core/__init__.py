# SPDX-License-Identifier: MIT OR Apache-2.0
"""Local Ark Core scanning with optional Wolf Defender inference, Cat shell verdicts and Husky
tool-call verdicts."""
from typing import TYPE_CHECKING

from ._deprecation import renamed_names
from ._patronus_ark_core import (
    ScanControl, Scanner, __version__, asset_readiness, default_cache_root, extract_file, model_paths,
    normalize_text, pii_rule_ids, prepare_assets, seed_word_list, undecodable_note,
)
from .errors import (
    AssetError, CancelledError, ConfigError, DeadlineExceededError, DetectorError,
    FindingLimitError, GatedOffError, InferenceError, InputLimitError, PatronusError,
)
from .redaction import redact
from .types import (
    EvidenceSpan, Narrowed, NativeCategory, NativeResult, ScanReport, WolfResult, ScannerConfig, WolfConfig,
    ScanGates, TigerGuardConfig, L3PoolOptions, L3WindowOptions, OnnxRuntimeOptions, ShellConfig, ShellFacts,
    ShellVerdict, ToolCall, ToolConfig, ToolFacts, ToolVerdict, CascadeConfig, LongTextConfig,
    ModuleConfig, L1ModelConfig, L1ModuleFile, LanguageCuts, ModuleDecision,
    ConditionalPipelineGate, GateExpression, MetadataCondition, ResultCondition,
    L3SchedulerPolicy, L3PipelinePolicy, L3AggregationStrategy, L3ClusteringStrategy,
    L3EarlyExitMode, L3PipelineEarlyExit, L3ProgressMode, AssetReadiness, ModelPaths,
    LayerResult, LabelScore, Stage, Decision, TopFeature, ShellModelVerdict, PolicyHit,
    ToolPolicyHit, Level, TritonConfig, RoutingConfig, Routing, RoutingLabels, RoutingProbabilities,
    TextKind, L1Profile, L1Route, ProfileAction, DynamicPiiConfig, DynamicPiiRequest,
    DynamicPiiAssignment, DynamicPiiConditionalLabels, DynamicPiiConditionalExperts,
    DynamicPiiResultCondition,
)

if TYPE_CHECKING:
    from .types import WolfExecutionOptions
else:
    __getattr__ = renamed_names(globals(), {"WolfExecutionOptions": "L3WindowOptions"})

__all__ = [
    "Scanner", "ScanControl", "PatronusError", "ConfigError", "InputLimitError", "FindingLimitError",
    "AssetError", "InferenceError", "DetectorError", "CancelledError", "DeadlineExceededError",
    "GatedOffError", "__version__", "redact", "extract_file", "undecodable_note", "normalize_text", "seed_word_list",
    "pii_rule_ids", "prepare_assets", "asset_readiness", "default_cache_root", "model_paths",
    "AssetReadiness", "ModelPaths", "EvidenceSpan", "Narrowed", "NativeCategory", "NativeResult", "ScanReport", "WolfResult",
    "ScanGates", "ScannerConfig", "TigerGuardConfig", "WolfConfig", "L3PoolOptions", "L3WindowOptions",
    "WolfExecutionOptions",  # deprecated alias of L3WindowOptions until 0.3.0
    "OnnxRuntimeOptions",
    "ShellConfig", "ShellFacts", "ShellVerdict", "ToolCall", "ToolConfig", "ToolFacts",
    "ToolVerdict", "CascadeConfig", "LongTextConfig", "ModuleConfig", "L1ModelConfig", "L1ModuleFile",
    "LanguageCuts", "ModuleDecision", "ConditionalPipelineGate", "GateExpression", "MetadataCondition",
    "ResultCondition", "L3SchedulerPolicy", "L3PipelinePolicy", "L3AggregationStrategy",
    "L3ClusteringStrategy", "L3EarlyExitMode", "L3PipelineEarlyExit", "L3ProgressMode",
    "LayerResult", "LabelScore", "Stage", "Decision", "TopFeature", "ShellModelVerdict",
    "PolicyHit", "ToolPolicyHit", "Level", "TritonConfig", "RoutingConfig", "Routing", "RoutingLabels",
    "RoutingProbabilities", "TextKind", "L1Profile", "L1Route", "ProfileAction",
    "DynamicPiiConfig", "DynamicPiiRequest", "DynamicPiiAssignment", "DynamicPiiConditionalLabels",
    "DynamicPiiConditionalExperts", "DynamicPiiResultCondition",
]
