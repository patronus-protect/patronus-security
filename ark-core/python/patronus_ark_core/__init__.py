# SPDX-License-Identifier: MIT OR Apache-2.0
"""Local Ark Core scanning with optional Wolf Defender inference, Cat shell verdicts and Husky
tool-call verdicts."""
from ._patronus_ark_core import (
    CancelledError, GatedOffError, ScanControl, Scanner, __version__, asset_readiness,
    default_cache_root, model_paths, pii_rule_ids, prepare_assets, seed_word_list,
)
from .redaction import redact
from .types import (
    EvidenceSpan, NativeCategory, NativeResult, ScanReport, WolfResult, ScannerConfig, WolfConfig,
    ScanGates, TigerGuardConfig, WolfExecutionOptions, OnnxRuntimeOptions, ShellConfig, ShellFacts,
    ShellVerdict, ToolCall, ToolConfig, ToolFacts, ToolVerdict, CascadeConfig, LongTextConfig,
    ModuleConfig, L1ModelConfig, LanguageCuts, ModuleDecision,
    ConditionalPipelineGate, GateExpression, MetadataCondition, ResultCondition,
    L3SchedulerPolicy, L3PipelinePolicy, L3AggregationStrategy, L3ClusteringStrategy,
    L3EarlyExitMode, L3PipelineEarlyExit, L3ProgressMode, AssetReadiness, ModelPaths,
)

__all__ = [
    "Scanner", "ScanControl", "CancelledError", "GatedOffError", "__version__", "redact", "seed_word_list",
    "pii_rule_ids", "prepare_assets", "asset_readiness", "default_cache_root", "model_paths",
    "AssetReadiness", "ModelPaths", "EvidenceSpan", "NativeCategory", "NativeResult", "ScanReport", "WolfResult",
    "ScanGates", "ScannerConfig", "TigerGuardConfig", "WolfConfig", "WolfExecutionOptions",
    "OnnxRuntimeOptions",
    "ShellConfig", "ShellFacts", "ShellVerdict", "ToolCall", "ToolConfig", "ToolFacts",
    "ToolVerdict", "CascadeConfig", "LongTextConfig", "ModuleConfig", "L1ModelConfig",
    "LanguageCuts", "ModuleDecision", "ConditionalPipelineGate", "GateExpression", "MetadataCondition",
    "ResultCondition", "L3SchedulerPolicy", "L3PipelinePolicy", "L3AggregationStrategy",
    "L3ClusteringStrategy", "L3EarlyExitMode", "L3PipelineEarlyExit", "L3ProgressMode",
]
