# SPDX-License-Identifier: MIT OR Apache-2.0
"""Python shapes of Core configuration and serialized reports."""
from typing import TYPE_CHECKING, Literal, NotRequired, Required, TypedDict

from ._deprecation import renamed_names

Level = Literal["L1", "L2", "L3", "l1", "l2", "l3"]
"""A level as config reads it, in either case; results name it `L1`, `L2` or `L3`."""


class EvidenceSpan(TypedDict):
    label: str
    text: str
    score: float
    start_byte: int
    end_byte: int
    start_char: int
    end_char: int


class LayerResult(TypedDict):
    level: str
    layer_type: str
    class_name: str
    confidence: float
    matched: bool
    duration_ms: float
    thresholds: dict[str, float]
    details: dict[str, object]


class LabelScore(TypedDict):
    label: str
    confidence: float
    matched: bool


NativeCategory = Literal[
    "pii",
    "dlp",
    "injection",
    "jailbreak",
    "prompt_extraction",
    "tool_poisoning",
    "agent_config_tampering",
    "memory_poisoning",
    "exfiltration",
    "unsafe_action",
    "resource_exhaustion",
    "harmful_content",
    "toxic_language",
    "sensitive_document",
    "dynamic-pii",
]
"""The text-scan categories; `sensitive_document` takes its class from Orca
Sonar Commander's topics and needs `routing` on; `dynamic-pii` (also read as
`dynamic_pii`) runs mGLiNERx with the config's `dynamic_pii`."""


class NativeResult(TypedDict):
    category: NativeCategory
    class_name: str
    confidence: float
    level: str
    model: str
    duration_ms: float
    layers: list[LayerResult]
    evidence_spans: list[EvidenceSpan]
    label_scores: list[LabelScore]
    decision: NotRequired[dict[str, object]]


class WolfResult(TypedDict):
    document_logit: float
    attack_probability: float
    threshold: float
    matched: bool
    windows: int
    model_id: str
    revision: str
    precision: str


Stage = Literal["heuristic", "l1_model", "policy", "l2", "l3"]


class ModuleDecision(TypedDict):
    """Final answer of one scanned module and the stage that decided it."""
    module: str
    outcome: Literal["detected", "clear"]
    decided_by: Stage
    score: float
    layers: NotRequired[list[LayerResult]]


class RoutingLabels(TypedDict):
    """What kind of text it is, from Orca Sonar Commander."""
    topics: list[str]
    """The topics in class order: the most likely one and every other one at or above its own
    threshold (one to three on almost every text, no fixed upper count)."""
    form: str
    contains_document: bool
    format: str
    surface: Literal["code", "terminal", "html", "other"]
    markers: list[Literal["diff", "skill_file", "tool_description", "json", "xml", "csv"]]


class RoutingProbabilities(TypedDict):
    """The probabilities behind `RoutingLabels`, rounded to 4 decimals."""
    topics: dict[str, float]
    form: float
    """Of the chosen form."""
    contains_document: float
    format: dict[str, float]
    surface: dict[str, float]
    text_kind: float
    """Of the label `text_kind` comes from (the surface, or the form for `documents`)."""


TextKind = Literal["general", "terminal", "code", "web", "documents"]
"""The kind of a text that L1 gates route by: `terminal`, `code` and `web`
from Orca's surface (`terminal`, `code`, `html`), `documents` from a document
form, `general` for every other text and one below `routing.min_confidence`."""


class L1Profile(TypedDict, total=False):
    """The cuts an L1 `profile` gate sets for its category's L1 model, on the
    model's decision-score (logit) scale; an unset cut keeps the cut in effect."""
    detect_threshold: float
    clear_threshold: float
    module: str
    """One of the model's `modules`, for the text kind the gate's `when`
    requires: the model scores with its table, at its cuts."""


class L1Route(TypedDict):
    """How one category's L1 model ran: whether it ran, and at which profile."""
    l1_model: bool
    profile: NotRequired[L1Profile]


class Routing(TypedDict):
    """A scan report's `routing`: Orca Sonar Commander's labels of the text."""
    labels: RoutingLabels
    p: RoutingProbabilities
    text_kind: TextKind
    profiles: NotRequired[dict[str, L1Route]]
    """Per category, the L1 route that L1 gates changed; only those categories."""


class ScanReport(TypedDict):
    input_bytes: int
    native: list[NativeResult]
    wolf: WolfResult | None
    decision: list[ModuleDecision]
    routing: NotRequired[Routing]
    """Only when the config's `routing` is on and L1 ran."""


class ByteRange(TypedDict):
    start: int
    end: int


class Narrowed(TypedDict):
    text: str
    """The text with its attacks replaced; this text scanned clean."""
    masked: list[ByteRange]
    """What was replaced, as bytes of the original text."""
    checks: int
    """The scans it took."""


Decision = Literal["allow", "ask", "block"]


class TopFeature(TypedDict):
    feature: str
    weight: float


class ShellModelVerdict(TypedDict):
    id: str
    score: float
    decision: Decision
    top_features: list[TopFeature]


class PolicyHit(TypedDict):
    id: str
    tier: Literal["core", "bundle-default", "user"]
    title: str
    decision: Decision
    where: list[str]


Lowered = TypedDict("Lowered", {"id": str, "from": Literal["block"], "to": Literal["ask"]})


# `patronus.facts/1` of a command: the `facts` of a verdict made with
# `with_facts=True`, passed back as `prior_facts` of later commands.
ShellFacts = dict[str, object]


ShellVerdict = TypedDict("ShellVerdict", {
    "v": Literal["patronus.verdict/1"],
    "decision": Decision,
    "score": float,
    "cuts": dict[str, float],
    "model": ShellModelVerdict,
    "policies": list[PolicyHit],
    "allowlisted": list[Lowered],
    "facts": NotRequired[ShellFacts],
})


class ToolCall(TypedDict):
    """One agent tool call, as `tool_verdict` reads it."""
    tool: str
    arguments: dict[str, object] | str
    harness: NotRequired[str]
    description: NotRequired[str]


# `patronus.tool_facts/1` of a call: the `facts` of a tool verdict, passed back
# as `prior_facts` of later calls of the session.
ToolFacts = dict[str, object]


class ToolPolicyHit(TypedDict):
    id: str
    tier: Literal["core", "user"]
    decision: Decision
    title: str


ToolVerdict = TypedDict("ToolVerdict", {
    "v": Literal["patronus.tool_verdict/1"],
    "decision": Decision,
    "policies": list[ToolPolicyHit],
    "facts": ToolFacts,
    "probabilities": dict[str, float],
    "p": dict[str, float],
})
"""Husky's assessment of one tool call, built like `ShellVerdict`: `v` is its version,
`probabilities` the model probabilities per head. `p` holds the same and stays for existing
readers."""


class OnnxRuntimeOptions(TypedDict, total=False):
    intra_threads: int | None
    inter_threads: int | None
    spinning: bool | None
    release_idle_memory: bool
    """Whether Wolf, Tiger Guard and mGLiNERx on the CPU give the working memory of long texts back
    after ten seconds without a run (default on)."""


class L3PoolOptions(TypedDict, total=False):
    """The pool settings of one L3 model, the same for each (`dynamic_pii.execution`, and part of
    `execution` of Wolf and Tiger Guard): `max_sessions` caps the model's in-process sessions
    (unset: `PATRONUS_L3_MAX_SESSIONS`, else one per place of the L3 pool); `parallel_windows`
    runs the windows of one text on several of them (default off)."""
    max_sessions: int
    parallel_windows: bool


class L3WindowOptions(L3PoolOptions, total=False):
    """The document windows of a windowed L3 model (`execution` of Wolf and Tiger Guard) and its
    pool settings (`L3PoolOptions`). Sizes count tokens, `batch_size` the windows of one model
    call; unset sizes follow the bundle."""
    window_tokens: int
    overlap_tokens: int
    batch_size: int


_RENAMED = {"WolfExecutionOptions": "L3WindowOptions"}
if TYPE_CHECKING:
    WolfExecutionOptions = L3WindowOptions
else:
    __getattr__ = renamed_names(globals(), _RENAMED)


class TritonConfig(TypedDict, total=False):
    """A Triton server that runs a model: `url`, its HTTP(S) origin (empty: the model runs in
    process), and `timeout_ms`, 1 to 30000. Each unset key reads its environment variable."""
    url: str
    timeout_ms: int


class WolfConfig(TypedDict, total=False):
    """Wolf, the injection L3; an unset `bundle_dir` is the model's directory
    below `cache_root`. `triton` runs Wolf on a Triton server; only builds with
    Triton support (Ark) take it."""
    bundle_dir: str
    threshold: NotRequired[float]
    model: NotRequired[Literal["base", "small", "edge"]]
    precision: NotRequired[
        Literal["auto", "fp32", "fp16", "mixed", "mixed_x86", "int8_int4", "int8_int4_x86"]
    ]
    execution: NotRequired[L3WindowOptions]
    triton: NotRequired[TritonConfig]


class TigerGuardConfig(TypedDict, total=False):
    """Tiger Guard small, the L3 of `toxic_language` and `harmful_content`: it answers what their L1 leaves undecided.
    An unset `bundle_dir` is the model's directory below `cache_root`, an unset `threshold` the
    published UNSAFE probability (0.5)."""
    bundle_dir: str
    threshold: float
    execution: L3WindowOptions


class ShellConfig(TypedDict, total=False):
    """Cat, the shell verdict; an unset `block_path` is Cat's block below
    `cache_root`."""
    block_path: str
    """The `cat-shell` block file (`block.safetensors`)."""
    block_sha256: NotRequired[str]
    """sha256 of the block file; default: the pinned release."""
    policy_dirs: NotRequired[list[str]]
    policies: NotRequired[list[str]]
    """Inline Cedar user policies, applied after the `policy_dirs` files."""
    allowlist: NotRequired[dict[str, Literal["ask"]]]


class ToolConfig(TypedDict, total=False):
    """Husky, the tool-call verdict; an unset `block_path` is Husky's block
    below `cache_root`."""
    block_path: str
    """The `tool-call` block file (`block.safetensors`)."""
    block_sha256: NotRequired[str]
    """sha256 of the block file; default: the pinned release."""
    policy_dirs: NotRequired[list[str]]
    policies: NotRequired[list[str]]
    """Inline Cedar user policies, applied after the `policy_dirs` files."""


class RoutingConfig(TypedDict, total=False):
    """Orca Sonar Commander, the routing L1 model; off by default. An unset
    `block_path` is Orca's block below `cache_root`."""
    enabled: bool
    block_path: str
    """The `orca-sonar` block file (`block.safetensors`)."""
    block_sha256: str
    """sha256 of the block file; default: the pinned release."""
    min_confidence: float
    """Least probability of the label a text kind comes from; below it the text
    is `general`. Default 0.0."""


ScoreMode = Literal["strict", "balanced", "recall"]


class LanguageCuts(TypedDict, total=False):
    """An L1 model's cuts for texts of one language."""
    detect_threshold: float
    clear_threshold: float


class L1ModuleFile(TypedDict):
    """A packed module file of an L1 model (`kind: fasttext_module`), pinned by its sha256."""
    path: str
    sha256: str


class L1ModelConfig(TypedDict):
    """A module's L1 text model: a built-in model by name (`builtin`) or a
    pinned release (`bundle_dir` with `manifest_sha256`); cuts on its logit scale."""
    builtin: NotRequired[str]
    bundle_dir: NotRequired[str]
    manifest_sha256: NotRequired[str]
    detect_threshold: NotRequired[float]
    clear_threshold: NotRequired[float]
    clear_enabled: NotRequired[bool]
    languages: NotRequired[dict[str, LanguageCuts]]
    """Cuts per text language (e.g. `de`); they take precedence over the two cuts above."""
    # The model's own cuts the cuts above override: `calibrated` (0.1 % / 1 % false positives), or for the built-in
    # `instruction_injection` model `wolf` (the default where Wolf runs behind it) and the opt-in `wolf_hard` and
    # `fast` (the calibrated cuts, but read in chunks in front of Wolf).
    cuts: NotRequired[Literal["calibrated", "wolf", "wolf_hard", "fast"]]
    modules: NotRequired[dict[str, L1ModuleFile]]
    """The model's modules by name: value tables for one text kind each, which
    L1 `profile` gates pick (`module`); 256 KiB of memory each."""


class ModuleConfig(TypedDict, total=False):
    """One module's cascade settings; heuristic cuts on its 0..1 rule score."""
    detect_threshold: float | None
    clear_threshold: float | None
    l1_model: L1ModelConfig | None


# Conditional gates and the L3 worker policy of the gate schema (Rust
# `cascade::gates`); key names follow the Rust types.

MetadataCondition = TypedDict("MetadataCondition", {
    "path": Required[str],
    "equals": object,
    "in": list[object],
    "exists": bool,
}, total=False)
"""Predicate over a dotted path in request metadata."""


class ResultCondition(TypedDict, total=False):
    """Predicate over a completed pipeline result of the request (L1, L2 and
    the L3 answers decided before), or of `level` only."""
    pipeline: Required[str]
    classes: list[str]
    min_confidence: float
    level: Level


GateExpression = TypedDict("GateExpression", {
    "all": list["GateExpression"],
    "any": list["GateExpression"],
    "not": "GateExpression",
    "metadata": MetadataCondition,
    "result": ResultCondition,
    "text_kind": list[TextKind],
}, total=False)
"""Exactly one key: a recursive expression over request metadata and
completed results."""

L3ClusteringStrategy = Literal["disabled", "rank_only", "representative", "verify_representative"]
# The request-wide `l3_policy.early_exit` is each pipeline's default: `class_stable` means
# `head_stable`. A pipeline's own `pipelines.<name>.early_exit` overrides it.
L3EarlyExitMode = Literal["disabled", "class_stable"]
L3PipelineEarlyExit = Literal["disabled", "head_stable"]
L3ProgressMode = Literal["disabled", "progress", "provisional"]


class L3AggregationStrategy(TypedDict, total=False):
    """`positive_class` and `threshold` for `any_positive_or_highest`,
    `threshold` for `highest_risk_above_threshold_or_confidence`."""
    type: Required[Literal[
        "any_positive_or_highest",
        "highest_risk_above_threshold_or_confidence",
        "majority_vote_or_highest",
    ]]
    positive_class: str
    threshold: float


class L3PipelinePolicy(TypedDict, total=False):
    """Per-pipeline overrides for L3 chunk execution."""
    clustering: L3ClusteringStrategy
    representatives_per_cluster: int
    verify_representatives_per_cluster: int
    min_cluster_similarity: float
    max_cluster_size: int
    aggregation: L3AggregationStrategy
    early_exit: L3PipelineEarlyExit


class ProfileAction(TypedDict):
    """`action` of an L1 gate that sets its category's L1 model cuts."""
    profile: L1Profile


class ConditionalPipelineGate(TypedDict, total=False):
    """One conditional gate: enables the level for `pipeline` (every
    pipeline when absent) when `when` matches, or with `l3_policy` applies
    that policy instead. At L1 it gates the category's L1 model (the rules
    always run), or with `action: {"profile": ...}` (level `L1` with a
    pipeline) sets that model's cuts while `when` matches.
    `action: "cancel_l3"` (level `L3` only) cancels the request's L3 work of
    `pipeline` that has not answered yet once `when` matches."""
    level: Required[Literal["L1", "L2", "L3", "l1", "l2", "l3"]]
    pipeline: str
    when: Required[GateExpression]
    action: Literal["allow", "cancel_l3"] | ProfileAction
    l3_policy: L3PipelinePolicy


class L3SchedulerPolicy(TypedDict, total=False):
    """Ark's L3 worker policy; each key overrides its default. Core runs no L3
    worker: it accepts `l3_policy` and ignores it."""
    priority: list[str]
    ttl_ms: dict[str, int]
    estimated_cost_ms: dict[str, int]
    fairness_quantum_ms: int
    max_wait_ms: int
    early_exit: L3EarlyExitMode
    progress: L3ProgressMode
    clustering: L3ClusteringStrategy
    representatives_per_cluster: int
    verify_representatives_per_cluster: int
    min_cluster_similarity: float
    max_cluster_size: int
    pipelines: dict[str, L3PipelinePolicy]


class LongTextConfig(TypedDict, total=False):
    """How the L1 models read a text longer than one L3 window: they also score
    windows of `l1_window_tokens` (overlapping by `l1_overlap_tokens`), and L3
    reads an `l3_window_tokens` window around each window L1 is not clear of (at
    most `max_l3_windows`, highest score first) instead of the whole text; the
    windows never decide on their own. Defaults: on, 128, 64, 512, 1."""
    enabled: bool
    l1_window_tokens: int
    l1_overlap_tokens: int
    l3_window_tokens: int
    max_l3_windows: int


class CascadeConfig(TypedDict, total=False):
    """The cascade's settings (it always runs): per-module L1 cuts and L1 models. The
    levels that run are the gate keys `max_level`, `l1`, `l2`, `l3` and `conditional`."""
    modules: dict[str, ModuleConfig]
    long_text: LongTextConfig


class ScanGates(TypedDict, total=False):
    """The one gate type (rules, models, modes, `explain` and the layer keys):
    top-level keys of the Core `ScannerConfig`, of Ark's config and Ark's
    `execution_gates`. Core scans read `conditional` gates with the
    `metadata` of `Scanner.scan` and run no L3 worker, so they ignore
    `l3_policy`."""
    rules: dict[str, bool]
    models: dict[str, bool]
    pii_mode: ScoreMode
    dlp_mode: ScoreMode
    injection_mode: ScoreMode
    jailbreak_mode: ScoreMode
    prompt_extraction_mode: ScoreMode
    tool_poisoning_mode: ScoreMode
    agent_config_tampering_mode: ScoreMode
    memory_poisoning_mode: ScoreMode
    exfiltration_mode: ScoreMode
    unsafe_action_mode: ScoreMode
    resource_exhaustion_mode: ScoreMode
    resource_exhaustion_count_threshold: int
    threat_points_acceptance: float
    harmful_content_mode: ScoreMode
    toxic_language_mode: ScoreMode
    explain: bool
    l1: bool
    l2: bool
    l3: bool
    conditional: list[ConditionalPipelineGate]
    l3_policy: L3SchedulerPolicy
    cascade: CascadeConfig | None


class DynamicPiiResultCondition(TypedDict):
    """Matches when `pipeline`'s final result is one of `classes` (the deprecated key `results`
    still reads)."""

    pipeline: str
    classes: list[str]


class DynamicPiiConditionalLabels(TypedDict):
    labels: list[str]
    when: DynamicPiiResultCondition


class DynamicPiiConditionalExperts(TypedDict):
    experts: list[str]
    when: DynamicPiiResultCondition


class DynamicPiiAssignment(TypedDict):
    expert: str
    tag: str


class DynamicPiiRequest(TypedDict):
    """`scan(dynamic_pii=...)`: the `dynamic-pii` labels, thresholds and
    mGLiNERx experts of one scan, replacing the config's (`labels` at most
    30). `experts` unset keeps the config's; a scan's experts must be ones
    the scanner loads (its `experts` and `conditional_experts`). `assignments`
    (label -> expert and BIO tag) replace the match by name. Input limits,
    windows and timeouts stay the config's."""

    labels: list[str]
    threshold: NotRequired[float]
    label_thresholds: NotRequired[dict[str, float]]
    conditional_labels: NotRequired[list[DynamicPiiConditionalLabels]]
    experts: NotRequired[list[str]]
    conditional_experts: NotRequired[list[DynamicPiiConditionalExperts]]
    assignments: NotRequired[dict[str, DynamicPiiAssignment]]


class DynamicPiiConfig(TypedDict, total=False):
    """The config's `dynamic_pii`: mGLiNERx's labels and thresholds (0 to 1), the experts it
    loads (none by default: the shared span head alone; `models: {"mglinerx:<id>": False}`
    leaves one out), the conditional rules, its input limit and windows, and its pool settings
    (`execution`, the same as every L3 model's)."""

    labels: list[str]
    threshold: float
    label_thresholds: dict[str, float]
    conditional_labels: list[DynamicPiiConditionalLabels]
    experts: list[str]
    conditional_experts: list[DynamicPiiConditionalExperts]
    assignments: dict[str, DynamicPiiAssignment]
    max_text_bytes: int
    chunk_size_words: int
    chunk_overlap_words: int
    execution: L3PoolOptions
    timeout_ms: int
    timeout_per_chunk_ms: int
    max_timeout_ms: int


class ScannerConfig(ScanGates, total=False):
    """The Core scanner's config; Ark's config is this config plus Ark's keys."""
    # empty only for a verdict-only scanner (`shell` and/or `tool`): no text rules, `scan` is an error
    categories: list[NativeCategory]
    max_level: Level
    max_input_bytes: int | None
    max_findings: int | None
    cache_root: str
    download: Literal["never", "missing"]
    download_categories: list[str] | None
    download_timeout_ms: int
    execution_backend: Literal["auto", "cpu", "gpu", "coreml", "cuda", "directml", "tensorrt"]
    onnx_runtime: OnnxRuntimeOptions
    wolf: WolfConfig | None
    tiger_guard: TigerGuardConfig | None
    shell: ShellConfig | None
    tool: ToolConfig | None
    routing: RoutingConfig
    dynamic_pii: DynamicPiiConfig
    l3_ttl_secs: int
    """Idle seconds before mGLiNERx unloads; -1 keeps it loaded. Unset reads
    `PATRONUS_L3_TTL_SECS` (default 300)."""




class AssetReadiness(TypedDict):
    """`asset_readiness(config)`: whether the model files a config needs are in
    place and verified; `error` says what is missing or wrong."""

    ready: bool
    error: str | None


class ModelPaths(TypedDict, total=False):
    """`model_paths(config)`: the model cache root (`None` without one) and the
    bundle directory or block file of each configured model."""

    cache_root: Required[str | None]
    wolf: str
    tiger_guard: str
    shell: str
    tool: str
    routing: str
    mglinerx: str
