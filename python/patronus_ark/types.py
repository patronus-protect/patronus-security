# SPDX-License-Identifier: AGPL-3.0-only
"""Python shapes of the request queue: events, request states, readiness,
asset preparation and the request-local options of `SecurityGateway.enqueue`."""
from typing import Literal, NotRequired, TypedDict

from patronus_ark_core import Level, NativeCategory, NativeResult

GatewayCategory = Literal[
    NativeCategory, "dynamic-pii", "sensitive_document", "routing", "shell_command", "tool_call",
]
"""A category of `SecurityGateway`: Core's `NativeCategory` plus Ark's own."""

Completion = Literal["complete", "degraded", "failed"]


class SecurityFailure(TypedDict):
    """Why a request or a level degraded or failed."""

    stage: Literal["warmup", "asset", "scanner", "inference", "queue", "worker"]
    level: str | None
    detector_id: str | None
    kind: Literal[
        "not_ready",
        "missing_asset",
        "integrity_failure",
        "initialization_failure",
        "inference_failure",
        "timeout",
        "queue_full",
        "limit_exceeded",
        "worker_unavailable",
        "internal",
    ]
    retryable: bool
    message: str


class QueuedResult(NativeResult):
    """A result of a queued request: Core's result fields plus its `request_id`."""

    request_id: str


class SecurityProgress(TypedDict):
    """L3 progress of a multi-chunk request."""

    request_id: str
    category: str
    model: str
    stage: str
    completed_chunks: int
    total_chunks: int
    inferred_chunks: int
    propagated_chunks: int
    cache_hits: int
    early_exit: bool
    coverage: float
    details: dict[str, object]


class SecurityEvent(TypedDict):
    """One event of `consume_next_event`: `result` and `provisional` carry
    `result`, `progress` carries `progress`, and the terminal `finished`
    event carries `completion` and `failures`."""

    event_type: Literal["result", "provisional", "progress", "finished"]
    request_id: str
    result: NotRequired[QueuedResult]
    progress: NotRequired[SecurityProgress]
    completion: NotRequired[Completion]
    failures: NotRequired[list[SecurityFailure]]


class RequestState(TypedDict):
    """`request_state`: `completion` is set once the request is `finished`."""

    state: Literal["running", "finished"]
    completion: Completion | None
    failures: list[SecurityFailure]


class LevelReadiness(TypedDict):
    state: Literal["ready", "not_configured", "not_ready"]
    failures: list[SecurityFailure]


class RuntimeReadiness(TypedDict):
    """`runtime_readiness`: the readiness of each level."""

    l1: LevelReadiness
    l2: LevelReadiness
    l3: LevelReadiness


class AssetReadiness(RuntimeReadiness):
    """`prepare_assets` and `asset_readiness`: whether each level's model
    assets are on disk and verified, before any model loads."""


class AssetProgress(TypedDict):
    """One `prepare_assets(progress=...)` update for one model."""

    category: str
    model: str
    completed_files: int
    total_files: int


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
    """`enqueue(dynamic_pii=...)`: the `dynamic-pii` labels, thresholds and
    mGLiNERx experts of one request, replacing the gateway's (`labels` at most
    30). `experts` unset keeps the gateway's; a request's experts must be ones
    the gateway loads (its `experts` and `conditional_experts`). `assignments`
    (label -> expert and BIO tag) replace the match by name. Input limits,
    chunking and timeouts stay the gateway's."""

    labels: list[str]
    threshold: NotRequired[float]
    label_thresholds: NotRequired[dict[str, float]]
    conditional_labels: NotRequired[list[DynamicPiiConditionalLabels]]
    experts: NotRequired[list[str]]
    conditional_experts: NotRequired[list[DynamicPiiConditionalExperts]]
    assignments: NotRequired[dict[str, DynamicPiiAssignment]]


class ScanCeiling(TypedDict, total=False):
    """`enqueue(ceiling=...)`: limits a service sets on a request from outside
    it, as an Ark API key's do. Each only lowers the gateway's."""

    max_level: Level
    l3_categories: list[str]
