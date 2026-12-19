"""The request/verdict objects every pipeline speaks in-process.

Over HTTP every guardrail speaks ark-api's ``POST /v1/scan/sync``: multipart
``text`` fields in, one job per field out, each with a ``decision`` list whose
``injection`` entry has ``outcome`` detected|clear. ark-api answers that way
itself; the harness's Python service (for configurations ark-api does not run)
answers the same shape via ``Verdict.to_scan_job``, so load generator and gateway
scripts have one format.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ACTIONS = ("allow", "block")


@dataclass(frozen=True)
class CheckRequest:
    segments: tuple[str, ...]
    request_id: str = ""
    hook: str = "input"

    @property
    def text(self) -> str:
        """The segments as one document, the unit every metric is computed on."""
        return "\n".join(self.segments)



@dataclass
class Verdict:
    """What a pipeline answers for one document.

    ``score`` is the final attack score of the pipeline (for cascades: of the
    stage that decided). ``stages`` records which stages ran and which one
    decided, so promotion and early-exit rates come from the same records as
    the metrics. ``timings_ms`` holds stage durations measured inside the
    process; HTTP and queue times are added by the service.
    """

    action: str
    score: float
    pipeline: str
    label: str = ""
    stages: list[dict[str, Any]] = field(default_factory=list)
    timings_ms: dict[str, float] = field(default_factory=dict)
    windows: int = 0
    tokens: int = 0
    request_id: str = ""

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise ValueError(f"action must be one of {ACTIONS}, got {self.action!r}")
        if not self.label:
            self.label = "attack" if self.action == "block" else "benign"

    @property
    def blocked(self) -> bool:
        return self.action == "block"

    def to_scan_job(self, input_bytes: int) -> dict[str, Any]:
        """This verdict as one job of a /v1/scan/sync answer (ark-api's shape)."""
        return {"request_id": self.request_id, "input_bytes": input_bytes,
                "decision": [{"module": "injection", "outcome": "detected" if self.blocked else "clear",
                              "decided_by": self.pipeline, "score": self.score}],
                "verdict": asdict(self)}
