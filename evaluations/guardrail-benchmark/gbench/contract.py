"""The request/verdict objects every pipeline speaks in-process (`gbench quality`).

Over HTTP the guardrail is ark-api, which speaks ``POST /v1/scan/sync``: multipart ``text`` fields in, one job per
field out, each with a ``decision`` list whose ``injection`` entry has ``outcome`` detected|clear.
"""
from __future__ import annotations

from dataclasses import dataclass, field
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
    process.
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
