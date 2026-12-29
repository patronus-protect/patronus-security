# SPDX-License-Identifier: MIT
"""The one place that talks to Patronus Ark Core: build the scanner, find and mask findings."""
from collections.abc import Sequence
from typing import Any, Literal, get_args

from patronus_ark_core import EvidenceSpan, ScanReport, redact
from patronus_ark_core.presets import privacy_config

from .shared.scanning import Detector

Category = Literal["pii", "dlp"]
DEFAULT_CATEGORIES: tuple[Category, ...] = get_args(Category)
DEFAULT_REPLACEMENT = "[{label}]"


class Finder:
    """Finds personal data (`pii`) and secrets (`dlp`) with the rules of Ark Core, on the local CPU, and with
    `dynamic_labels` what they name, with the model mGLiNERx.

    The scanner is built on the first call, or by `warm_up()`, and shared with every other privacy component and hook
    of the same configuration.
    """

    def __init__(
        self, categories: Sequence[str], replacement: str = DEFAULT_REPLACEMENT, *,
        dynamic_labels: Sequence[str] = (), dynamic_experts: Sequence[str] = (), dynamic_threshold: float | None = None,
        dynamic_label_thresholds: dict[str, float] | None = None,
        scanner_config: dict[str, Any] | None = None, timeout_ms: int | None = None,
    ) -> None:
        dynamic = {"labels": dynamic_labels or None, "experts": dynamic_experts or None, "threshold": dynamic_threshold,
                   "label_thresholds": dynamic_label_thresholds or None}
        # Only what is set: Ark Core 0.2.2 does not know these settings.
        config = privacy_config(categories, overrides=scanner_config,
                                **{name: value for name, value in dynamic.items() if value is not None})
        self.categories: list[Category] = list(categories)  # type: ignore[arg-type]
        self.replacement = replacement
        self.dynamic: dict[str, Any] = {
            "dynamic_labels": list(dynamic_labels), "dynamic_experts": list(dynamic_experts),
            "dynamic_threshold": dynamic_threshold, "dynamic_label_thresholds": dynamic_label_thresholds}
        self.scanner_config = scanner_config
        self._detector = Detector(config, timeout_ms)  # type: ignore[arg-type]

    def init_parameters(self) -> dict[str, Any]:
        """The init parameters of the component or hook that holds this finder, except `replacement`."""
        return {"categories": self.categories, **self.dynamic, "scanner_config": self.scanner_config,
                "timeout_ms": self._detector.timeout_ms}

    def warm_up(self) -> None:
        self._detector.warm_up()

    @staticmethod
    def _spans(report: ScanReport) -> list[tuple[str, EvidenceSpan]]:
        return [(result["category"], span) for result in report["native"] for span in result["evidence_spans"]]

    def find(self, text: str) -> list[tuple[str, EvidenceSpan]]:
        """(category, span) of every finding in `text`, in report order."""
        return self._spans(self._detector.scan(text))

    def mask(self, text: str) -> tuple[str, list[str]]:
        """`text` with every finding replaced, and the labels found."""
        report = self._detector.scan(text)
        labels = [span["label"] for _, span in self._spans(report)]
        if not labels:
            return text, labels
        # Personal data, secrets and mGLiNERx's findings, also when `scanner_config` added their category.
        return redact(text, report, replacement=self.replacement), labels
