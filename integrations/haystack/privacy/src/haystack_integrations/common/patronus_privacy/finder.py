# SPDX-License-Identifier: MIT
"""The one place that talks to Patronus Ark Core: build the scanner, find and mask findings."""
from collections.abc import Sequence
from typing import Any, Literal, get_args

from patronus_ark_core import EvidenceSpan, Scanner, redact
from patronus_ark_core.presets import check_classes

from .shared.scanning import scanner

Category = Literal["pii", "dlp"]
DEFAULT_CATEGORIES: tuple[Category, ...] = get_args(Category)
DEFAULT_REPLACEMENT = "[{label}]"


class Finder:
    """Finds personal data (`pii`) and secrets (`dlp`) with the rules of Ark Core, on the local CPU.

    The scanner is built on the first call, or by `warm_up()`, and shared with every other privacy component and hook
    of the same categories.
    """

    def __init__(self, categories: Sequence[str], replacement: str = DEFAULT_REPLACEMENT) -> None:
        self.categories: list[Category] = check_classes(  # type: ignore[assignment]
            categories, DEFAULT_CATEGORIES, name="categories")
        self.replacement = replacement
        self._scanner: Scanner | None = None

    def warm_up(self) -> None:
        if self._scanner is None:
            self._scanner = scanner({"categories": self.categories})

    def _report(self, text: str) -> Any:
        self.warm_up()
        return self._scanner.scan(text)  # type: ignore[union-attr]

    @staticmethod
    def _spans(report: Any) -> list[tuple[str, EvidenceSpan]]:
        return [(result["category"], span) for result in report["native"] for span in result["evidence_spans"]]

    def find(self, text: str) -> list[tuple[str, EvidenceSpan]]:
        """(category, span) of every finding in `text`, in report order."""
        return self._spans(self._report(text))

    def mask(self, text: str) -> tuple[str, list[str]]:
        """`text` with every finding replaced, and the labels found."""
        report = self._report(text)
        labels = [span["label"] for _, span in self._spans(report)]
        if not labels:
            return text, labels
        return redact(text, report, categories=self.categories, replacement=self.replacement), labels
