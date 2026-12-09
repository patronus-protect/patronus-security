# SPDX-License-Identifier: MIT OR Apache-2.0
"""Replace the findings of a scan report in the scanned text."""
from collections.abc import Iterable

from . import _patronus_ark_core
from .types import NativeCategory, ScanReport


def redact(
    text: str,
    report: ScanReport,
    *,
    categories: Iterable[NativeCategory] = ("pii", "dlp"),
    replacement: str = "[{label}]",
) -> str:
    """Return `text` with every evidence span of `categories` replaced by `replacement`.

    `report` must come from scanning exactly `text`; otherwise `ValueError`. `{label}` in
    `replacement` stands for the span's label. Overlapping spans become one replacement with the
    label of the span that starts first (the longer one on a tie), so no finding is left half
    visible.
    """
    return _patronus_ark_core.redact(text, report["native"], list(categories), replacement)
