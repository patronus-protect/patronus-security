# SPDX-License-Identifier: MIT OR Apache-2.0
"""Replace the findings of a scan report in the scanned text."""
from collections.abc import Iterable

from .types import NativeCategory, ScanReport


def redact(
    text: str,
    report: ScanReport,
    *,
    categories: Iterable[NativeCategory] = ("pii", "dlp"),
    replacement: str = "[{label}]",
) -> str:
    """Return `text` with every evidence span of `categories` replaced by `replacement`.

    `report` must come from scanning exactly `text`. `replacement` is formatted with the span's
    `label`. Overlapping spans become one replacement with the label of the span that starts
    first (the longer one on a tie), so no finding is left half visible.
    """
    wanted = set(categories)
    spans = sorted(
        (span for result in report["native"] if result["category"] in wanted
         for span in result["evidence_spans"]),
        key=lambda span: (span["start_char"], -span["end_char"]),
    )
    parts, end = [], 0
    for span in spans:
        if span["start_char"] < end:
            end = max(end, span["end_char"])
            continue
        parts += [text[end:span["start_char"]], replacement.format(label=span["label"])]
        end = span["end_char"]
    parts.append(text[end:])
    return "".join(parts)
