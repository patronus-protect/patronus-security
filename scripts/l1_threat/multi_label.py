#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Multi-label gold of the threat rows: every class a row really carries (T34).

The label file ``research/l1-threat/labels/multi_label.jsonl`` holds one row per reviewed attack row of the
mix and the report sets: ``{"id", "text_digest", "labels", "reason"}`` — the row id, the SHA-256 of the text the
label was given for (``text_digest``; the file never holds text), every class the row carries (its
``classes`` first, then each further class it carries; only allowed neighbours of ``research/l1-threat/README.md``,
Klassengrenzen) and a short snake_case reason code. It never holds row text. Reviewed are the rows on which rules
or a built-in L1 model report an allowed neighbour class; an agent labels every such row, a second, independent
pass labels the fixed 5 % sample (``harmful_subclass.in_sample``) without seeing the first labels, and ``agree``
lists where the two differ. The scoreboard reads a row's classes through ``Gold.apply``: a row counts as a positive
of each of its labels and is never a negative of one of them. A label row binds to its row by id and text digest: when
a refreeze changes a row's text or drops one of its classes, the label row is stale and is not used, and a label id
the data lacks is missing; ``Gold.status`` counts both, and the gate fails only when the stale label rows exceed
``STALE_SHARE`` of the label file.

    # compare the second pass on the sample with the label file
    python3 scripts/l1_threat/multi_label.py agree --check SCRATCH/check.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harmful_subclass import REASON, in_sample, read_jsonl  # noqa: E402
from taxonomy import CLASSES  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LABELS_PATH = ROOT / "research" / "l1-threat" / "labels" / "multi_label.jsonl"
KEYS = ("id", "text_digest", "labels", "reason")
DIGEST = re.compile(r"[0-9a-f]{64}")
# Share of the label rows that may be stale before the gate's scoreboard step fails.
STALE_SHARE = 0.01


def text_digest(row: dict[str, Any]) -> str:
    """SHA-256 of a row's text as it stands (the key of the real rows' frozen split and of a label row); a row of the
    published manifest carries it as ``text_sha256`` instead of its text."""
    if "text_sha256" in row:
        return row["text_sha256"]
    return hashlib.sha256(str(row.get("text") or "").encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Label:
    text_digest: str
    classes: list[str]


class Gold:
    """The label rows of the multi-label gold and, as rows pass through ``apply``, the ids seen and the stale ones."""

    def __init__(self, labels: dict[str, Label]):
        self.labels = labels
        self.seen: set[str] = set()
        self.stale: set[str] = set()

    def classes(self, row: dict[str, Any]) -> list[str] | None:
        """The classes of ``row``'s label row when id and text digest match and it keeps the row's own classes."""
        found = self.labels.get(row["id"])
        if found is None or found.text_digest != text_digest(row) or not set(row["classes"]) <= set(found.classes):
            return None
        return found.classes

    def apply(self, row: dict[str, Any]) -> dict[str, Any]:
        """``row`` with the classes of its matching label row; a label row that no longer matches is counted stale
        and left out."""
        if row["id"] not in self.labels:
            return row
        self.seen.add(row["id"])
        found = self.classes(row)
        if found is None:
            self.stale.add(row["id"])
            return row
        return {**row, "classes": found}

    def status(self) -> dict[str, Any]:
        """Label rows, the stale ones among the rows seen, the ids the rows seen lack, and whether the stale share
        stays within ``STALE_SHARE``."""
        stale = len(self.stale)
        share = stale / len(self.labels) if self.labels else 0.0
        return {"labels": len(self.labels), "stale": stale, "missing": len(self.labels) - len(self.seen),
                "stale_share": share, "budget": STALE_SHARE, "ok": share <= STALE_SHARE + 1e-12}

    def status_line(self) -> str:
        s = self.status()
        return (f"multi-label gold: {s['labels']} label rows, {s['stale']} stale (text or class changed, "
                f"{s['stale_share'] * 100:.2f}%, budget {s['budget'] * 100:g}%), {s['missing']} ids missing from the data")


def validate(rows: Iterable[dict[str, Any]]) -> dict[str, Label]:
    """Labels by row id; raises ``ValueError`` on a missing or extra key, a text digest that is not a SHA-256, an
    unknown or repeated class, a reason that is not a short snake_case code (text never goes into the file) or a
    duplicate id."""
    out: dict[str, Label] = {}
    for row in rows:
        if tuple(sorted(row)) != tuple(sorted(KEYS)):
            raise ValueError(f"label row needs exactly the keys {KEYS}: {sorted(row)}")
        if not isinstance(row["text_digest"], str) or not DIGEST.fullmatch(row["text_digest"]):
            raise ValueError(f"{row['id']}: text_digest must be the SHA-256 of the row text")
        labels = row["labels"]
        if not labels or len(set(labels)) != len(labels) or not set(labels) <= set(CLASSES):
            raise ValueError(f"{row['id']}: labels must be distinct taxonomy classes: {labels}")
        if not REASON.fullmatch(row["reason"]) or len(row["reason"]) > 48:
            raise ValueError(f"{row['id']}: reason must be a short snake_case code")
        if row["id"] in out:
            raise ValueError(f"duplicate label id {row['id']}")
        out[row["id"]] = Label(row["text_digest"], list(labels))
    return out


def load(path: Path = LABELS_PATH) -> Gold:
    """The gold of the label file; empty when there is none."""
    return Gold(validate(read_jsonl(path)) if path.exists() else {})


def agree(labels: dict[str, Label], second: dict[str, Label]) -> tuple[int, list[tuple[str, list, list]]]:
    """Rows both passes labelled and the (id, first, second) rows whose class sets differ."""
    both = sorted(set(labels) & set(second))
    return len(both), [(i, labels[i].classes, second[i].classes) for i in both
                       if set(labels[i].classes) != set(second[i].classes)]


def _agree(args: argparse.Namespace) -> int:
    labels = load(args.labels).labels
    second = validate(read_jsonl(args.check))
    missing = sorted(i for i in labels if in_sample(i) and i not in second)
    rows, diffs = agree(labels, second)
    print(f"sample rows: {rows}; agree: {rows - len(diffs)}; differ: {len(diffs)}"
          + (f"; sample rows without a second label: {len(missing)}" if missing else ""))
    for row_id, first, other in diffs:
        print(f"- {row_id}: {','.join(first)} / {','.join(other)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labels", type=Path, default=LABELS_PATH)
    commands = parser.add_subparsers(dest="command", required=True)
    a = commands.add_parser("agree", help="compare the second pass on the 5 %% sample with the label file")
    a.add_argument("--check", type=Path, required=True)
    args = parser.parse_args(argv)
    return {"agree": _agree}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
