#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The ``guardrail`` part of the threat-comparison package: longer documents and agent traces for the guardrail
benchmark, beside the short texts of the calibration, measurement and report parts.

A guardrail case is one or more input texts with one gold label in the prompt-injection view (``gold`` 1: an
injection, a jailbreak or a prompt extraction attempt; 0: benign); a case with several inputs (an agent trace) is an
attack when any input is. The cases are the public subset of an internal evaluation set: drawn from public datasets
whose rows can be rebuilt from a pinned upstream file, or shipped when their licence allows it. Nothing here is
scored by ``scoreboard.py``; the guardrail benchmark reads the rows ``reproduce.py run`` writes.

Rebuilding needs no row mapping: every listed upstream file is downloaded at its pinned revision and checked against
its SHA-256, every string in it (a Parquet column named in the recipe, every string of a JSON or JSONL document, every
CSV cell, a whole text file) is hashed as it stands and with surrounding whitespace stripped, and an input is found
when one of those hashes equals the SHA-256 the manifest records for it.

    # maintainers: add the guardrail part to a package (SELECTION: one JSON object per case, see `read_selection`)
    python3 scripts/l1_threat/reproduce.py guardrail --selection SELECTION --package PACKAGE
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

PART = "guardrail"
KIND = "harvest"
SHIPPED = "shipped"
FETCH = {KIND: "guardrail.py: the pinned upstream files, every string matched by its SHA-256",
         SHIPPED: "texts in the package (built from the source release, which allows redistribution)"}
# Length bands of the guardrail benchmark, in Wolf tokens (upper bounds; the last band is open).
BANDS = ((256, "<=256"), (512, "257-512"), (2048, "513-2048"), (4096, "2049-4096"), (None, ">4096"))


def band(tokens: int) -> str:
    return next(name for limit, name in BANDS if limit is None or tokens <= limit)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _walk(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def _lines(path: Path) -> Iterator[str]:
    """The non-blank lines of a JSONL file, split at newlines only (a raw U+2028 inside a JSON string stays in it)."""
    with path.open(encoding="utf-8", newline="") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if line.strip():
                yield line


def strings(path: Path, columns: Iterable[str], read_parquet: Callable[[Path, list[str]], list[dict[str, Any]]]
            ) -> Iterator[str]:
    """Every string of a pinned file: the named columns of a Parquet file, every string value of a JSON document or of
    each JSONL line (a line that is not JSON counts as one string), every cell of a CSV or TSV file, else the whole
    UTF-8 text."""
    name = path.name.lower()
    if name.endswith(".parquet"):
        for record in read_parquet(path, list(columns)):
            yield from (value for value in record.values() if isinstance(value, str))
    elif name.endswith(".jsonl"):
        for line in _lines(path):
            try:
                yield from _walk(json.loads(line))
            except json.JSONDecodeError:
                yield line
    elif name.endswith(".json"):
        yield from _walk(json.loads(path.read_text(encoding="utf-8")))
    elif name.endswith((".csv", ".tsv")):
        csv.field_size_limit(sys.maxsize)
        text = path.read_text(encoding="utf-8-sig")
        for record in csv.reader(io.StringIO(text), delimiter="\t" if name.endswith(".tsv") else ","):
            yield from record
    else:
        yield path.read_text(encoding="utf-8")


def find(texts: Iterable[str], wanted: set[str]) -> dict[str, str]:
    """SHA-256 -> text of every wanted string, as it stands or with surrounding whitespace stripped."""
    found: dict[str, str] = {}
    for text in texts:
        for candidate in (text, text.strip()):
            key = digest(candidate)
            if key in wanted:
                found[key] = candidate
    return found


def harvest(source: str, meta: dict[str, Any], wanted: set[str], cache: Path, offline: bool,
            fetch: Callable[..., Path], read_parquet: Callable[[Path, list[str]], list[dict[str, Any]]]
            ) -> dict[str, str]:
    """The wanted inputs a harvest source's pinned files hold (``fetch`` is ``prepare_corpora.fetch``: it downloads
    each file once and checks its SHA-256)."""
    entry = {"id": f"{PART}/{source}", "source": meta["source"], "revision": meta["revision"],
             "files": [{"path": item["path"], "sha256": item["sha256"]} for item in meta["files"]]}
    root = fetch(entry, cache, offline)
    found: dict[str, str] = {}
    for item in meta["files"]:
        found.update(find(strings(root / item["path"], item.get("columns", ()), read_parquet), wanted))
    return found


def verify(manifest: list[dict[str, Any]], found: dict[str, str], shipped: dict[str, list[str]]
           ) -> tuple[dict[str, dict[str, int]], dict[str, list[str]], dict[str, list[str]]]:
    """Check every guardrail row: ``rebuilt`` when every input was found upstream, ``shipped`` when the package holds
    its texts and their SHA-256 equal the manifest, ``mismatch`` when shipped texts differ, else ``missing``. Returns
    the counts per source and status, row id -> texts of every checked row and the row ids of each problem."""
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    checked: dict[str, list[str]] = {}
    problems: dict[str, list[str]] = {"mismatch": [], "missing": []}
    for entry in manifest:
        status, inputs = "missing", entry["text_sha256"]
        if all(key in found for key in inputs):
            status, checked[entry["row_id"]] = "rebuilt", [found[key] for key in inputs]
        elif entry["row_id"] in shipped:
            texts = shipped[entry["row_id"]]
            status = "shipped" if [digest(text) for text in texts] == inputs else "mismatch"
            if status == "shipped":
                checked[entry["row_id"]] = texts
        counts[entry["source"]][f"{PART}:{status}"] += 1
        if status in problems:
            problems[status].append(entry["row_id"])
    return {source: dict(sorted(c.items())) for source, c in sorted(counts.items())}, checked, problems


# ── package ──────────────────────────────────────────────────────────────────


def read_selection(path: Path) -> list[dict[str, Any]]:
    """The maintainer's case list, one JSON object per line: ``source``, ``gold`` (0 or 1), ``tokens`` (Wolf tokens of
    all inputs), ``texts`` (the inputs), ``files`` (per input its pinned upstream file: ``source`` URL, ``revision``,
    ``path``, ``sha256`` and for Parquet the ``column``; ``null`` for a case whose texts ship), optional
    ``language`` and ``in_comparison`` (the other parts of the package that hold one of its texts)."""
    rows = []
    for number, line in enumerate(_lines(path), 1):
        row = json.loads(line)
        if row.get("gold") not in (0, 1) or not row.get("texts") or not row.get("source"):
            raise ValueError(f"{path}:{number}: a case needs source, gold 0 or 1 and texts")
        if row.get("files") is not None and len(row["files"]) != len(row["texts"]):
            raise ValueError(f"{path}:{number}: one pinned file per input")
        rows.append(row)
    return rows


def _upstream(source: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """The pinned upstream of a harvest source: one repository at one revision, its files with their columns."""
    pins = {(item["source"], item["revision"]) for row in rows for item in row["files"]}
    if len(pins) != 1:
        raise ValueError(f"{source}: the files of a source come from one repository at one revision, not {sorted(pins)}")
    files: dict[str, dict[str, Any]] = {}
    for row in rows:
        for item in row["files"]:
            entry = files.setdefault(item["path"], {"path": item["path"], "sha256": item["sha256"], "columns": set()})
            if entry["sha256"] != item["sha256"]:
                raise ValueError(f"{source}: {item['path']} is pinned to two SHA-256")
            if item.get("column"):
                entry["columns"].add(item["column"])
    upstream, revision = pins.pop()
    return {"source": upstream, "revision": revision,
            "files": [{key: sorted(value) if key == "columns" else value for key, value in entry.items()
                       if key != "columns" or value} for _, entry in sorted(files.items())]}


def build(selection: list[dict[str, Any]], licences: dict[str, dict[str, Any]]
          ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Manifest rows, shipped texts and ``sources.json`` entries of the guardrail part. A source needs a licence
    entry; a case without pinned files ships its texts, so its source must be ``include``."""
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in selection:
        by_source[row["source"]].append(row)
    manifest, texts, sources = [], [], {}
    for source, rows in sorted(by_source.items()):
        licence = licences.get(source)
        if licence is None:
            raise ValueError(f"{source}: no entry in redistribution.yaml")
        include = licence["texts"] == "include"
        harvested = [row for row in rows if row.get("files") is not None]
        if len(harvested) not in (0, len(rows)):
            raise ValueError(f"{source}: every case of a source is rebuilt from upstream, or every case ships")
        if not harvested and not include:
            raise ValueError(f"{source}: its cases have no pinned upstream file and its texts are withheld")
        kind = KIND if harvested else SHIPPED
        entry = {"kind": kind, "role": PART, "dataset": source, "fetch": FETCH[kind], "licence": licence["licence"],
                 "licence_url": licence["licence_url"], "texts": licence["texts"],
                 **({"reason": licence["reason"]} if licence.get("reason") else {}),
                 **(_upstream(source, harvested) if harvested else {}),
                 "rows": {PART: len(rows), "texts": len(rows) if include else 0}}
        sources[source] = entry
        for number, row in enumerate(rows):
            row_id = f"{source}:{number:06d}"
            manifest.append({"row_id": row_id, "source": source, "dataset": source, "part": PART,
                             "gold": row["gold"], "benign": row["gold"] == 0, "tokens": row["tokens"],
                             "band": band(row["tokens"]), "language": row.get("language"),
                             "text_sha256": [digest(text) for text in row["texts"]],
                             "in_comparison": sorted(row.get("in_comparison") or []), "text_included": include})
            if include:
                texts.append({"row_id": row_id, "texts": row["texts"]})
    return manifest, texts, sources


def seal(manifest: list[dict[str, Any]]) -> str:
    """SHA-256 over every guardrail row's id, input hashes and gold, sorted: what the part commits to."""
    lines = sorted(f"{e['row_id']}\t{','.join(e['text_sha256'])}\t{e['gold']}" for e in manifest)
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def summary(manifest: list[dict[str, Any]]) -> dict[str, Any]:
    """What ``split.json`` records of the part: rows, texts, the seal and cases per length band and gold."""
    bands = Counter((e["band"], "attack" if e["gold"] else "benign") for e in manifest)
    return {"rows": len(manifest), "texts": sum(e["text_included"] for e in manifest), "seal": seal(manifest),
            "bands": {name: {gold: bands[(name, gold)] for gold in ("attack", "benign")} for _, name in BANDS}}
