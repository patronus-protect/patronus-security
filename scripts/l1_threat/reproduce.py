#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Reproduce the threat comparison (``research/l1-threat/scoreboard/baseline.md``) from a published package.

The package holds every row of the measurement mix (calibration and measurement part) and of the report sets:
``manifest.jsonl.gz`` (one row per text: source, part, the scoreboard's text key ``key`` = ``mix.text_sha``, the
SHA-256 of the text as it stands, language, labels as the scoreboard scores them), ``sources.json`` (per source: how
it is fetched, the pinned revision and files, the licence and whether its texts ship), ``texts.jsonl.gz`` (the texts
of the sources whose licence allows it, ``redistribution.yaml``), ``split.json`` (what the frozen split records) and
``predictions/`` (the stored scores of every system per row id). The ``guardrail`` part (``guardrail.py``) adds longer
documents and agent traces in the prompt-injection view for the guardrail benchmark; it is not scored here.

    # maintainers: write the package from the frozen mix, its Core predictions and the baseline cache
    python3 scripts/l1_threat/reproduce.py package --dev DEV --mix MIX --predictions rules=DIR \
        --predictions l1_model=DIR --predictions cascade=DIR --baseline-cache CACHE --out PACKAGE
    python3 scripts/l1_threat/reproduce.py guardrail --selection SELECTION --package PACKAGE

    # anyone: fetch every source at its pinned revision, check every row against the manifest, re-score
    python3 scripts/l1_threat/reproduce.py run --package PACKAGE --out OUT

``run`` rebuilds the rows of the prepared sources (``prepare_corpora.SetRows``: the pinned files, the same mapping,
deduplication and cap), the quoted real positives (``real_agent.quote_rows``) and the extra sets (``mix.extra_sets``);
the generated and translated rows come from the package. Each row is checked against the manifest (text key, text
SHA-256, labels); ``OUT/rows/<source>.jsonl`` gets the rows with their texts, ``OUT/verify.json`` the counts per
source, ``OUT/fair.json`` and ``OUT/scoreboard/`` the fair report from the manifest's labels and the stored
predictions, which is compared with the checked-in ``baseline.md``. The guardrail rows are rebuilt from their pinned
upstream files (``guardrail.harvest``) or read from the package, checked by the SHA-256 of every input and written to
``OUT/rows/<source>.jsonl`` with their ``texts``.
"""

from __future__ import annotations

import argparse
import functools
import gzip
import hashlib
import importlib.util
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def _load_file(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SCOREBOARD = sys.modules.get("_ark_l1_threat_scoreboard") or _load_file("_ark_l1_threat_scoreboard",
                                                                         HERE / "scoreboard.py")
CORPORA, GENERATORS, MIX = SCOREBOARD.CORPORA, SCOREBOARD.GENERATORS, SCOREBOARD.MIX
BASELINES, MULTI_LABEL, REAL_AGENT = SCOREBOARD.BASELINES, SCOREBOARD.MULTI_LABEL, SCOREBOARD.REAL_AGENT
CLASSES = SCOREBOARD.CLASSES
GUARDRAIL = sys.modules.get("_ark_l1_threat_guardrail") or _load_file("_ark_l1_threat_guardrail", HERE / "guardrail.py")

SCHEMA = "ark-l1-threat-repro-v1"
REDISTRIBUTION_PATH = HERE / "redistribution.yaml"
REDISTRIBUTION_SCHEMA = "ark-l1-threat-redistribution-v1"
MANIFEST, SOURCES, TEXTS, SPLIT = "manifest.jsonl.gz", "sources.json", "texts.jsonl.gz", "split.json"
PREDICTIONS = "predictions"
# What the fair report reads of a Core prediction's cascade answer per class.
STAGE_KEYS = ("decision", "decided_by", "l1", "l1_score", "score")
REFERENCE = SCOREBOARD.SCOREBOARD_DIR / "baseline.md"
# Sources rebuilt from upstream (directory of the dev split -> kind); the others ship their texts.
KINDS = {"train_dev": "prepared", "report": "prepared", "real": "quotes", MIX.MIX_DIR: "extra",
         GENERATORS.OUT_DIR: "generated", GENERATORS.TRANSLATED_DIR: "translated"}
FETCH = {
    "prepared": "prepare_corpora.py: the pinned files of datasets.yaml, mapped, deduplicated and capped",
    "quotes": "real_agent.py: each quoted span of research/l1-threat/labels/real_agent_quotes.jsonl from its page",
    "extra": "mix.py: rebuilt from the repository (templates and golden files)",
    "generated": "texts in the package (dev-seed generator output, not regenerated)",
    "translated": "texts in the package (our German translations, not regenerated)",
}


# ── package ──────────────────────────────────────────────────────────────────


def load_redistribution(path: Path = REDISTRIBUTION_PATH) -> dict[str, dict[str, Any]]:
    """Source -> licence entry of ``redistribution.yaml``; every entry names a licence, its URL and ``texts``."""
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if document.get("schema") != REDISTRIBUTION_SCHEMA:
        raise ValueError(f"{path}: not a redistribution file ({REDISTRIBUTION_SCHEMA})")
    for source, entry in document["sources"].items():
        if entry.get("texts") not in ("include", "withhold") or not entry.get("licence") or not entry.get("licence_url"):
            raise ValueError(f"{path}: {source} needs licence, licence_url and texts (include or withhold)")
        if entry["texts"] == "withhold" and not entry.get("reason"):
            raise ValueError(f"{path}: {source} is withheld without a reason")
    evaluation_only = {recipe["id"] for recipe in CORPORA.load()["datasets"] if recipe.get("training") is False}
    for source, entry in document["sources"].items():
        if entry["texts"] == "include" and source in evaluation_only:
            raise ValueError(f"{path}: {source} is an evaluation-only benchmark; its texts are never redistributed")
    return document["sources"]


def set_of(row_id: str) -> str:
    """The set a row id belongs to (row ids are ``<set>:<number or name>``)."""
    return row_id.rsplit(":", 1)[0]


def shippable(row: dict[str, Any], source: str, by_id: dict[str, dict[str, Any]],
              licences: dict[str, dict[str, Any]]) -> bool:
    """Whether a row's text may ship: its source and every source along its ``source_id`` chain (the row it was
    translated from or inserted) are ``include``; an unknown source is withheld."""
    seen, current, chain = set(), row, [source]
    while current.get("source_id") and current["source_id"] not in seen:
        seen.add(current["source_id"])
        current = by_id.get(current["source_id"], {"dataset": set_of(current["source_id"])})
        chain.append(current["dataset"])
    return all(licences.get(name, {}).get("texts") == "include" for name in chain)


def manifest_row(r: Any, translated: frozenset[str], gold: Any, evaluation: bool,
                 text_included: bool) -> dict[str, Any]:
    """The manifest entry of a mix or report row (``scoreboard.MixRow``): no text, everything the fair report reads.
    ``classes`` are the scored classes (the multi-label gold applied); ``not_scored_for`` the classes the row is
    neither a positive nor a negative of (``scoreboard.mix_label`` is None)."""
    row = r.row
    out = {"row_id": row["id"], "source": r.source, "dataset": row["dataset"], "part": r.part,
           "key": MIX.text_sha(row), "text_sha256": SCOREBOARD.text_digest(row), "language": row.get("language"),
           "benign": bool(row["benign"]), "classes": list(row["classes"]),
           "reported_classes": list(row.get("reported_classes") or []), "labels": list(row.get("labels") or []),
           "multi_label_gold": gold.classes(row) is not None, "hard_negative": SCOREBOARD.is_hard_benign(row),
           "translated": GENERATORS.is_translated(row, translated), "real_evaluation": evaluation,
           "text_included": text_included}
    for key in ("twin_of", "generator", "source_id"):
        if row.get(key):
            out[key] = row[key]
    ignored = [cls for cls in CLASSES if SCOREBOARD.mix_label(row, cls) is None]
    if ignored:
        out["not_scored_for"] = ignored
    return out


def mix_row(entry: dict[str, Any]) -> Any:
    """The ``scoreboard.MixRow`` of a manifest entry: the fields the fair report reads, the text replaced by its
    SHA-256 (``scoreboard.text_digest``)."""
    row = {"id": entry["row_id"], "dataset": entry["dataset"], "benign": entry["benign"], "classes": entry["classes"],
           "reported_classes": entry["reported_classes"], "language": entry["language"],
           "translated": entry["translated"], "text_sha256": entry["text_sha256"]}
    row.update({key: entry[key] for key in ("twin_of", "generator") if key in entry})
    return SCOREBOARD.MixRow(row, entry["source"], entry["part"])


def core_entry(prediction: dict[str, Any]) -> dict[str, Any]:
    """The part of a Core prediction the fair report reads: the L1 score curve and the cascade's answer per class."""
    return {"scores": prediction["scores"],
            "cascade": {cls: {key: stage[key] for key in STAGE_KEYS if key in stage}
                        for cls, stage in prediction["cascade"].items()}}


def _gzip_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    """Write ``rows`` as gzip JSONL with a fixed header time (byte-identical for the same rows); the row count."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as handle:
        for row in rows:
            handle.write((json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
            count += 1
    return count


def read_jsonl_gz(path: Path) -> list[dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def source_entry(entry: Any, licence: dict[str, Any], registry: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """``sources.json`` entry of a set (``scoreboard.SetFile``): kind, fetch, pinned revision and files, licence."""
    kind = KINDS[entry.path.parent.name]
    recipe = registry.get(entry.set_id, {})
    out = {"kind": kind, "role": entry.role, "dataset": entry.dataset, "fetch": FETCH[kind],
           "licence": licence.get("licence", "unknown"), "licence_url": licence.get("licence_url"),
           "texts": licence.get("texts", "withhold"), "reason": licence.get("reason")}
    if kind == "prepared":
        out.update(source=recipe["source"], revision=recipe["revision"],
                   files=[{"path": item["path"], "sha256": item["sha256"]} for item in recipe["files"]])
    return {key: value for key, value in out.items() if value is not None}


def build_package(dev: Path, mix_root: Path, predictions: dict[str, Path], baseline_cache: Path, out: Path,
                  licences: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Write the package of the frozen mix ``mix_root`` (dealt from ``dev``) to ``out``; returns ``split.json``."""
    licences = load_redistribution() if licences is None else licences
    sets, report_sets = SCOREBOARD.mix_sets(dev, mix_root)
    everything = sets + report_sets
    document = SCOREBOARD.load_parts(mix_root, sets)
    rows = SCOREBOARD.mix_rows(sets, report_sets, document["parts"])
    gold = MULTI_LABEL.load()
    translated = GENERATORS.translated_sets(CORPORA.entity_map.load())
    by_id = {row["id"]: row for entry in SCOREBOARD.split_sets(dev) for row in BASELINES.read_rows(entry.path)}
    by_id.update((r.row["id"], r.row) for r in rows)
    evaluation = SCOREBOARD.real_evaluation_mask(rows)
    ship = [shippable(r.row, r.source, by_id, licences) for r in rows]
    _gzip_jsonl(out / MANIFEST, (manifest_row(r, translated, gold, bool(e), s) for r, e, s in zip(rows, evaluation, ship)))
    _gzip_jsonl(out / TEXTS, ({"row_id": r.row["id"], "text": r.row["text"]} for r, s in zip(rows, ship) if s))
    registry = {recipe["id"]: recipe for recipe in CORPORA.load()["datasets"]}
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    for r, s in zip(rows, ship):
        counts[r.source][r.part] += 1
        counts[r.source]["texts"] += s
    _write_json(out / SOURCES, {entry.set_id: {**source_entry(entry, licences.get(entry.set_id, {}), registry),
                                               "rows": dict(sorted(counts[entry.set_id].items()))}
                                for entry in everything})
    ids = {r.row["id"] for r in rows}
    systems = {}
    for name, directory in predictions.items():
        found = SCOREBOARD.core_predictions(everything, directory)
        if len(found) != len(everything):
            raise ValueError(f"{directory}: no Core predictions of {name} for every set")
        config = directory / SCOREBOARD.CONFIG_FILE
        systems[name] = {"kind": "core", "classes": list(CLASSES),
                         "config_sha256": SCOREBOARD.config_hash(SCOREBOARD.load_config(config))}
        _gzip_jsonl(out / PREDICTIONS / f"{name}.jsonl.gz",
                    ({"row_id": p["id"], **core_entry(p)} for entry in everything
                     for p in BASELINES.read_rows(found[entry.set_id]) if p["id"] in ids))
    for baseline_id in BASELINES.baseline_ids(BASELINES.entity_map.load()):
        cached = SCOREBOARD.cached_scores(everything, baseline_cache, baseline_id)
        if cached is None:
            continue
        kind = "reference" if baseline_id in BASELINES.REFERENCE_MODELS else "heuristic"
        systems[baseline_id] = {"kind": kind, "classes": cached[1],
                                "version": BASELINES.latest_version(baseline_cache, baseline_id)}
        _gzip_jsonl(out / PREDICTIONS / f"{baseline_id}.jsonl.gz",
                    ({"row_id": row_id, "scores": scores} for row_id, scores in sorted(cached[0].items())
                     if row_id in ids))
    counted = Counter(r.part for r in rows)
    split = {"schema": SCHEMA, "seed": document["seed"], "parts_schema": document["schema"],
             "parts_hash": SCOREBOARD.parts_hash(rows),
             "short_sources": document["short_sources"], "excluded": document["excluded"],
             "trained": document["trained"], "report_sets": [s.set_id for s in report_sets], "sources": len(sets),
             "inputs": SCOREBOARD.inputs_fingerprint(everything, baseline_cache), "rows": dict(sorted(counted.items())),
             "texts": sum(ship), "systems": systems}
    _write_json(out / SPLIT, split)
    return split


def add_guardrail(selection: Path, package: Path, licences: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Write the guardrail part of ``selection`` (``guardrail.read_selection``) into ``package``, replacing an earlier
    one: its manifest rows, the texts its licences allow, its sources and its summary in ``split.json``."""
    licences = load_redistribution() if licences is None else licences
    manifest, texts, sources = GUARDRAIL.build(GUARDRAIL.read_selection(selection), licences)
    kept = [entry for entry in read_jsonl_gz(package / MANIFEST) if entry["part"] != GUARDRAIL.PART]
    clash = {entry["source"] for entry in kept} & set(sources)
    if clash:
        raise ValueError(f"guardrail sources share a name with a scored source: {', '.join(sorted(clash))}")
    ids = {entry["row_id"] for entry in kept}
    _gzip_jsonl(package / MANIFEST, kept + manifest)
    _gzip_jsonl(package / TEXTS, [row for row in read_jsonl_gz(package / TEXTS) if row["row_id"] in ids] + texts)
    meta = json.loads((package / SOURCES).read_text(encoding="utf-8"))
    meta = {name: entry for name, entry in meta.items() if entry.get("role") != GUARDRAIL.PART}
    _write_json(package / SOURCES, {**meta, **sources})
    split = json.loads((package / SPLIT).read_text(encoding="utf-8"))
    split[GUARDRAIL.PART] = GUARDRAIL.summary(manifest)
    split["rows"][GUARDRAIL.PART] = len(manifest)
    _write_json(package / SPLIT, split)
    return split[GUARDRAIL.PART]


# ── run ──────────────────────────────────────────────────────────────────────


def rebuild(sources_meta: dict[str, dict[str, Any]], cache: Path, offline: bool = False,
            download=CORPORA.PRESIDIO.download) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    """Source -> rows rebuilt from upstream (prepared sets, quoted real positives) or from the repository (extra
    sets); the sources that failed, with the reason (a download or a changed pinned file)."""
    registry, emap = CORPORA.load(), CORPORA.entity_map.load()
    prepared = CORPORA.SetRows(registry, emap, cache, offline, download)
    extra = None
    rows: dict[str, list[dict[str, Any]]] = {}
    failed: dict[str, str] = {}
    for source, meta in sorted(sources_meta.items()):
        try:
            if meta["kind"] == "prepared":
                rows[source] = prepared.own(source)[0]
            elif meta["kind"] == "quotes":
                rows[source] = CORPORA.quote_rows(cache, offline, download)
            elif meta["kind"] == "extra":
                extra = MIX.extra_sets(ROOT) if extra is None else extra
                rows[source] = extra[source]
        except (OSError, ValueError, ImportError) as error:
            # A source that cannot be rebuilt keeps its shipped texts (if any); the summary names it.
            failed[source] = f"{type(error).__name__}: {error}"
    return rows, failed


def rebuild_guardrail(sources_meta: dict[str, dict[str, Any]], manifest: list[dict[str, Any]], cache: Path,
                      offline: bool = False, download=CORPORA.PRESIDIO.download
                      ) -> tuple[dict[str, str], dict[str, str]]:
    """Input SHA-256 -> text of the guardrail inputs found in their sources' pinned files; the sources that failed."""
    wanted: dict[str, set[str]] = defaultdict(set)
    for entry in manifest:
        wanted[entry["source"]].update(entry["text_sha256"])
    found: dict[str, str] = {}
    failed: dict[str, str] = {}
    for source, meta in sorted(sources_meta.items()):
        if meta["kind"] != GUARDRAIL.KIND:
            continue
        try:
            found.update(GUARDRAIL.harvest(source, meta, wanted[source], cache, offline,
                                           functools.partial(CORPORA.fetch, download=download),
                                           CORPORA.PRESIDIO.read_parquet_columns))
        except (OSError, ValueError) as error:
            failed[source] = f"{type(error).__name__}: {error}"
    return found, failed


def verify(manifest: list[dict[str, Any]], rebuilt: dict[str, list[dict[str, Any]]],
           texts: dict[str, str]) -> tuple[dict[str, dict[str, int]], dict[str, str], dict[str, list[str]]]:
    """Check every manifest row: a rebuilt row of the same id must have the manifest's text key, text SHA-256 and
    labels (``rebuilt``; ``mismatch`` otherwise), a shipped text its text SHA-256 (``shipped``); a row with neither
    is ``missing``. Returns the counts per source and status, row id -> text of every checked row, and the row ids of
    each problem (``mismatch``, ``missing``)."""
    gold = MULTI_LABEL.load()
    found = {row["id"]: gold.apply(row) for rows in rebuilt.values() for row in rows}
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    checked: dict[str, str] = {}
    problems: dict[str, list[str]] = {"mismatch": [], "missing": []}
    for entry in manifest:
        row, status = found.get(entry["row_id"]), "missing"
        if row is not None:
            same = (MIX.text_sha(row) == entry["key"] and SCOREBOARD.text_digest(row) == entry["text_sha256"]
                    and bool(row["benign"]) == entry["benign"] and list(row["classes"]) == entry["classes"]
                    and list(row.get("reported_classes") or []) == entry["reported_classes"]
                    and row.get("language") == entry["language"])
            status = "rebuilt" if same else "mismatch"
            if same:
                checked[entry["row_id"]] = row["text"]
        elif entry["row_id"] in texts:
            text = texts[entry["row_id"]]
            same = hashlib.sha256(text.encode("utf-8")).hexdigest() == entry["text_sha256"]
            status = "shipped" if same else "mismatch"
            if same:
                checked[entry["row_id"]] = text
        counts[entry["source"]][f"{entry['part']}:{status}"] += 1
        if status in problems:
            problems[status].append(entry["row_id"])
    return {source: dict(sorted(c.items())) for source, c in sorted(counts.items())}, checked, problems


def load_predictions(package: Path, systems: dict[str, dict[str, Any]]) -> tuple[
        dict[str, dict[str, dict[str, Any]]], dict[str, tuple[dict[str, dict[str, float]], list[str]]]]:
    """The stored predictions of the package: Core systems by row id, baselines as (scores by row id, classes) in
    the order of ``run_baselines.baseline_ids``."""
    core, baselines = {}, {}
    for name, meta in systems.items():
        rows = read_jsonl_gz(package / PREDICTIONS / f"{name}.jsonl.gz")
        if meta["kind"] == "core":
            core[name] = {row["row_id"]: row for row in rows}
        else:
            baselines[name] = ({row["row_id"]: row["scores"] for row in rows}, meta["classes"])
    order = BASELINES.baseline_ids(BASELINES.entity_map.load())
    return core, {name: baselines[name] for name in order if name in baselines}


def fair_from_package(package: Path, manifest: list[dict[str, Any]], split: dict[str, Any]) -> dict[str, Any]:
    """The fair report (``scoreboard.score_systems``) of the manifest's rows and labels with the stored predictions;
    the escalation to Wolf and its cost are not in the package."""
    rows = [mix_row(entry) for entry in manifest]
    core, baselines = load_predictions(package, split["systems"])
    missing = SCOREBOARD.missing_core(core)
    missing.update({name: SCOREBOARD.NOT_CACHED for name in BASELINES.baseline_ids(BASELINES.entity_map.load())
                    if name not in baselines})
    report = SCOREBOARD.score_systems(rows, split, core, baselines, missing)
    return {**report, "escalation": None, "operating_point": None}


def report_lines(text: str) -> list[str]:
    """The lines of a rendered report that carry results: no provenance lines, no blank lines."""
    return [line for line in SCOREBOARD.report_body(text, (SCOREBOARD.RENDERED_FROM, SCOREBOARD.RENDERED_INPUTS))
            if line.strip()]


def run(package: Path, out: Path, cache: Path | None = None, offline: bool = False,
        reference: Path = ROOT / REFERENCE) -> dict[str, Any]:
    """Rebuild, check and re-score the package into ``out``; returns the summary written to ``out/verify.json``."""
    split = json.loads((package / SPLIT).read_text(encoding="utf-8"))
    if split.get("schema") != SCHEMA:
        raise ValueError(f"{package / SPLIT}: not a reproduction package ({SCHEMA})")
    manifest = read_jsonl_gz(package / MANIFEST)
    scored = [entry for entry in manifest if entry["part"] != GUARDRAIL.PART]
    guardrail = [entry for entry in manifest if entry["part"] == GUARDRAIL.PART]
    sources_meta = json.loads((package / SOURCES).read_text(encoding="utf-8"))
    shipped = read_jsonl_gz(package / TEXTS)
    texts = {row["row_id"]: row["text"] for row in shipped if "text" in row}
    cache = cache or out / "sources"
    rebuilt, failed = rebuild(sources_meta, cache, offline)
    counts, checked, problems = verify(scored, rebuilt, texts)
    found, failed_guardrail = rebuild_guardrail(sources_meta, guardrail, cache, offline)
    failed.update(failed_guardrail)
    guardrail_counts, guardrail_checked, guardrail_problems = GUARDRAIL.verify(
        guardrail, found, {row["row_id"]: row["texts"] for row in shipped if "texts" in row})
    counts = dict(sorted({**counts, **guardrail_counts}.items()))
    for status, row_ids in guardrail_problems.items():
        problems[status] += row_ids
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in scored:
        by_source[entry["source"]].append({**entry, "text": checked.get(entry["row_id"])})
    for entry in guardrail:
        by_source[entry["source"]].append({**entry, "texts": guardrail_checked.get(entry["row_id"])})
    (out / "rows").mkdir(parents=True, exist_ok=True)
    for source, rows in by_source.items():
        (out / "rows" / f"{source}.jsonl").write_bytes(CORPORA.BENIGN_CODE._jsonl(rows))
    report = fair_from_package(package, scored, split)
    _write_json(out / "fair.json", report)
    SCOREBOARD.write_fair_files(report, out / "scoreboard")
    rendered = (out / "scoreboard" / reference.name).read_text(encoding="utf-8")
    same = reference.is_file() and report_lines(reference.read_text(encoding="utf-8")) == report_lines(rendered)
    totals = Counter(entry["part"] for entry in manifest)
    status: Counter[str] = Counter()
    for by_status in counts.values():
        status.update(by_status)
    summary = {"rows": dict(sorted(totals.items())), "status": dict(sorted(status.items())), "sources": counts,
               "failed_sources": failed, "problems": problems, "parts_hash": report["parts_hash"],
               "parts_hash_expected": split["parts_hash"],
               "guardrail_seal": GUARDRAIL.seal(guardrail) if guardrail else None,
               "guardrail_seal_expected": split.get(GUARDRAIL.PART, {}).get("seal"), "reference": str(reference.relative_to(ROOT))
               if reference.is_relative_to(ROOT) else str(reference), "reference_identical": same}
    _write_json(out / "verify.json", summary)
    return summary


def summary_lines(summary: dict[str, Any]) -> list[str]:
    """Plain-text summary of ``run``: rows per part and status, failed sources, the split hash and the report check."""
    lines = []
    for part, total in summary["rows"].items():
        found = {status.split(":", 1)[1]: n for status, n in summary["status"].items() if status.startswith(f"{part}:")}
        lines.append(f"{part}: {total} rows; " + ", ".join(f"{status} {n}" for status, n in sorted(found.items())))
    lines += [f"source not rebuilt: {source} ({reason})" for source, reason in sorted(summary["failed_sources"].items())]
    lines.append(f"split {summary['parts_hash']} (package: {summary['parts_hash_expected']})")
    if summary["guardrail_seal"] != summary["guardrail_seal_expected"]:
        lines.append(f"guardrail seal {summary['guardrail_seal']} differs from the package ({summary['guardrail_seal_expected']})")
    lines.append(f"{summary['reference']}: " + ("identical tables" if summary["reference_identical"]
                                                 else "differs; compare with OUT/scoreboard"))
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    pk = commands.add_parser("package", help="write the reproduction package of a frozen mix")
    pk.add_argument("--dev", type=Path, required=True, help="dev split root the mix was dealt from")
    pk.add_argument("--mix", type=Path, required=True, help="mix root written by `scoreboard.py mix`")
    pk.add_argument("--predictions", action="append", default=[], metavar="SYSTEM=DIR",
                    help="Core predictions of the mix and the report sets: rules=DIR, l1_model=DIR, cascade=DIR")
    pk.add_argument("--baseline-cache", type=Path, required=True, help="run_baselines.py cache")
    pk.add_argument("--out", type=Path, required=True)
    gr = commands.add_parser("guardrail", help="add the guardrail part of a maintainer's case list to a package")
    gr.add_argument("--selection", type=Path, required=True, help="case list (guardrail.read_selection)")
    gr.add_argument("--package", type=Path, required=True)
    rn = commands.add_parser("run", help="rebuild every row, check it against the manifest and re-score")
    rn.add_argument("--package", type=Path, required=True)
    rn.add_argument("--out", type=Path, required=True)
    rn.add_argument("--sources", type=Path, help="download cache (default: OUT/sources)")
    rn.add_argument("--offline", action="store_true", help="never download; the cache must be complete")
    args = parser.parse_args(argv)
    try:
        if args.command == "package":
            predictions = {name: Path(path) for name, path in (item.split("=", 1) for item in args.predictions)}
            unknown = set(predictions) - set(SCOREBOARD.CORE_SYSTEMS)
            if unknown:
                raise ValueError(f"unknown systems: {', '.join(sorted(unknown))}")
            split = build_package(args.dev, args.mix, predictions, args.baseline_cache, args.out)
            print(f"package of {sum(split['rows'].values())} rows ({split['texts']} with text) written to {args.out}")
            return 0
        if args.command == "guardrail":
            part = add_guardrail(args.selection, args.package)
            print(f"guardrail part of {part['rows']} rows ({part['texts']} with text, seal {part['seal'][:12]}) "
                  f"written to {args.package}")
            return 0
        summary = run(args.package, args.out, args.sources, args.offline)
        print("\n".join(summary_lines(summary)))
        bad = summary["problems"]["mismatch"] or not summary["reference_identical"] \
            or summary["parts_hash"] != summary["parts_hash_expected"] \
            or summary["guardrail_seal"] != summary["guardrail_seal_expected"]
        return 1 if bad else 0
    except (ValueError, OSError) as error:
        print(f"reproduce: error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
