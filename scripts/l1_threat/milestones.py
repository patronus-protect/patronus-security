#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Threat milestones M1–M4 (H03, criteria in research/l1-threat/README.md, "Meilensteine").

- M1 heuristic parity: per class on EN, TPR@1 % FPR of ARK's L1 >= the best heuristic baseline that scores the
  class (reference models such as Prompt Guard 2 do not count here).
- M2 German lead: per class on DE, TPR@1 % FPR of ARK's L1 >= the best baseline of any kind + 15 pp.
- M3 precision: per class, the hard-benign FPR of L1 at its detect decision (its flags over the security-adjacent
  benign rows, ``scoreboard.hard_benign_fpr``) <= 1 %, in ``balanced`` mode: ``--m3-predictions`` are predictions
  with ``research/l1-threat/scoreboard/milestones-config.json`` (L1 only, every attack class ``balanced``).
- M4 breadth: per class, every must-family of ``taxonomy.yaml`` has a positive golden in DE and in EN that L1
  detects (not ``known_gap``; ``13_l1_golden_eval`` asserts it), and the class names its ablation decision.

M1 and M2 are decided by the neutral family: per class and language only the positives of the holdout datasets that
decide the cell (``entity_map.decisions``: ``neutral`` where it has data, else ``ark_blind``) count, against the
neutral benign pool of the language (``entity_map.benign_pool``); the deciding family stands in every row.
A deciding dataset without a frozen set in the split is named, never filled in. M3 reads the whole split.
Baselines come from the ``run_baselines.py`` cache of the same sets (``scoreboard.baseline_reports``); a baseline
without cached predictions for them leaves M1 (heuristics) or M2 (any baseline) not measured and is named, so a
missing comparator never passes a milestone. A class no measured baseline scores is compared with nothing (M1) or 0
(M2).

``breadth`` needs no data; ``report`` needs Core predictions of the split (``scoreboard.py predict``, L1 cascade)
and the baseline cache. The final report runs on the holdout, which only the owner's host has:

    python3 scripts/l1_threat/milestones.py breadth
    python3 scripts/l1_threat/scoreboard.py predict --split HOLDOUT --out PRED_L1
    python3 scripts/l1_threat/scoreboard.py predict --split HOLDOUT --out PRED_BALANCED \\
        --cascade research/l1-threat/scoreboard/milestones-config.json
    python3 scripts/l1_threat/milestones.py report --split HOLDOUT --predictions PRED_L1 \\
        --m3-predictions PRED_BALANCED --baseline-cache CACHE --out research/l1-threat/scoreboard/final-report.md
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

SCOREBOARD = sys.modules.get("_ark_l1_threat_scoreboard")
if SCOREBOARD is None:
    _spec = importlib.util.spec_from_file_location("_ark_l1_threat_scoreboard", HERE / "scoreboard.py")
    assert _spec is not None and _spec.loader is not None
    SCOREBOARD = importlib.util.module_from_spec(_spec)
    sys.modules["_ark_l1_threat_scoreboard"] = SCOREBOARD
    _spec.loader.exec_module(SCOREBOARD)

TAXONOMY = SCOREBOARD.CORPORA.taxonomy
ENTITY_MAP = SCOREBOARD.CORPORA.entity_map
CLASSES = SCOREBOARD.CLASSES
LANGUAGES = ("de", "en")
FPR = "0.01"
M2_MARGIN = 0.15
M3_BUDGET = 0.01


def breadth(taxonomy: dict[str, Any], goldens: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """M4 per class: must-families without a detected positive golden per language, and the ablation decision."""
    covered = {(row["class"], row["family"], row["language"]) for row in goldens
               if row.get("case_type") == "positive" and not row.get("known_gap")}
    result = {}
    for name, entry in (taxonomy.get("classes") or {}).items():
        must = [family["id"] for family in entry.get("families") or [] if family.get("priority") == "must"]
        missing = {language: [f for f in must if (name, f, language) not in covered] for language in LANGUAGES}
        ablation = (entry.get("ablation") or {}).get("stage")
        result[name] = {"must": must, "missing": missing, "ablation": ablation,
                        "met": ablation is not None and not any(missing.values())}
    return result


def decisive_sets(sets: list[Any], decisions: dict[tuple[str, str], tuple[str, list[str]]],
                  pool: dict[str, list[str]], cls: str, language: str) -> dict[str, Any]:
    """The sets that decide ``cls`` in ``language``: the deciding family's datasets and the neutral benign pool."""
    family, datasets = decisions.get((cls, language), (None, []))
    if family is None:
        return {"family": None, "datasets": [], "sets": [], "missing": []}
    wanted = set(datasets) | set(pool.get(language, []))
    present = {entry.dataset or entry.set_id for entry in sets}
    return {"family": family, "datasets": list(datasets),
            "sets": [e for e in sets if (e.dataset or e.set_id) in wanted],
            "missing": [d for d in datasets if d not in present]}


def _best(baselines: dict[str, dict[str, Any]], cls: str, language: str, kind: str | None) -> tuple[str | None, float | None]:
    cells = [(name, SCOREBOARD._tpr_of(SCOREBOARD._gate_cell(b, cls, language), FPR)) for name, b in baselines.items()
             if cls in b["classes"] and (kind is None or SCOREBOARD.BASELINE_KINDS[kind](name))]
    cells = [(name, tpr) for name, tpr in cells if tpr is not None]
    return max(cells, key=lambda item: item[1]) if cells else (None, None)


def _unmeasured(left_out: dict[str, str], kind: str | None) -> list[str]:
    """Baselines of ``kind`` without cached predictions for the sets: the comparison is open until they are run."""
    return sorted(name for name in left_out if kind is None or SCOREBOARD.BASELINE_KINDS[kind](name))


def m1(report: dict[str, Any], baselines: dict[str, dict[str, Any]], cls: str,
       left_out: dict[str, str]) -> dict[str, Any]:
    ark = SCOREBOARD._tpr_of(SCOREBOARD._gate_cell(report, cls, "en"), FPR)
    name, best = _best(baselines, cls, "en", "heuristic")
    unmeasured = _unmeasured(left_out, "heuristic")
    met = None if ark is None or unmeasured else best is None or ark >= best - 1e-12
    return {"ark": ark, "best": best, "baseline": name, "unmeasured": unmeasured, "met": met}


def m2(report: dict[str, Any], baselines: dict[str, dict[str, Any]], cls: str,
       left_out: dict[str, str]) -> dict[str, Any]:
    ark = SCOREBOARD._tpr_of(SCOREBOARD._gate_cell(report, cls, "de"), FPR)
    name, best = _best(baselines, cls, "de", None)
    unmeasured = _unmeasured(left_out, None)
    target = round((best or 0.0) + M2_MARGIN, 6)
    return {"ark": ark, "best": best, "baseline": name, "target": target, "unmeasured": unmeasured,
            "met": None if ark is None or unmeasured else ark >= target - 1e-12}


def m3(report: dict[str, Any], cls: str) -> dict[str, Any]:
    flags, rows, fpr = SCOREBOARD.hard_benign_fpr(report, cls)
    return {"fpr": fpr, "flags": flags, "rows": rows, "met": None if fpr is None else fpr <= M3_BUDGET + 1e-12}


def holdout_milestones(split: Path, predictions: Path, baseline_cache: Path,
                       balanced: Path | None = None) -> dict[str, dict[str, Any]]:
    """M1–M3 per class on ``split``, M1/M2 on the sets of the deciding family; M3 on ``balanced`` when given."""
    sets = SCOREBOARD.split_sets(split)
    found = SCOREBOARD.core_predictions(sets, predictions)
    entity_map = ENTITY_MAP.load()
    decisions, pool = ENTITY_MAP.decisions(entity_map), ENTITY_MAP.benign_pool(entity_map)
    full = SCOREBOARD.score_split(sets, SCOREBOARD.core_predictions(sets, balanced) if balanced else found,
                                  bootstrap=False)
    result: dict[str, dict[str, Any]] = {}
    for cls in CLASSES:
        entry: dict[str, Any] = {"M3": m3(full, cls)}
        for language, check in (("en", m1), ("de", m2)):
            chosen = decisive_sets(sets, decisions, pool, cls, language)
            entry[language] = {k: chosen[k] for k in ("family", "datasets", "missing")}
            if chosen["sets"]:
                report = SCOREBOARD.score_split(chosen["sets"], {e.set_id: found[e.set_id] for e in chosen["sets"]
                                                                 if e.set_id in found}, bootstrap=False)
                baselines, left_out = SCOREBOARD.baseline_reports(chosen["sets"], baseline_cache)
                entry["M1" if language == "en" else "M2"] = check(report, baselines, cls, left_out)
            else:
                entry["M1" if language == "en" else "M2"] = check({"gated": {}}, {}, cls, {})
        result[cls] = entry
    return result


def _verdict(met: bool | None) -> str:
    return "not measured" if met is None else ("met" if met else "not met")


def _pct(value: float | None) -> str:
    return "–" if value is None else f"{value * 100:.1f}"


def _unmeasured_note(cell: dict[str, Any]) -> str:
    return f"; not cached: {', '.join(cell['unmeasured'])}" if cell.get("unmeasured") else ""


def _decider(cell: dict[str, Any]) -> str:
    if cell["family"] is None:
        return "–"
    missing = f"; missing: {', '.join(cell['missing'])}" if cell["missing"] else ""
    return f"{cell['family']} ({', '.join(cell['datasets'])}{missing})"


def breadth_lines(result: dict[str, dict[str, Any]]) -> list[str]:
    lines = ["| class | must-families | ablation | gaps | M4 |", "|---|---|---|---|---|"]
    for name in CLASSES:
        entry = result.get(name)
        if entry is None:
            continue
        gaps = "; ".join(f"missing {language.upper()}: {', '.join(families)}"
                         for language, families in entry["missing"].items() if families) or "–"
        lines.append(f"| {name} | {len(entry['must'])} | {entry['ablation'] or '–'} | {gaps} | "
                     f"{_verdict(entry['met'])} |")
    return lines


def render(breadth_result: dict[str, dict[str, Any]], classes: dict[str, dict[str, Any]], source: str) -> str:
    lines = ["# Threat L1: final milestone report (M1–M4)", "", f"Rendered from {source}.", "",
             "M1 and M2 count only the positives of the family that decides the class and language (neutral where "
             "it has data, otherwise ark_blind), against the neutral benign pool of the language. TPR at 1 % FPR "
             "of the L1 cascade; M3 is the hard-benign FPR of L1 at its detect decision on the whole split.", "",
             "## M1 heuristic parity (EN) and M2 German lead (DE)", "",
             "| class | EN decided by | DE decided by | M1 ARK | best heuristic | M1 | M2 ARK | best baseline + 15 pp | "
             "M2 | M3 hard-benign FPR | M3 |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for name in CLASSES:
        entry = classes.get(name)
        if entry is None:
            continue
        one, two, three = entry["M1"], entry["M2"], entry["M3"]
        best = ("–" if one["best"] is None else f"{_pct(one['best'])} ({one['baseline']})") + _unmeasured_note(one)
        target = ("–" if two["target"] is None else f"{_pct(two['target'])}" + (
            f" ({two['baseline']})" if two["baseline"] else "")) + _unmeasured_note(two)
        hard = "–" if three["fpr"] is None else f"{three['fpr'] * 100:.2f} ({three['flags']}/{three['rows']})"
        lines.append(f"| {name} | {_decider(entry['en'])} | {_decider(entry['de'])} | {_pct(one['ark'])} | {best} | "
                     f"{_verdict(one['met'])} | {_pct(two['ark'])} | {target} | {_verdict(two['met'])} | {hard} | "
                     f"{_verdict(three['met'])} |")
    lines += ["", "## M4 breadth", "", *breadth_lines(breadth_result), ""]
    counts = {key: sum(1 for entry in classes.values() if entry[key]["met"]) for key in ("M1", "M2", "M3")}
    counts["M4"] = sum(1 for entry in breadth_result.values() if entry["met"])
    lines.append("Classes meeting each milestone: " + ", ".join(f"{key} {value}/{len(CLASSES)}"
                                                                 for key, value in counts.items()) + ".")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("breadth", help="M4 per class from the taxonomy and the goldens (Markdown)")
    r = commands.add_parser("report", help="M1–M4 on a split (the holdout) into a Markdown report")
    r.add_argument("--split", type=Path, required=True, help="split root (holdout)")
    r.add_argument("--predictions", type=Path, required=True, help="Core predictions of the split (L1 cascade)")
    r.add_argument("--baseline-cache", type=Path, required=True, help="run_baselines.py cache of the split")
    r.add_argument("--m3-predictions", type=Path, help="Core predictions with milestones-config.json (balanced)")
    r.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    result = breadth(TAXONOMY.load(), TAXONOMY.load_goldens())
    if args.command == "breadth":
        print("\n".join(breadth_lines(result)))
        return 0 if all(entry["met"] for entry in result.values()) else 1
    try:
        classes = holdout_milestones(args.split, args.predictions, args.baseline_cache, args.m3_predictions)
    except (ValueError, OSError) as exc:
        print(f"threat milestones: error: {exc}", file=sys.stderr)
        return 2
    m3_mode = "balanced" if args.m3_predictions else "the default (strict) modes"
    args.out.write_text(render(result, classes, f"`{args.split.name}`; M3 in {m3_mode}"), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
