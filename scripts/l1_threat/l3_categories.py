#!/usr/bin/env python3
"""Tiger Guard, the L3 of toxic_language and harmful_content, against the L1 systems on the same mix rows.

Inputs are two Core prediction directories of the dev split and the mix (``scoreboard.py predict`` of the same
cascade config, once without and once with the ``tiger_guard`` key). Per class and language, on the measurement part
of the mix, at cuts from the calibration part's negatives only (0.1 % and 1 % FPR, ``scoreboard.fair_cells``):

- ``rules``: the L1 score curve;
- ``l1_model``: the cascade's L1 answer (``scoreboard.decision_score``), re-cut;
- ``cascade``: the cascade without Tiger Guard, at its own cuts;
- ``cascade_tiger``: the cascade with Tiger Guard, at its own cuts (Tiger Guard at its published 0.5);
- ``cascade_tiger_score``: the cascade with Tiger Guard, the deciding stage's score re-cut.

Reference systems (``--reference NAME=JSONL``, rows ``{"id", "scores": {class: score}}``) are cut the same way.
The report also gives the share of rows each class sends to L3 and the L3 time per scanned row.

Run: ``python3 scripts/l1_threat/l3_categories.py --dev DEV --mix MIX --l1 DIR --l3 DIR --output OUT.json
[--markdown OUT.md]``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ablation as ABLATION  # noqa: E402

SCOREBOARD = ABLATION.SCOREBOARD

L3_CLASSES = ("toxic_language", "harmful_content")
SYSTEMS = (
    ("rules", "rules only"),
    ("l1_model", "L1 model"),
    ("cascade", "cascade without Tiger Guard"),
    ("cascade_tiger", "cascade with Tiger Guard"),
    ("cascade_tiger_score", "cascade with Tiger Guard, re-cut"),
)
# Systems scored at their own decision (``fair_cells(decision=True)``).
DECISION_SYSTEMS = frozenset({"cascade", "cascade_tiger"})


def system_scores(l1: dict[str, Any], l3: dict[str, Any]) -> dict[str, dict[str, float]]:
    """System -> class -> score of one row from its prediction without (``l1``) and with Tiger Guard (``l3``)."""
    return {
        "rules": SCOREBOARD.prediction_scores(l1, "rules"),
        "l1_model": SCOREBOARD.prediction_scores(l1, "l1_model"),
        "cascade": SCOREBOARD.prediction_scores(l1, "cascade"),
        "cascade_tiger": SCOREBOARD.prediction_scores(l3, "cascade"),
        "cascade_tiger_score": SCOREBOARD.prediction_scores(l3, "l1_model"),
    }


def l3_share(rows: Iterable[tuple[dict[str, Any], dict[str, Any], str]],
             classes: Iterable[str] = L3_CLASSES) -> dict[str, dict[str, Any]]:
    """Per class and language, over ``(row, prediction with L3, part)`` of the measurement part: the rows, the share
    the class sent to L3 (``decided_by == "l3"``) and the L3 milliseconds per scanned row (``ms.l3``, which counts
    one model pass per text however many classes escalated)."""
    rows = list(rows)
    out: dict[str, dict[str, Any]] = {}
    for cls in classes:
        counts: dict[str, list[float]] = {}
        for row, prediction, part in rows:
            if part != "measurement":
                continue
            stage = prediction.get("cascade", {}).get(cls)
            for language in ("all", row.get("language") or "unknown"):
                total = counts.setdefault(language, [0, 0, 0.0])
                total[0] += 1
                total[1] += int(stage is not None and stage["decided_by"] == "l3")
                total[2] += float(prediction.get("ms", {}).get("l3", 0.0))
        out[cls] = {language: {"rows": n, "l3_rows": hit, "share": hit / n if n else None,
                               "l3_ms_per_row": round(ms / n, 3) if n else None}
                    for language, (n, hit, ms) in counts.items() if language in SCOREBOARD.LANGUAGES}
    return out


def read_predictions(entries: list[Any], directory: Path) -> dict[str, dict[str, Any]]:
    found = SCOREBOARD.core_predictions(entries, directory)
    if len(found) != len(entries):
        raise ValueError(f"{directory}: no Core predictions for every set of the mix and the report sets")
    return {p["id"]: p for entry in entries for p in SCOREBOARD.BASELINES.read_rows(found[entry.set_id])}


def evaluate(dev: Path, mix: Path, l1_dir: Path, l3_dir: Path,
             references: dict[str, Path]) -> dict[str, Any]:
    sets, report_sets = SCOREBOARD.mix_sets(dev, mix)
    everything = sets + report_sets
    rows = SCOREBOARD.mix_rows(sets, report_sets, SCOREBOARD.load_parts(mix, sets)["parts"])
    l1, l3 = read_predictions(everything, l1_dir), read_predictions(everything, l3_dir)
    scores: dict[str, dict[str, dict[str, float]]] = {name: {} for name, _ in SYSTEMS}
    for row_id, prediction in l1.items():
        for name, by_class in system_scores(prediction, l3[row_id]).items():
            scores[name][row_id] = by_class
    for name, path in references.items():
        scores[name] = {r["id"]: r["scores"] for r in SCOREBOARD.BASELINES.read_rows(path)}
    systems = {name: SCOREBOARD.fair_cells(rows, by_row, L3_CLASSES, decision=name in DECISION_SYSTEMS)
               for name, by_row in scores.items()}
    share = l3_share((r.row, l3[r.row["id"]], r.part) for r in rows)
    return {"classes": list(L3_CLASSES), "systems": systems, "l3": share,
            "references": sorted(references)}


def markdown(report: dict[str, Any]) -> list[str]:
    """One table per FPR level: TPR / FPR on the measurement part per system, then the L3 share."""
    names = dict(SYSTEMS) | {name: name for name in report["references"]}
    systems = [name for name in names if name in report["systems"]]
    lines: list[str] = []
    for fpr in (f"{level:g}" for level in SCOREBOARD.FPRS[::-1]):
        lines += [f"### TPR / FPR (%) at {SCOREBOARD._fpr_label(fpr)} FPR, measurement part", "",
                  "| class | lang | pos | neg | " + " | ".join(names[s] for s in systems) + " |",
                  "|" + "---|" * (4 + len(systems))]
        for cls in report["classes"]:
            for language in SCOREBOARD.LANGUAGES:
                cells = [report["systems"][s].get(cls, {}).get(language) for s in systems]
                first = next((c for c in cells if c is not None), None)
                if first is None:
                    continue
                m = first[fpr]["measurement"]
                values = [SCOREBOARD.NO_CLASS if c is None else SCOREBOARD._tpr_fpr(c[fpr]["measurement"], fpr, c[fpr])
                          for c in cells]
                lines.append(f"| {cls} | {language} | {m['pos']} | {m['neg']} | " + " | ".join(values) + " |")
        lines.append("")
    lines += ["### Rows sent to L3 (measurement part)", "",
              "| class | lang | rows | to L3 | share | L3 ms per scanned row |", "|---|---|---|---|---|---|"]
    for cls in report["classes"]:
        for language, cell in report["l3"].get(cls, {}).items():
            share = "–" if cell["share"] is None else f"{cell['share'] * 100:.2f} %"
            lines.append(f"| {cls} | {language} | {cell['rows']} | {cell['l3_rows']} | {share} | "
                         f"{cell['l3_ms_per_row']} |")
    return lines + [""]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--dev", type=Path, required=True)
    parser.add_argument("--mix", type=Path, required=True)
    parser.add_argument("--l1", type=Path, required=True, help="Core predictions of the config without tiger_guard")
    parser.add_argument("--l3", type=Path, required=True, help="Core predictions of the same config with tiger_guard")
    parser.add_argument("--reference", action="append", default=[], metavar="NAME=JSONL")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args(argv)
    references = {name: Path(path) for name, path in (item.split("=", 1) for item in args.reference)}
    report = evaluate(args.dev, args.mix, args.l1, args.l3, references)
    args.output.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text("\n".join(markdown(report)), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
