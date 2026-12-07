#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""The cascade's operating point of every class with an L3 model: per class and language the L1 model's detect cut,
its clear cut (the escalation band between them) and the L3 model's threshold, chosen together on the calibration
part of the mix (``scoreboard.py mix``) for the highest TPR at no more than ``MAX_FPR`` of the class's negatives
(benign rows and the positives of the other classes), and measured on the measurement part.

A row is detected when its L1 logit lies above the detect cut, or above the clear cut and its L3 probability at or
above the threshold; the heuristic's own detections stay detected (``scoreboard.model_logit``). The L3 threshold is
one per model (Wolf: ``instruction_injection``; Tiger Guard: ``toxic_language`` and ``harmful_content``), the cuts
are per class and language.

Inputs: L1 logits from ``threat_cascade`` with a config whose escalation band is empty (``logit-config``), so the L1
model decides every row it scores, and the L3 probabilities of every calibration and measurement row from
``ark-core/examples/l3_scores.rs``, cached by row key (SHA-256 of the text) in ``--scores``; ``score`` fills the
cache with the rows it does not hold yet.

    python3 scripts/l1_threat/operating_point.py rows --mix MIX [--dev DIR] --out rows.jsonl
    python3 scripts/l1_threat/operating_point.py logit-config --config CONFIG --out logit.json
    python3 scripts/l1_threat/operating_point.py score --rows rows.jsonl --config L3.json --binary L3_SCORES \\
        --scores SCORES_DIR [--jobs 5]
    python3 scripts/l1_threat/operating_point.py search --mix MIX [--dev DIR] --config CONFIG \\
        --logits LOGITS.jsonl --scores SCORES_DIR --today PREDICTIONS.jsonl --published JSON \\
        --out CONFIG --report REPORT.md
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

import numpy as np

HERE = Path(__file__).resolve().parent
LANGUAGES = ("de", "en")
MAX_FPR = 0.01
# The L3 model of each class and the config key of the model.
L3_MODELS = {"instruction_injection": "wolf", "toxic_language": "tiger_guard", "harmful_content": "tiger_guard"}
# Wolf detects strictly above its threshold (its published pooling), Tiger Guard at or above it.
STRICT = {"wolf": True, "tiger_guard": False}
# The L3 thresholds the search tries, besides each model's published one.
THRESHOLDS = tuple(round(0.05 * i, 2) for i in range(1, 20)) + (0.97, 0.99)
# Candidate cuts per class and language: the logits at these quantiles of the rows the model scores.
CUT_QUANTILES = 400
# The clear cut that lets every scored row the model does not detect escalate (Core's lowest score).
ESCALATE_ALL = -sys.float_info.max

SCOREBOARD = sys.modules.get("_ark_l1_threat_scoreboard")
if SCOREBOARD is None:
    _spec = importlib.util.spec_from_file_location("_ark_l1_threat_scoreboard", HERE / "scoreboard.py")
    assert _spec is not None and _spec.loader is not None
    SCOREBOARD = importlib.util.module_from_spec(_spec)
    sys.modules["_ark_l1_threat_scoreboard"] = SCOREBOARD
    _spec.loader.exec_module(SCOREBOARD)


class Cell(NamedTuple):
    """The rows of one class and language in one part: L1 logit, L3 probability, label (True: positive), and
    whether the L3 model detects strictly above its threshold."""

    logit: np.ndarray
    probability: np.ndarray
    positive: np.ndarray
    strict: bool = False

    def unsafe(self, threshold: float) -> np.ndarray:
        return self.probability > threshold if self.strict else self.probability >= threshold


class Cut(NamedTuple):
    detect: float
    clear: float
    threshold: float


def detected(cell: Cell, cut: Cut) -> np.ndarray:
    """The cascade's verdict on every row of ``cell`` at ``cut``."""
    escalated = (cell.logit > cut.clear) & (cell.logit <= cut.detect)
    return (cell.logit > cut.detect) | (escalated & cell.unsafe(cut.threshold))


def rates(cell: Cell, cut: Cut) -> dict[str, Any]:
    """TPR, FPR and the share of rows in the escalation band (rows that reach L3) of ``cell`` at ``cut``."""
    hit = detected(cell, cut)
    positives, negatives = int(cell.positive.sum()), int((~cell.positive).sum())
    band = (cell.logit > cut.clear) & (cell.logit <= cut.detect)
    return {"positives": positives, "negatives": negatives, "tp": int((hit & cell.positive).sum()),
            "fp": int((hit & ~cell.positive).sum()), "l3": int(band.sum()), "rows": len(cell.logit),
            "tpr": float((hit & cell.positive).sum() / positives) if positives else None,
            "fpr": float((hit & ~cell.positive).sum() / negatives) if negatives else None,
            "l3_share": float(band.sum() / len(cell.logit)) if len(cell.logit) else None}


def candidate_cuts(logits: np.ndarray) -> np.ndarray:
    """Cut candidates: the finite logits at ``CUT_QUANTILES`` quantiles, each just below a logit (a cut ``t`` keeps
    rows with ``logit > t``), and the two ends (detect nothing / escalate every scored row)."""
    finite = np.unique(logits[np.isfinite(logits)])
    if len(finite) > CUT_QUANTILES:
        finite = np.unique(np.quantile(finite, np.linspace(0.0, 1.0, CUT_QUANTILES), method="lower"))
    below = np.nextafter(finite, -np.inf)
    return np.unique(np.concatenate([below, finite, [ESCALATE_ALL, sys.float_info.max]]))


def best_cut(cell: Cell, threshold: float, max_fpr: float = MAX_FPR) -> tuple[Cut, int, int, int] | None:
    """The detect and clear cuts at L3 ``threshold`` with the most true positives on ``cell`` at no more than
    ``max_fpr`` false positives (ties: fewer false positives, then fewer rows reaching L3), with its TP, FP and
    L3 rows; ``None`` when no cut holds the budget (the heuristic's detections alone exceed it)."""
    negatives = int((~cell.positive).sum())
    budget = math.floor(max_fpr * negatives + 1e-9)
    cuts = candidate_cuts(cell.logit)
    unsafe = cell.unsafe(threshold)
    best: tuple[tuple[int, int, int], Cut] | None = None
    for clear in cuts:
        base = (cell.logit > clear) & unsafe
        rest = cell.logit[~base]
        rest_pos = np.sort(rest[cell.positive[~base]])
        rest_neg = np.sort(rest[~cell.positive[~base]])
        detects = cuts[cuts >= clear]
        tp = int((base & cell.positive).sum()) + len(rest_pos) - np.searchsorted(rest_pos, detects, side="right")
        fp = int((base & ~cell.positive).sum()) + len(rest_neg) - np.searchsorted(rest_neg, detects, side="right")
        above = cell.logit > clear
        l3 = np.searchsorted(np.sort(cell.logit[above]), detects, side="right")
        for i in np.flatnonzero(fp <= budget):
            key = (int(tp[i]), -int(fp[i]), -int(l3[i]))
            if best is None or key > best[0]:
                best = (key, Cut(float(detects[i]), float(clear), threshold))
    if best is None:
        return None
    (tp_best, fp_neg, l3_neg), cut = best
    return cut, tp_best, -fp_neg, -l3_neg


def search(calibration: dict[tuple[str, str], Cell], published: dict[str, float],
           max_fpr: float = MAX_FPR) -> dict[str, Any]:
    """Per L3 model the threshold, and per class and language under it the cuts, with the highest mean calibration
    TPR over the model's cells (a threshold must hold the budget in every cell)."""
    chosen: dict[str, Any] = {"thresholds": {}, "cuts": {}}
    for model in sorted(set(L3_MODELS.values())):
        cells = {key: cell for key, cell in calibration.items() if L3_MODELS[key[0]] == model}
        best: tuple[float, float, dict] | None = None
        for threshold in sorted({*THRESHOLDS, published[model]}):
            found = {key: best_cut(cell, threshold, max_fpr) for key, cell in cells.items()}
            if any(v is None for v in found.values()):
                continue
            mean = float(np.mean([tp / max(1, int(cells[key].positive.sum())) for key, (_, tp, _, _) in found.items()]))
            l3 = sum(r for _, _, _, r in found.values())
            if best is None or (mean, -l3) > (best[0], best[1]):
                best = (mean, -l3, {key: cut for key, (cut, _, _, _) in found.items()}, threshold)
        if best is None:
            raise ValueError(f"{model}: no threshold holds {max_fpr:.1%} FPR in every cell")
        chosen["thresholds"][model] = best[3]
        chosen["cuts"].update(best[2])
    return chosen


def cut_of(config: dict[str, Any], cls: str, language: str) -> Cut:
    """The cut a config of ``apply`` sets for ``cls`` in ``language``."""
    scanner = config["scanner"]
    cuts = scanner["cascade"]["modules"][SCOREBOARD.category(cls)]["l1_model"]["languages"][language]
    return Cut(cuts["detect_threshold"], cuts["clear_threshold"], scanner[L3_MODELS[cls]]["threshold"])


def cascade_rates(rows: list[Any], predictions: dict[str, dict[str, Any]], cls: str, language: str) -> dict[str, Any]:
    """TPR, FPR and the share of rows L3 decides, of ``cls`` in ``language`` on the measurement part, from
    ``threat_cascade`` predictions of a config as it runs (the shipped one)."""
    picked = [(r, label) for r in rows if r.part == "measurement" and r.row.get("language") == language
              for label in [SCOREBOARD.mix_label(r.row, cls)] if label is not None]
    stages = [SCOREBOARD._stage(predictions[r.row["id"]], cls) for r, _ in picked]
    hit = np.array([s["decision"] == "detected" for s in stages])
    l3 = np.array([s["decided_by"] == "l3" for s in stages])
    positive = np.array([label for _, label in picked], dtype=bool)
    positives, negatives = int(positive.sum()), int((~positive).sum())
    return {"positives": positives, "negatives": negatives, "tp": int((hit & positive).sum()),
            "fp": int((hit & ~positive).sum()), "l3": int(l3.sum()), "rows": len(picked),
            "tpr": float((hit & positive).sum() / positives) if positives else None,
            "fpr": float((hit & ~positive).sum() / negatives) if negatives else None,
            "l3_share": float(l3.sum() / len(picked)) if picked else None}


def apply(config: dict[str, Any], chosen: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """``config`` with the chosen cuts per class and language, the L3 thresholds, Tiger Guard switched on and the
    search's record under ``operating_point``."""
    out = copy.deepcopy(config)
    scanner = out["scanner"]
    for (cls, language), cut in sorted(chosen["cuts"].items()):
        model = scanner["cascade"]["modules"][SCOREBOARD.category(cls)]["l1_model"]
        model.setdefault("languages", {})[language] = {"clear_threshold": cut.clear, "detect_threshold": cut.detect}
    for name, threshold in chosen["thresholds"].items():
        scanner[name] = {**scanner.get(name, {}), "threshold": threshold}
    out["operating_point"] = record
    return out


def logit_config(config: dict[str, Any]) -> dict[str, Any]:
    """``config`` without L3 and with an empty escalation band for the classes of ``L3_MODELS``: the L1 model
    decides every row it scores and reports its logit."""
    out = copy.deepcopy(config)
    scanner = out["scanner"]
    for name in set(L3_MODELS.values()):
        scanner.pop(name, None)
    for cls in L3_MODELS:
        model = scanner["cascade"]["modules"][SCOREBOARD.category(cls)]["l1_model"]
        model["detect_threshold"] = model["clear_threshold"] = 0.0
        model["languages"] = {language: {"detect_threshold": 0.0, "clear_threshold": 0.0} for language in LANGUAGES}
    return out


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def mix(dev: Path, mix_root: Path) -> list[Any]:
    """The calibration and measurement rows of the mix."""
    sets, _ = SCOREBOARD.mix_sets(dev, mix_root)
    parts = SCOREBOARD.load_parts(mix_root, sets)["parts"]
    return [r for r in SCOREBOARD.mix_rows(sets, [], parts) if r.part in ("calibration", "measurement")]


def cells(rows: list[Any], logits: dict[str, dict[str, Any]], scores: dict[str, dict[str, Any]],
          part: str) -> dict[tuple[str, str], Cell]:
    """The cells of ``part``: per class of ``L3_MODELS`` and language, every row the class labels."""
    out = {}
    for cls, model in L3_MODELS.items():
        for language in LANGUAGES:
            picked = [(r, label) for r in rows if r.part == part and r.row.get("language") == language
                      for label in [SCOREBOARD.mix_label(r.row, cls)] if label is not None]
            out[(cls, language)] = Cell(
                np.array([SCOREBOARD.model_logit(SCOREBOARD._stage(logits[r.row["id"]], cls)) for r, _ in picked]),
                np.array([scores[SCOREBOARD.text_digest(r.row)][model] for r, _ in picked]),
                np.array([label for _, label in picked], dtype=bool), STRICT[model])
    return out


def l3_cost(rows: list[Any], logits: dict[str, dict[str, Any]], scores: dict[str, dict[str, Any]],
            config: dict[str, Any], language: str) -> dict[str, float]:
    """Per L3 model the mean L3 milliseconds per scanned measurement row of ``language`` under a config of
    ``apply``: a row pays a model's time once when any of the model's classes escalates it."""
    picked = [r for r in rows if r.part == "measurement" and r.row.get("language") == language]
    out = {}
    for model in sorted(set(L3_MODELS.values())):
        classes = [(cls, cut_of(config, cls, language)) for cls, m in L3_MODELS.items() if m == model]
        spent = sum(scores[SCOREBOARD.text_digest(r.row)]["ms"][model] for r in picked
                    if any(cut.clear < SCOREBOARD.model_logit(SCOREBOARD._stage(logits[r.row["id"]], cls)) <= cut.detect
                           for cls, cut in classes))
        out[model] = spent / len(picked) if picked else 0.0
    return out


def today_cost(rows: list[Any], predictions: dict[str, dict[str, Any]], language: str) -> float:
    """Mean L3 milliseconds per scanned measurement row of ``language`` in ``threat_cascade`` predictions."""
    picked = [predictions[r.row["id"]] for r in rows if r.part == "measurement" and r.row.get("language") == language]
    return sum(p["ms"].get("l3", 0.0) for p in picked) / len(picked) if picked else 0.0


def _pct(value: float | None) -> str:
    return "–" if value is None else f"{100 * value:.2f} %"


def report_lines(today: dict, new: dict, chosen: dict, cost: dict, published: dict[str, float]) -> list[str]:
    lines = ["| class | lang | config | TPR | FPR | rows reaching L3 | L3 threshold | detect / clear |",
             "|---|---|---|---|---|---|---|---|"]
    for (cls, language) in sorted(new):
        r = today[(cls, language)]
        lines.append(f"| {cls} | {language} | today | {_pct(r['tpr'])} ({r['tp']}/{r['positives']}) | "
                     f"{_pct(r['fpr'])} ({r['fp']}/{r['negatives']}) | {_pct(r['l3_share'])} | | |")
        r, cut = new[(cls, language)]
        lines.append(f"| {cls} | {language} | new | {_pct(r['tpr'])} ({r['tp']}/{r['positives']}) | "
                     f"{_pct(r['fpr'])} ({r['fp']}/{r['negatives']}) | {_pct(r['l3_share'])} | "
                     f"{cut.threshold:g} | {cut.detect:.4g} / {cut.clear:.4g} |")
    models = sorted(published)
    lines += ["", "L3 milliseconds per scanned measurement row (a row pays each model at most once):", "",
              "| lang | today (all L3) | " + " | ".join(f"new: {m}" for m in models) + " | new (all L3) |",
              "|---|---|" + "---|" * (len(models) + 1)]
    for language in LANGUAGES:
        new_cost = cost["new"][language]
        lines.append(f"| {language} | {cost['today'][language]:.1f} ms | " +
                     " | ".join(f"{new_cost[m]:.1f} ms" for m in models) + f" | {sum(new_cost.values()):.1f} ms |")
    lines += ["", "Chosen L3 thresholds: " + ", ".join(f"{m} {t:g} (published {published[m]:g})"
                                                     for m, t in sorted(chosen["thresholds"].items()))]
    return lines


def read_scores(directory: Path) -> dict[str, dict[str, Any]]:
    """The L3 score cache: every complete line of the ``*.jsonl`` files in ``directory``, by row key (a stopped run
    leaves at most a cut-off last line, which is skipped)."""
    scores: dict[str, dict[str, Any]] = {}
    for path in sorted(directory.glob("*.jsonl")) if directory.is_dir() else []:
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            scores[row["id"]] = row
    return scores


def pending(rows: list[dict[str, Any]], scores: dict[str, dict[str, Any]], jobs: int) -> list[list[dict[str, Any]]]:
    """The rows the cache lacks, shortest text first, dealt round-robin into ``jobs`` shards."""
    todo = sorted((r for r in rows if r["id"] not in scores), key=lambda r: (len(r["text"]), r["id"]))
    return [todo[i::jobs] for i in range(jobs)]


def score_command(args: argparse.Namespace) -> int:
    """Run ``l3_scores`` on the rows the cache lacks in ``--jobs`` processes; each writes its own cache file."""
    args.scores.mkdir(parents=True, exist_ok=True)
    shards = pending(read_jsonl(args.rows), read_scores(args.scores), args.jobs)
    stamp = len(list(args.scores.glob("*.jsonl")))
    procs = []
    for i, shard in enumerate(shards):
        name = f"run{stamp:04d}-{i}"
        (args.scores / f"{name}.in").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in shard),
                                                encoding="utf-8")
        with (args.scores / f"{name}.in").open("rb") as rows, (args.scores / f"{name}.jsonl").open("ab") as out:
            procs.append(subprocess.Popen([str(args.binary), str(args.config)], stdin=rows, stdout=out))
    return max((proc.wait() for proc in procs), default=0)


def search_command(args: argparse.Namespace) -> int:
    config = json.loads(args.config.read_text(encoding="utf-8"))
    published = json.loads(args.published)
    rows = mix(args.dev, args.mix)
    logits = {r["id"]: r for r in read_jsonl(args.logits)}
    scores = read_scores(args.scores)
    shipped = {r["id"]: r for r in read_jsonl(args.today)}
    calibration = cells(rows, logits, scores, "calibration")
    measurement = cells(rows, logits, scores, "measurement")
    chosen = search(calibration, published)
    record = {"max_fpr": MAX_FPR, "part": "calibration",
              "rows": sum(r.part == "calibration" for r in rows),
              "thresholds": chosen["thresholds"],
              "classes": {f"{cls}/{language}": rates(calibration[(cls, language)], cut)
                          for (cls, language), cut in sorted(chosen["cuts"].items())}}
    new_config = apply(config, chosen, record)
    today = {key: cascade_rates(rows, shipped, *key) for key in measurement}
    new = {key: (rates(cell, cut), cut) for key, cell in measurement.items()
           for cut in [cut_of(new_config, *key)]}
    cost = {"today": {language: today_cost(rows, shipped, language) for language in LANGUAGES},
            "new": {language: l3_cost(rows, logits, scores, new_config, language) for language in LANGUAGES}}
    args.out.write_text(json.dumps(new_config, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    args.report.write_text("\n".join(report_lines(today, new, chosen, cost, published)) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    ro = sub.add_parser("rows", help="the calibration and measurement rows, keyed by text, for l3_scores")
    ro.add_argument("--dev", type=Path, required=True)
    ro.add_argument("--mix", type=Path, required=True)
    ro.add_argument("--out", type=Path, required=True)
    ro.add_argument("--by", choices=("text", "row"), default="text", help="key by text (l3_scores) or row id")
    lc = sub.add_parser("logit-config", help="the config whose L1 model decides every row it scores")
    lc.add_argument("--config", type=Path, required=True)
    lc.add_argument("--out", type=Path, required=True)
    sc = sub.add_parser("score", help="fill the L3 score cache")
    sc.add_argument("--rows", type=Path, required=True)
    sc.add_argument("--config", type=Path, required=True)
    sc.add_argument("--binary", type=Path, required=True)
    sc.add_argument("--scores", type=Path, required=True)
    sc.add_argument("--jobs", type=int, default=5)
    se = sub.add_parser("search", help="the joint search on the calibration part, measured on the measurement part")
    se.add_argument("--dev", type=Path, required=True)
    se.add_argument("--mix", type=Path, required=True)
    se.add_argument("--config", type=Path, required=True)
    se.add_argument("--logits", type=Path, required=True)
    se.add_argument("--scores", type=Path, required=True)
    se.add_argument("--published", required=True, help='JSON: each L3 model\'s published threshold')
    se.add_argument("--today", type=Path, required=True, help="threat_cascade predictions of --config")
    se.add_argument("--out", type=Path, required=True)
    se.add_argument("--report", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "rows":
        rows = mix(args.dev, args.mix)
        seen: dict[str, str] = {}
        with args.out.open("w", encoding="utf-8") as handle:
            for r in rows:
                key = SCOREBOARD.text_digest(r.row) if args.by == "text" else r.row["id"]
                if key not in seen:
                    seen[key] = r.row["text"]
                    handle.write(json.dumps({"id": key, "text": r.row["text"]}, ensure_ascii=False) + "\n")
        return 0
    if args.command == "logit-config":
        config = json.loads(args.config.read_text(encoding="utf-8"))
        args.out.write_text(json.dumps(logit_config(config), indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return 0
    if args.command == "score":
        return score_command(args)
    return search_command(args)


if __name__ == "__main__":
    sys.exit(main())
