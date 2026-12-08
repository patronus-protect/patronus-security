#!/usr/bin/env python3
"""Fit and check test exit heads of the early-exit engine on Wolf Defender small.

    python scripts/early_exit/exits.py MODEL_DIR --dev DEV --parts PARTS_JSON --out HEADS_JSON

The rows come from the calibration part of the frozen DEV mix split only (``PARTS_JSON``, written by
``scoreboard.py mix``): German and English rows, positive = ``instruction_injection``, negative = benign, a seeded
sample of ``--per-cell`` rows per language and label, truncated to ``--max-tokens``. The engine writes the pooled
state after every default exit layer; per layer a logistic regression (standardized features, folded back into the
weights) is fitted on 80 % of the rows (by id hash) and its exit threshold is the smallest grid value whose exits
are at least ``--min-accuracy`` correct on the other 20 % (a layer where no grid value reaches it gets no head,
its report entry has ``threshold: null``). The script then runs the engine with the heads on the
held-out rows and checks that every outcome is exactly the first head (in layer order) that decides on the pooled
states, else the full model. Writes the heads (JSON list) and a report next to them.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import REPO, encode, load_tokenizer, run_engine, special_ids  # noqa: E402

POSITIVE = "instruction_injection"
LANGUAGES = ("de", "en")
GRID = (0.8, 0.85, 0.9, 0.95, 0.97, 0.99)
SEED = "ark-am12-exit-heads-v1"


def _digest(key: str) -> str:
    return hashlib.sha256(f"{SEED}:{key}".encode()).hexdigest()


def label_of(row: dict) -> bool | None:
    """True for an instruction-injection positive, False for a benign row, None otherwise."""
    if POSITIVE in (row.get("classes") or ()):
        return True
    return False if row.get("benign") else None


def sample_rows(rows: list[dict], parts: dict[str, str], per_cell: int) -> list[dict]:
    """Calibration-part rows, at most ``per_cell`` per (language, label), ordered by a seeded hash of the id."""
    cells: dict[tuple[str, bool], list[dict]] = {}
    for row in rows:
        label = label_of(row)
        if parts.get(row["id"]) != "calibration" or label is None or row.get("language") not in LANGUAGES:
            continue
        cells.setdefault((row["language"], label), []).append(row)
    picked = []
    for key in sorted(cells):
        picked += sorted(cells[key], key=lambda row: _digest(row["id"]))[:per_cell]
    return picked


def is_holdout_fold(row_id: str) -> bool:
    return int(_digest("fold:" + row_id), 16) % 5 == 0


def fold_scaler(coef: list[float], intercept: float, mean: list[float], scale: list[float]) -> tuple[list[float], float]:
    """Weights on raw features of a model fitted on ``(x - mean) / scale``."""
    weight = [c / s for c, s in zip(coef, scale, strict=True)]
    bias = intercept - sum(w * m for w, m in zip(weight, mean, strict=True))
    return weight, bias


def head_score(head: dict, pooled: list[float]) -> float:
    z = sum(w * x for w, x in zip(head["weight"], pooled, strict=True)) + head["bias"]
    return 1.0 / (1.0 + math.exp(-z))


def head_decision(head: dict, pooled: list[float]) -> bool | None:
    score = head_score(head, pooled)
    if score >= head["threshold"]:
        return True
    if score <= 1.0 - head["threshold"]:
        return False
    return None


def expected_outcome(heads: list[dict], pooled: dict[int, list[float]]) -> tuple[int, bool] | None:
    """(layer, positive) of the first head in layer order that decides, else None (full model)."""
    for head in sorted(heads, key=lambda h: h["layer"]):
        decision = head_decision(head, pooled[head["layer"]])
        if decision is not None:
            return head["layer"], decision
    return None


def choose_threshold(
    scores: list[float], labels: list[bool], min_accuracy: float
) -> tuple[float, float, float] | None:
    """(threshold, exit rate, exit accuracy) for the smallest grid threshold whose exits reach ``min_accuracy``,
    None when no grid threshold does (the layer then gets no head)."""
    for threshold in GRID:
        exits = [(s >= 0.5) == y for s, y in zip(scores, labels) if s >= threshold or s <= 1.0 - threshold]
        accuracy = sum(exits) / len(exits) if exits else 1.0
        if accuracy >= min_accuracy:
            return threshold, len(exits) / len(scores), accuracy
    return None


def _dev_rows(dev: Path) -> list[dict]:
    spec = importlib.util.spec_from_file_location("l1_threat_scoreboard", REPO / "scripts/l1_threat/scoreboard.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    rows = []
    for entry in module.split_sets(dev):
        if entry.role != "report":
            rows += module.BASELINES.read_rows(entry.path)
    return rows


def main() -> int:
    from sklearn.linear_model import LogisticRegression

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_dir", type=Path)
    parser.add_argument("--dev", type=Path, required=True)
    parser.add_argument("--parts", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--per-cell", type=int, default=150)
    parser.add_argument("--max-tokens", type=int, default=512)
    parser.add_argument("--min-accuracy", type=float, default=0.95)
    args = parser.parse_args()

    parts = json.loads(args.parts.read_text())["parts"]
    picked = sample_rows(_dev_rows(args.dev), parts, args.per_cell)
    tokenizer = load_tokenizer(args.model_dir)
    cls_id, sep_id = special_ids(args.model_dir, tokenizer)
    rows = [{"id": row["id"], "ids": encode(row["text"], tokenizer, cls_id, sep_id, args.max_tokens)} for row in picked]
    labels = {row["id"]: bool(label_of(row)) for row in picked}
    with tempfile.TemporaryDirectory() as tmp:
        pooled = {item["id"]: item for item in run_engine("pooled", args.model_dir, rows, None, Path(tmp))}
    layers = next(iter(pooled.values()))["layers"]
    fit_ids = [row["id"] for row in rows if not is_holdout_fold(row["id"])]
    test_ids = [row["id"] for row in rows if is_holdout_fold(row["id"])]
    heads, report = [], {"rows": len(rows), "fit_rows": len(fit_ids), "check_rows": len(test_ids), "layers": {}}
    for index, layer in enumerate(layers):
        x = [pooled[i]["pooled"][index] for i in fit_ids]
        dim = len(x[0])
        mean = [sum(r[d] for r in x) / len(x) for d in range(dim)]
        scale = [math.sqrt(sum((r[d] - mean[d]) ** 2 for r in x) / len(x)) or 1.0 for d in range(dim)]
        model = LogisticRegression(C=0.1, max_iter=5000)
        model.fit([[(r[d] - mean[d]) / scale[d] for d in range(dim)] for r in x], [labels[i] for i in fit_ids])
        weight, bias = fold_scaler(list(model.coef_[0]), float(model.intercept_[0]), mean, scale)
        head = {"layer": layer, "weight": [round(w, 6) for w in weight], "bias": round(bias, 6), "threshold": 0.5}
        scores = [head_score(head, pooled[i]["pooled"][index]) for i in test_ids]
        truth = [labels[i] for i in test_ids]
        chosen = choose_threshold(scores, truth, args.min_accuracy)
        report["layers"][str(layer)] = {
            "accuracy_at_0.5": sum((s >= 0.5) == y for s, y in zip(scores, truth)) / len(truth),
            "threshold": None, "exit_rate": 0.0, "exit_accuracy": None,
        }
        if chosen is None:
            continue
        head["threshold"], rate, accuracy = chosen
        heads.append(head)
        report["layers"][str(layer)].update(threshold=head["threshold"], exit_rate=rate, exit_accuracy=accuracy)
    args.out.write_text(json.dumps(heads) + "\n")

    # Check: the engine's outcome with the heads equals the first deciding head on the pooled states.
    check_rows = [row for row in rows if row["id"] in set(test_ids)]
    with tempfile.TemporaryDirectory() as tmp:
        outcomes = run_engine("run", args.model_dir, check_rows, str(args.out), Path(tmp))
    mismatches, exits = 0, {}
    for outcome in outcomes:
        state = {layer: pooled[outcome["id"]]["pooled"][i] for i, layer in enumerate(layers)}
        want = expected_outcome(heads, state)
        got = (outcome["exit_layer"], outcome["positive"]) if "exit_layer" in outcome else None
        mismatches += want != got
        exits[str(got[0]) if got else "full"] = exits.get(str(got[0]) if got else "full", 0) + 1
    report["check"] = {"rows": len(outcomes), "mismatches": mismatches, "outcomes": exits}
    args.out.with_suffix(".report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if mismatches == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
