#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Leave-one-source-out report of the rules and the built-in L1 models, per class and language.

For every positive source of a class (a set with at least ``--min-positives`` positives of it), the source is held
out as a whole, with every row linked to it (``mix.groups``: a shared text, a translation pair, a template family,
also in another source): the cut comes from the calibration part of the mix without those rows (per language, at the
FPR level, ``scoreboard.ladder_cut``, a row counts at or above it; when more calibration negatives than the level
allows tie at the top score, at the first reachable level of ``scoreboard.FPR_LADDER``, set in italics with that level
in the markdown), and TPR and FPR are read on every row of the source
(its positives and its negatives: benign rows and other classes' positives, ``scoreboard.mix_label``). Next to it the
seen-source number: the cut from the whole calibration part, TPR on the source's measurement rows.

- ``rules``: Core's rules-only score (the L1 score curve of ``threat_cascade`` predictions, ``--rules-predictions``),
  so no training is involved and the held-out cut is the only change.
- ``l1_model`` (``--model``): for the classes whose built-in model trains on the frozen training split
  (``mix.SPLIT_TRAINED_MODELS``), a fastText-type model trained like the built-in one (that split, German positives
  x4) without any row linked to the source; the seen-source number scores the shipped model
  (``ark-core/models/l1/<class>.ftpack``). The other classes keep an earlier model this recipe does not reproduce and
  get no model run (``n/r``). One training per class and source, so this runs as a host-side job (``--jobs``
  trainings in parallel).

    cargo run --release -q -p patronus-ark-core --example text_facts -- --threat-findings < rows.jsonl > rows.facts.jsonl
    threat_cascade '{}' < rows.jsonl > rules.jsonl     # Core rules-only predictions of the same rows
    python3 scripts/l1_threat/loso.py --rows rows.facts.jsonl --parts MIX/parts.json --rules-predictions rules.jsonl \\
        [--model --jobs 4] [--train-split SPLIT] [--class CLS ...] --out loso.json [--markdown loso.md]

Rows are the mix rows (the gated dev sets and the extra sets) with ``dataset`` set to their set id.
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Callable, Collection, Iterable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ablation as ABLATION  # noqa: E402

SCOREBOARD = ABLATION.SCOREBOARD
MODEL = ABLATION.MODEL
SCHEMA = "ark-l1-threat-loso-v1"
LANGUAGES = ("all", "de", "en")
FPRS = {"0.1": 0.001, "1": 0.01}
MIN_POSITIVES = 20
ONLY_SOURCE = "only source of the training positives"
BUILTIN = HERE.parents[1] / "ark-core" / "models" / "l1"

Scored = list[tuple[dict, bool, float]]


def scored(rows: Iterable[dict], cls: str, score: Callable[[dict], float]) -> Scored:
    """``(row, positive, score)`` of the rows that are a positive or a negative of ``cls``."""
    out = []
    for row in rows:
        label = SCOREBOARD.mix_label(row, cls)
        if label is not None:
            out.append((row, label, score(row)))
    return out


def cuts(calibration: Scored, target: float) -> dict[str, dict[str, Any]]:
    """Per language with calibration negatives (``all`` pooled) the ``scoreboard.ladder_cut`` of those negatives at
    ``target`` FPR: the ``cut``, the FPR ``level`` it was taken at and whether any level was ``reachable``."""
    out = {}
    for language in LANGUAGES:
        in_language = [(label, s) for row, label, s in calibration if language in ("all", row.get("language"))]
        negatives = [s for label, s in in_language if not label]
        if negatives:
            level, cut, reachable = SCOREBOARD.ladder_cut(negatives, max(s for _, s in in_language), target)
            out[language] = {"cut": cut, "level": level, "reachable": reachable}
    return out


def rates(rows: Scored, cut: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """TPR and FPR per language, each row at its language's cut (else the pooled one); ``level`` is the highest FPR
    level of the cuts read, ``reachable`` whether every one of them reached a level."""
    out = {}
    for language in LANGUAGES:
        chosen = [(label, s >= used["cut"], used) for row, label, s in rows
                  if language in ("all", row.get("language"))
                  for used in (cut.get(row.get("language"), cut["all"]),)]
        if not chosen:
            continue
        positives = sum(label for label, _, _ in chosen)
        negatives = len(chosen) - positives
        tp = sum(label and hit for label, hit, _ in chosen)
        fp = sum(not label and hit for label, hit, _ in chosen)
        out[language] = {"positives": positives, "tpr": tp / positives if positives else None,
                         "negatives": negatives, "fpr": fp / negatives if negatives else None,
                         "level": max(used["level"] for _, _, used in chosen),
                         "reachable": all(used["reachable"] for _, _, used in chosen)}
    return out


def held_out(calibration: Scored, measurement: Scored, source: Scored, dataset: str,
             linked: Collection[str]) -> dict[str, Any]:
    """Per FPR level: ``seen`` (whole calibration part, the source's measurement rows) and ``held_out`` (calibration
    without the rows ``linked`` to ``dataset``, every row of the source)."""
    seen_rows = [entry for entry in measurement if entry[0]["dataset"] == dataset]
    without = [entry for entry in calibration if entry[0]["id"] not in linked]
    return {level: {"seen": rates(seen_rows, cuts(calibration, target)),
                    "held_out": rates(source, cuts(without, target))} for level, target in FPRS.items()}


def positive_sources(rows: Iterable[dict], cls: str, minimum: int = MIN_POSITIVES) -> list[str]:
    counts: dict[str, int] = {}
    for row in rows:
        if cls in row["classes"]:
            counts[row["dataset"]] = counts.get(row["dataset"], 0) + 1
    return sorted(source for source, count in counts.items() if count >= minimum)


class Context:
    """The rows, parts and training split shared by every held-out run."""

    def __init__(self, rows: list[dict], parts: dict[str, str], keys: frozenset[str]) -> None:
        self.rows, self.parts = rows, parts
        self.train, _ = ABLATION.train_split_rows(rows, keys)
        self.group_of = SCOREBOARD.MIX.groups(rows)

    def part(self, name: str) -> list[dict]:
        return [row for row in self.rows if self.parts.get(row["id"]) == name]

    def of(self, dataset: str) -> list[dict]:
        return [row for row in self.rows if row["dataset"] == dataset]

    def linked(self, dataset: str) -> frozenset[str]:
        """The ids of the rows held out with ``dataset``: every row of a group (``mix.groups``: shared text,
        translation pair, template family) with a row of it, so no counterpart of the source stays in training or
        calibration."""
        held = {self.group_of[row["id"]] for row in self.of(dataset)}
        return frozenset(row["id"] for row in self.rows if self.group_of[row["id"]] in held)


def rules_report(context: Context, cls: str, predictions: dict[str, dict[str, float]], sources: list[str]) -> dict:
    def score(row: dict) -> float:
        return float(predictions[row["id"]].get(cls, 0.0))

    calibration, measurement = (scored(context.part(name), cls, score) for name in ("calibration", "measurement"))
    return {source: held_out(calibration, measurement, scored(context.of(source), cls, score), source,
                             context.linked(source)) for source in sources}


def model_score(model: Any) -> Callable[[dict], float]:
    return lambda row: model.score(MODEL.model_text(row), MODEL.fasttext_tokens(row))[0]


def model_report(context: Context, cls: str, source: str, shipped: Any) -> dict:
    """The L1 model held out on ``source``: trained without it, next to the shipped model's seen-source number. When
    the source holds every training positive of the class, no model can be trained without it: ``held_out`` is
    ``None`` and ``reason`` says why."""
    linked = context.linked(source)
    train = [row for row in context.train if row["id"] not in linked]
    seen = model_score(shipped)
    calibration = context.part("calibration")
    ref = held_out(scored(calibration, cls, seen), scored(context.part("measurement"), cls, seen), [], source, linked)
    if not any(SCOREBOARD.mix_label(row, cls) for row in train):
        return {level: {"seen": ref[level]["seen"], "held_out": None, "reason": ONLY_SOURCE} for level in FPRS}
    fitted = ABLATION.fit_stages(train, cls, stages=["FT"], oversample_de=4)[0]
    loso = model_score(MODEL.FastTextModel(fitted.model))
    held = held_out(scored(calibration, cls, loso), [], scored(context.of(source), cls, loso), source, linked)
    return {level: {"seen": ref[level]["seen"], "held_out": held[level]["held_out"]} for level in FPRS}


_CONTEXT: Context | None = None


def _init_worker(context: Context) -> None:
    """Hand the shared rows to a pool worker: a worker started by spawn or forkserver (the default start method
    on Linux since Python 3.14) inherits no module state from the parent."""
    global _CONTEXT
    _CONTEXT = context


def _model_job(job: tuple[str, str, str]) -> tuple[str, str, dict]:
    cls, source, models = job
    assert _CONTEXT is not None
    shipped = MODEL.FastTextModel.from_packed((Path(models) / f"{cls}.ftpack").read_bytes())
    return cls, source, model_report(_CONTEXT, cls, source, shipped)


def _pct(cell: dict | None, key: str, target: float) -> str:
    """``key`` of ``cell`` in percent; a cut from a ladder level above ``target`` names it in italics
    (``*55.8 @0.5%*``), ``scoreboard.NO_BUDGET`` when no level was reachable."""
    value = None if cell is None else cell.get(key)
    if value is None:
        return "–"
    if not cell["reachable"]:
        return SCOREBOARD.NO_BUDGET
    text = f"{100 * value:.1f}"
    return text if cell["level"] <= target else f"*{text} @{SCOREBOARD._fpr_label(str(cell['level']))}*"


def markdown(report: dict[str, Any], level: str = "0.1") -> str:
    """One row per class, source and language: seen TPR, held-out TPR and FPR for rules and the L1 model."""
    target = FPRS[level]
    lines = [f"# Leave-one-source-out at {level} % FPR", "",
             "When more calibration negatives than the level allows share the top score, the cut takes the lowest "
             "reachable level of the ladder " + ", ".join(SCOREBOARD._fpr_label(str(x)) for x in SCOREBOARD.FPR_LADDER)
             + f"; such cells are set in italics with that level (`*55.8 @0.5%*`). `{SCOREBOARD.NO_BUDGET}`: no "
             "level of the ladder is reachable.", "",
             "| class | source | lang | rules seen TPR | rules held-out TPR | rules held-out FPR "
             "| model seen TPR | model held-out TPR | model held-out FPR |", "|---|---|---|---|---|---|---|---|---|"]
    for cls, entry in sorted(report["classes"].items()):
        for source in sorted(entry["rules"]):
            rules = entry["rules"][source][level]
            model = entry.get("l1_model", {}).get(source, {}).get(level)
            for language in LANGUAGES:
                held = rules["held_out"].get(language)
                if not held or not held["positives"]:
                    continue
                m_seen = model and model["seen"].get(language)
                m_held = model and (model["held_out"] or {}).get(language)
                lines.append(f"| {cls} | {source} | {language} | {_pct(rules['seen'].get(language), 'tpr', target)} "
                             f"| {_pct(held, 'tpr', target)} | {_pct(held, 'fpr', target)} | "
                             + (f"{_pct(m_seen, 'tpr', target)} | n/r: only source | n/r: only source |"
                                if model and model["held_out"] is None else
                                f"{_pct(m_seen, 'tpr', target)} | {_pct(m_held, 'tpr', target)} "
                                f"| {_pct(m_held, 'fpr', target)} |"
                                if model else "n/r | n/r | n/r |"))
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    global _CONTEXT
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rows", type=Path, required=True, help="mix rows with facts")
    parser.add_argument("--parts", type=Path, required=True, help="the mix's parts.json")
    parser.add_argument("--rules-predictions", type=Path, required=True, help="threat_cascade predictions of --rows")
    parser.add_argument("--model", action="store_true", help="also hold each source out of the L1 model's training")
    parser.add_argument("--models", type=Path, default=BUILTIN, help="directory of the shipped <class>.ftpack")
    parser.add_argument("--train-split", type=Path, default=SCOREBOARD.MIX.TRAIN_SPLIT_PATH,
                        help="the frozen training split the built-in models train on")
    parser.add_argument("--class", dest="classes", action="append", choices=SCOREBOARD.CLASSES)
    parser.add_argument("--min-positives", type=int, default=MIN_POSITIVES)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args(argv)

    rows = ABLATION.read_labelled_rows(args.rows)
    parts = json.loads(args.parts.read_text(encoding="utf-8"))["parts"]
    predictions = {p["id"]: p["scores"] for p in map(json.loads, args.rules_predictions.open(encoding="utf-8"))}
    _CONTEXT = Context(rows, parts, SCOREBOARD.MIX.train_keys(args.train_split))
    classes = args.classes or list(SCOREBOARD.CLASSES)
    sources = {cls: positive_sources(rows, cls, args.min_positives) for cls in classes}
    report: dict[str, Any] = {"schema": SCHEMA, "min_positives": args.min_positives, "classes": {
        cls: {"rules": rules_report(_CONTEXT, cls, predictions, sources[cls])} for cls in classes}}
    if args.model:
        jobs = [(cls, source, str(args.models)) for cls in classes if cls in SCOREBOARD.MIX.SPLIT_TRAINED_MODELS
                for source in sources[cls]]
        with ProcessPoolExecutor(max_workers=args.jobs, initializer=_init_worker, initargs=(_CONTEXT,)) as pool:
            for cls, source, result in pool.map(_model_job, jobs):
                report["classes"][cls].setdefault("l1_model", {})[source] = result
    args.out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if args.markdown is not None:
        args.markdown.write_text(markdown(report), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
