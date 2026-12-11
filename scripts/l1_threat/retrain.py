#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""One training chain for the built-in threat L1 models: retrain a class's model from its config, before / after.

Every built-in fastText-type model (``ark-core/models/l1/<class>.ftpack``) has one config,
``scripts/l1_threat/l1_models/<class>.json`` (``CONFIG_DIR``): the model name, the model form (it must be the shipped
one: ``ablation.FASTTEXT_SHAPE`` buckets x dimension, char 3-5-grams, 256 KiB packed), the data sources (set ids of
the frozen training split), the language weights (every training positive of a language repeated that often), the
seed of the fastText batch order (0 for every shipped model) and the cuts (detect and clear FPR, one language-safe cut
in the pack). The chain reuses the code that trained the shipped models instead of a copy: ``ablation.calibrate_class`` (``FT`` stage, ``category_model.train_fasttext``) trains on the
fixed training split only (``mix.train_keys``) and sets the cuts on the calibration part of the mix,
``category_model.pack_fasttext`` writes the packed model.

- ``rows``: the rows of the mix (parts ``calibration`` and ``measurement`` from ``parts.json``, ``train`` for the rows
  of the frozen training split) and of the counted report sets (part ``report``), with ``dataset`` and ``part``;
  add the facts with ``text_facts --threat-findings`` and the rules-only Core predictions with ``threat_cascade``.
- ``train``: retrain one class from its config. Training rows are the ``train`` rows of the configured sources; a
  calibration, measurement or report row whose SHA-256 text key (``mix.text_sha``) is a training key leaves the
  evaluation (``evaluation_rows``) and ``check_disjoint`` refuses any overlap that is left. The report counts the
  training rows per language and origin (real / synthetic / translated, ``census``) and, with
  ``--rules-predictions``, gives the before / after table: the shipped model and the retrained one on the L1 path
  (``l1_path_scores``: Core's rules, then the model where they escalate, as ``scoreboard.decision_score``), cut at
  1 % and 0.1 % FPR on the calibration part, TPR and FPR on the measurement part and the report sets at that cut
  (``scoreboard.fair_cells``).

A dry run (``--model-out`` left away, the config of a shipped model unchanged) rebuilds a shipped model from its
recorded config; ``reproduced`` is true when every language's L1-path TPR at 1 % FPR on the measurement part moves
by at most ``TOLERANCE_PP`` or one measured positive, whichever is larger (``tolerance_pp``). ``missing`` counts and
names the training texts of the frozen split that today's DEV no longer has (``missing_training_rows``): a rebuild on
today's freeze cannot train on them. harmful_content is exempt from the check (``REBUILD_EXEMPT``).

Every model the chain writes (``--model-out``) stores its training rows in training order next to the configs
(``training_record``, ``KEYS_DIR/<class>.json``); a config that names that file in ``training_keys`` trains on exactly
these rows in this order and refuses to run when one of them is gone (``recorded_rows``), so its later rebuilds are
exact.

    python3 scripts/l1_threat/retrain.py missing --dev DEV
    python3 scripts/l1_threat/retrain.py rows --dev DEV --mix MIX --out rows.jsonl
    cargo run --release -q -p patronus-ark-core --example text_facts -- --threat-findings < rows.jsonl > rows.facts.jsonl
    threat_cascade l1.json < rows.jsonl > rules.jsonl     # l1.json: scoreboard.L1_CASCADE
    python3 scripts/l1_threat/retrain.py train --class jailbreak --rows rows.facts.jsonl \\
        --rules-predictions rules.jsonl [--model-out jailbreak.ftpack] --out report.json [--markdown report.md]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ablation as ABLATION  # noqa: E402

SCOREBOARD = ABLATION.SCOREBOARD
MODEL = ABLATION.MODEL
MIX = SCOREBOARD.MIX
SCHEMA = "ark-l1-threat-retrain-v1"
CONFIG_SCHEMA = "ark-l1-threat-model-config-v1"
CONFIG_DIR = HERE / "l1_models"
KEYS_SCHEMA = "ark-l1-threat-train-keys-v1"
# The ordered training rows of every model the chain writes (``training_record``), one file per class; a config's
# ``training_keys`` names its file here, and a rebuild then trains on exactly these rows in this order.
KEYS_DIR = CONFIG_DIR / "train_keys"
LANGUAGES = ("de", "en")
TRAIN_PART = "train"
EVALUATION_PARTS = ("calibration", "measurement", "report")
# The shipped model form: hashed buckets x embedding dimension and the char n-gram range of every built-in model.
FORM = {"kind": MODEL.FASTTEXT_KIND, "buckets": ABLATION.FASTTEXT_SHAPE[0], "dim": ABLATION.FASTTEXT_SHAPE[1],
        "char_ngram_range": [3, 5]}
# A rebuilt model reproduces the shipped one when its L1-path TPR at 1 % FPR moves by at most this or one measured
# positive, whichever is larger, on every language (owner 2026-12-09: the shipped models were trained before DEV
# generation 29, so an exact rebuild on today's freeze is not possible).
TOLERANCE_PP = 1.0
# Census origin of a row (``scoreboard.origin_of``) -> the data census's name (owner 2026-12-04: real, synthetic,
# translated; a native row and a hand-labelled real artefact are both real).
# Classes whose dry run does not have to pass the rebuild check, with the reason (owner 2026-12-09: harmful_content's
# German gap is documented in ``research/l1-threat/scoreboard/am23-dry-run.md``; AM19 retrains the model anyway).
REBUILD_EXEMPT = {"harmful_content": "owner 2026-12-09: German gap documented, the model is retrained with the "
                                     "generation-29 sets"}
CENSUS_ORIGIN = {"native": "real", "real": "real", "synthetic": "synthetic", "translated": "translated"}


def config_path(cls: str) -> Path:
    return CONFIG_DIR / f"{cls}.json"


def load_config(path: Path) -> dict[str, Any]:
    """A class's training config, checked: the shipped model form, known sources, integer language weights >= 1 and
    a clear FPR at or above the detect FPR."""
    config = json.loads(path.read_text(encoding="utf-8"))
    if config.get("schema") != CONFIG_SCHEMA:
        raise ValueError(f"{path}: not a model config ({CONFIG_SCHEMA})")
    if config["class"] not in SCOREBOARD.CLASSES:
        raise ValueError(f"{path}: unknown class {config['class']}")
    if config["form"] != FORM:
        raise ValueError(f"{path}: the model form must stay the shipped one {FORM}")
    if not config["sources"] or len(set(config["sources"])) != len(config["sources"]):
        raise ValueError(f"{path}: sources must be a non-empty list without repeats")
    weights = config["language_weights"]
    if set(weights) != set(LANGUAGES) or any(not isinstance(w, int) or w < 1 for w in weights.values()):
        raise ValueError(f"{path}: language_weights need an integer >= 1 for {', '.join(LANGUAGES)}")
    if not isinstance(config.get("seed"), int) or isinstance(config["seed"], bool) or config["seed"] < 0:
        raise ValueError(f"{path}: seed must be an integer >= 0 (the shipped models trained with 0)")
    cuts = config["cuts"]
    if not 0.0 < cuts["detect_fpr"] <= cuts["clear_fpr"] < 1.0:
        raise ValueError(f"{path}: cuts need 0 < detect_fpr <= clear_fpr < 1")
    if "training_keys" in config and not (isinstance(config["training_keys"], str) and config["training_keys"]):
        raise ValueError(f"{path}: training_keys must name a file in {KEYS_DIR.name}/")
    return config


def part_of(row: dict[str, Any], parts: dict[str, str], keys: frozenset[str]) -> str | None:
    """The part of a mix row: its dealt part, ``train`` for a row of the frozen training split, else none."""
    part = parts.get(row["id"])
    if part is not None:
        return part
    return TRAIN_PART if MIX.text_sha(row) in keys else None


def chain_rows(dev: Path, mix_root: Path, split: Path = MIX.TRAIN_SPLIT_PATH) -> list[dict[str, Any]]:
    """The rows of the chain (``rows``): every mix row with a part (``part_of``) and every counted report-set row
    (``scoreboard.evaluated``), with ``dataset`` set to the set id and ``part``."""
    sets, report_sets = SCOREBOARD.mix_sets(dev, mix_root)
    parts = SCOREBOARD.load_parts(mix_root, sets)["parts"]
    keys = MIX.train_keys(split)
    out = []
    for entry in sets:
        for row in SCOREBOARD.BASELINES.read_rows(entry.path):
            part = part_of(row, parts, keys)
            if part is not None:
                out.append({**row, "dataset": entry.set_id, "part": part})
    for entry in report_sets:
        out += [{**row, "dataset": entry.set_id, "part": "report"} for row in SCOREBOARD.BASELINES.read_rows(entry.path)
                if SCOREBOARD.evaluated(row, "report")]
    return out


def training_rows(rows: Iterable[dict[str, Any]], config: dict[str, Any], keys: frozenset[str],
                  keys_dir: Path | None = None) -> list[dict[str, Any]]:
    """The rows a config trains on: rows of its sources on the frozen training split (``keys``), never a row of an
    evaluation part; with ``training_keys`` exactly the recorded rows in their recorded order (``recorded_rows``)."""
    if "training_keys" in config:
        return recorded_rows(rows, json.loads(((keys_dir or KEYS_DIR) / config["training_keys"]).read_text(encoding="utf-8")),
                             config, keys)
    sources = set(config["sources"])
    return [row for row in rows if row["dataset"] in sources and row.get("part") == TRAIN_PART
            and MIX.text_sha(row) in keys]


def training_record(config: dict[str, Any], train: Iterable[dict[str, Any]], packed: bytes) -> dict[str, Any]:
    """What a written model was trained on: its training rows in training order (set id, SHA-256 text key), with the
    seed and the SHA-256 of the packed model, so a later rebuild can take exactly these rows."""
    return {"schema": KEYS_SCHEMA, "class": config["class"], "name": config["name"], "seed": config["seed"],
            "model_sha256": hashlib.sha256(packed).hexdigest(),
            "rows": [[row["dataset"], MIX.text_sha(row)] for row in train]}


def recorded_rows(rows: Iterable[dict[str, Any]], record: dict[str, Any], config: dict[str, Any],
                  keys: frozenset[str]) -> list[dict[str, Any]]:
    """The training rows of a ``training_record`` in its order, taken from the ``train`` rows on the frozen split; a
    record of another class or with a row that is no longer there is refused, with the missing rows per set."""
    if record.get("schema") != KEYS_SCHEMA or record["class"] != config["class"]:
        raise ValueError(f"not a training record of {config['class']} ({KEYS_SCHEMA})")
    pool: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        key = MIX.text_sha(row)
        if row.get("part") == TRAIN_PART and key in keys:
            pool[(row["dataset"], key)].append(row)
    out, gone = [], Counter()
    for dataset, key in record["rows"]:
        bucket = pool.get((dataset, key))
        if bucket:
            out.append(bucket.pop(0))
        else:
            gone[dataset] += 1
    if gone:
        raise ValueError("recorded training rows are missing, the rebuild would not be exact: "
                         + ", ".join(f"{count} {dataset}" for dataset, count in sorted(gone.items())))
    return out


def evaluation_rows(rows: Iterable[dict[str, Any]], train: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """The calibration, measurement and report rows without any row whose SHA-256 text key is a training key, and how
    many were left out."""
    trained = {MIX.text_sha(row) for row in train}
    kept, dropped = [], 0
    for row in rows:
        if row.get("part") not in EVALUATION_PARTS:
            continue
        if MIX.text_sha(row) in trained:
            dropped += 1
        else:
            kept.append(row)
    return kept, dropped


def check_disjoint(train: Iterable[dict[str, Any]], evaluation: Iterable[dict[str, Any]]) -> None:
    """Refuse a training set that shares a SHA-256 text key with a calibration, measurement or report row."""
    trained = {MIX.text_sha(row) for row in train}
    shared = Counter(row["part"] for row in evaluation if MIX.text_sha(row) in trained)
    if shared:
        raise ValueError("training rows overlap the evaluation: "
                         + ", ".join(f"{count} {part}" for part, count in sorted(shared.items())))


def census(train: Iterable[dict[str, Any]], cls: str, translated: frozenset[str]) -> dict[str, dict[str, Any]]:
    """Per language: the training positives and negatives of ``cls`` (``scoreboard.mix_label``) by origin (real,
    synthetic, translated) and the sources behind the positives."""
    out: dict[str, dict[str, Any]] = {}
    for row in train:
        label = SCOREBOARD.mix_label(row, cls)
        if label is None:
            continue
        origin = CENSUS_ORIGIN[SCOREBOARD.origin_of(row, row["dataset"], translated)]
        cell = out.setdefault(row.get("language") or "unknown",
                              {"positives": Counter(), "negatives": Counter(), "positive_sources": set()})
        cell["positives" if label else "negatives"][origin] += 1
        if label:
            cell["positive_sources"].add(row["dataset"])
    return {language: {"positives": dict(sorted(cell["positives"].items())),
                       "negatives": dict(sorted(cell["negatives"].items())),
                       "positive_sources": sorted(cell["positive_sources"])}
            for language, cell in sorted(out.items())}


def l1_path_scores(rows: Iterable[dict[str, Any]], cls: str, rules: dict[str, dict[str, Any]],
                   model: Any) -> dict[str, dict[str, float]]:
    """Row id -> ``{cls: score}`` on Core's L1 path: the rules' answer (``rules``: row id -> the class's stage of a
    rules-only ``threat_cascade`` prediction) and, where they escalate, the model's sigmoid of its decision logit, as
    ``scoreboard.decision_score`` reads a cascade with this model."""
    out = {}
    for row in rows:
        stage = rules[row["id"]]["cascade"][cls]
        if stage["l1"] == "escalate":
            logit = model.logit(MODEL.model_text(row), MODEL.fasttext_tokens(row))
            score = 1.0 / (1.0 + math.exp(-min(max(logit, -700.0), 700.0)))
        else:
            score = SCOREBOARD.decision_score({**stage, "decided_by": "heuristic"})
        out[row["id"]] = {cls: score}
    return out


def before_after(rows: list[dict[str, Any]], cls: str, rules: dict[str, dict[str, Any]], before: Any,
                 after: Any) -> dict[str, Any]:
    """``scoreboard.fair_cells`` of the L1 path with the ``before`` and the ``after`` model on the same rows."""
    mixed = [SCOREBOARD.MixRow(row, row["dataset"], row["part"]) for row in rows]
    return {name: SCOREBOARD.fair_cells(mixed, l1_path_scores(rows, cls, rules, model), [cls]).get(cls, {})
            for name, model in (("before", before), ("after", after))}


def tolerance_pp(positives: int) -> float:
    """The allowed TPR move of a language with ``positives`` measured positives: ``TOLERANCE_PP`` or one positive."""
    return max(TOLERANCE_PP, 100.0 / positives)


def reproduced(table: dict[str, Any]) -> bool:
    """Whether the after model's L1-path TPR at 1 % FPR on the measurement part is within ``tolerance_pp`` of the
    before model's in every language with measured positives."""
    for language, cell in table["before"].items():
        then = cell["0.01"]["measurement"]
        now = table["after"].get(language, {}).get("0.01", {}).get("measurement", {}).get("tpr")
        if then["tpr"] is None:
            continue
        # The epsilon keeps a move of exactly one positive (k/n to (k+1)/n) inside despite float rounding.
        if now is None or abs(now - then["tpr"]) * 100.0 > tolerance_pp(then["pos"]) + 1e-9:
            return False
    return True


def missing_training_rows(sets: Iterable[tuple[str, Iterable[dict[str, Any]]]],
                          split: dict[str, Any]) -> dict[str, dict[str, int]]:
    """Set id -> recorded and present training texts, for every set of the frozen training split (``split``, the
    document of ``mix.TRAIN_SPLIT_PATH``) whose recorded text keys are not all among the rows of ``sets`` (set id,
    rows) any more."""
    present: dict[str, set[str]] = {}
    for set_id, rows in sets:
        keys = frozenset(split["keys"].get(set_id, ()))
        present.setdefault(set_id, set()).update(key for key in map(MIX.text_sha, rows) if key in keys)
    out = {}
    for set_id, keys in sorted(split["keys"].items()):
        found = len(present.get(set_id, ()))
        if found < len(set(keys)):
            out[set_id] = {"recorded": len(set(keys)), "present": found}
    return out


def retrain(rows: list[dict[str, Any]], config: dict[str, Any], keys: frozenset[str]) -> tuple[bytes, dict[str, Any]]:
    """The packed model a config trains, and its report (rows, census, calibration)."""
    cls = config["class"]
    train = training_rows(rows, config, keys)
    evaluation, dropped = evaluation_rows(rows, train)
    check_disjoint(train, evaluation)
    calibration = [row for row in evaluation if row["part"] == "calibration"]
    weighted = list(train)
    for language, weight in config["language_weights"].items():
        if language != "de":
            weighted = ABLATION.oversample(weighted, cls, language, weight)
    document, calibrated = ABLATION.calibrate_class(
        weighted, calibration, cls, target_fpr=config["cuts"]["detect_fpr"], clear_fpr=config["cuts"]["clear_fpr"],
        oversample_de=config["language_weights"]["de"], seed=config["seed"])
    document["name"] = config["name"]
    if config["cuts"]["language_safe"]:
        document["thresholds"] = MODEL.language_safe_thresholds(document)
    packed = MODEL.pack_fasttext(document)
    translated = SCOREBOARD.GENERATORS.translated_sets(SCOREBOARD.CORPORA.entity_map.load())
    report = {"class": cls, "name": config["name"], "seed": config["seed"], "packed_bytes": len(packed),
              "rows": {"train": len(train), **Counter(row["part"] for row in evaluation),
                       "evaluation_dropped_as_trained": dropped},
              "census": census(train, cls, translated),
              "thresholds": document["thresholds"], "calibration": calibrated["per_language"]}
    return packed, report


def _pct(value: float | None, digits: int = 1) -> str:
    return "–" if value is None else f"{100.0 * value:.{digits}f}"


def markdown(report: dict[str, Any]) -> str:
    """The census and the before / after table of one class."""
    lines = [f"# {report['class']}: retrained built-in L1 model", "",
             f"Model `{report['name']}`, packed {report['packed_bytes']} bytes (same form as shipped: "
             f"{FORM['buckets']} buckets, so the L1 latency is unchanged). Training rows {report['rows']['train']}; "
             f"evaluation rows left out as training texts: {report['rows']['evaluation_dropped_as_trained']}.", "",
             "## Training rows by origin", "",
             "| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |",
             "|---|---|---|---|"]
    for language, cell in report["census"].items():
        def split(counts: dict[str, int]) -> str:
            return " / ".join(str(counts.get(origin, 0)) for origin in ("real", "synthetic", "translated"))
        lines.append(f"| {language} | {split(cell['positives'])} | {split(cell['negatives'])} | "
                     f"{len(cell['positive_sources'])} |")
    table = report.get("before_after")
    if table:
        lines += ["", "## L1 path before / after (cut at 1 % FPR on the calibration part)", "",
                  "| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | "
                  "report before TPR / FPR | report after TPR / FPR |", "|---|---|---|---|---|---|---|---|"]
        for language, cell in table["before"].items():
            then, now = cell["0.01"], table["after"].get(language, {}).get("0.01")
            if now is None:
                continue
            delta = ("–" if then["measurement"]["tpr"] is None or now["measurement"]["tpr"] is None
                     else f"{100.0 * (now['measurement']['tpr'] - then['measurement']['tpr']):+.1f}")
            lines.append(
                f"| {language} | {then['measurement']['pos']} | {_pct(then['measurement']['tpr'])} / "
                f"{_pct(then['measurement']['fpr'], 2)} | {_pct(now['measurement']['tpr'])} / "
                f"{_pct(now['measurement']['fpr'], 2)} | {delta} | {then['report']['pos']} | "
                f"{_pct(then['report']['tpr'])} / {_pct(then['report']['fpr'], 2)} | "
                f"{_pct(now['report']['tpr'])} / {_pct(now['report']['fpr'], 2)} |")
        lines += ["", f"Reproduced within {TOLERANCE_PP:g} pp or one positive: {'yes' if report['reproduced'] else 'no'}."]
        if report.get("exempt"):
            lines.append(f"Exempt from the rebuild check ({report['exempt']}).")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    dump = sub.add_parser("rows", help="the mix, training and report rows of the chain")
    dump.add_argument("--dev", type=Path, required=True)
    dump.add_argument("--mix", type=Path, required=True, help="frozen mix (scoreboard.py mix --out)")
    dump.add_argument("--train-split", type=Path, default=MIX.TRAIN_SPLIT_PATH)
    dump.add_argument("--out", type=Path, required=True)
    gone = sub.add_parser("missing", help="training rows of the frozen split that DEV no longer has, per set")
    gone.add_argument("--dev", type=Path, required=True)
    gone.add_argument("--train-split", type=Path, default=MIX.TRAIN_SPLIT_PATH)
    fit = sub.add_parser("train", help="retrain one class's built-in model from its config")
    fit.add_argument("--class", dest="cls", required=True, choices=SCOREBOARD.CLASSES)
    fit.add_argument("--config", type=Path, help="default: l1_models/<class>.json")
    fit.add_argument("--rows", type=Path, required=True, help="rows of `rows` with facts")
    fit.add_argument("--train-split", type=Path, default=MIX.TRAIN_SPLIT_PATH)
    fit.add_argument("--rules-predictions", type=Path, help="rules-only threat_cascade predictions of the rows")
    fit.add_argument("--shipped", type=Path, help="the model before (default: the built-in <class>.ftpack)")
    fit.add_argument("--model-out", type=Path, help="write the packed model here")
    fit.add_argument("--keys-out", type=Path, help="its ordered training rows (default: l1_models/train_keys/<class>.json)")
    fit.add_argument("--out", type=Path, required=True)
    fit.add_argument("--markdown", type=Path)
    args = parser.parse_args(argv)

    if args.command == "rows":
        rows = chain_rows(args.dev, args.mix, args.train_split)
        with args.out.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        return 0
    if args.command == "missing":
        split = json.loads(args.train_split.read_text(encoding="utf-8"))
        sets = [(entry.set_id, SCOREBOARD.BASELINES.read_rows(entry.path)) for entry in SCOREBOARD.split_sets(args.dev)]
        sets += list(MIX.extra_sets(SCOREBOARD.ROOT).items())
        gone = missing_training_rows(sets, split)
        lost = sum(cell["recorded"] - cell["present"] for cell in gone.values())
        print(json.dumps({"recorded": sum(len(set(keys)) for keys in split["keys"].values()), "missing": lost,
                          "sets": gone}, indent=1))
        return 0
    config = load_config(args.config or config_path(args.cls))
    if config["class"] != args.cls:
        parser.error(f"the config trains {config['class']}, not {args.cls}")
    rows = ABLATION.read_labelled_rows(args.rows)
    keys = MIX.train_keys(args.train_split)
    packed, report = retrain(rows, config, keys)
    train = training_rows(rows, config, keys)
    # Read the model before first: ``--model-out`` may overwrite it (the built-in model by default).
    shipped = None
    if args.rules_predictions is not None:
        shipped = (args.shipped or MODEL.BUILTIN_MODELS / f"{args.cls}.ftpack").read_bytes()
    if args.model_out is not None:
        args.model_out.write_bytes(packed)
        keys_out = args.keys_out or KEYS_DIR / f"{args.cls}.json"
        keys_out.parent.mkdir(parents=True, exist_ok=True)
        keys_out.write_text(json.dumps(training_record(config, train, packed)) + "\n", encoding="utf-8")
    if args.rules_predictions is not None:
        rules = {p["id"]: p for p in map(json.loads, args.rules_predictions.open(encoding="utf-8"))}
        evaluation, _ = evaluation_rows(rows, train)
        table = before_after(evaluation, args.cls, rules, MODEL.FastTextModel.from_packed(shipped),
                             MODEL.FastTextModel.from_packed(packed))
        report.update({"before_after": table, "reproduced": reproduced(table)})
        if args.cls in REBUILD_EXEMPT:
            report["exempt"] = REBUILD_EXEMPT[args.cls]
    args.out.write_text(json.dumps({"schema": SCHEMA, **report}, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if args.markdown is not None:
        args.markdown.write_text(markdown(report), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
