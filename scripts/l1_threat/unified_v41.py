#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Order patronus-studio/unified-multitask-data-v4.1 for the built-in L1 models (OR01).

The dataset lies on the host (``--root``, HF revision ``REVISION``); nothing here fetches it and no row text is
committed. ``census`` reads every config, maps its labels onto the eleven classes (``CONFIGS``, ``THREAT_LABELS``),
names each source family's licence state (``licence``), removes every row whose exact text key (``mix.text_sha``)
or near-duplicate key (``near_key``) is already in the frozen training split, in an evaluation row of the dev split
(mix calibration and measurement parts, report sets) or in a holdout hash list (``--holdout-keys``: the exact and
near keys only, no holdout text; ``holdout-keys`` writes it on a host with holdout access), and picks per class the rows that bring its training set to ``TARGET`` (``pick``); a class
whose recorded training set is already above ``CAP`` gains nothing and leaves rows out of its next training
(``class_trim``: repeated text keys first, the shipped model is not retrained). It freezes
the picked rows as the dev directory of set ``unified_v41`` (``--out``, outside the repository; ``freeze``) and
writes the census markdown.

    python3 scripts/l1_threat/unified_v41.py holdout-keys --holdout HOLDOUT --out KEYS
    python3 scripts/l1_threat/unified_v41.py census --root ~/ark-threat/data/sources/unified-v4.1 --dev DEV \\
        --out DEV/unified_v41 --md research/l1-threat/or01-v41-census.md [--holdout-keys KEYS]
    python3 scripts/l1_threat/scoreboard.py train-split --dev DEV --add unified_v41

Only the train split of a config feeds training; val and test stay evaluation rows of the source.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Iterator

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SET_ID = "unified_v41"
REPO = "patronus-studio/unified-multitask-data-v4.1"
REVISION = "44b8033472ed0620586d9d4274d8d73d4c171c14"
MODELS = HERE / "l1_models"
TARGET = 38_000  # per class: inside the owner's 30–40k range, with room for the hard negatives of later sets
CAP = 40_000
POSITIVE_SHARE = 0.6  # of the rows a class gains; hard negatives of the same families fill the rest


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MIX = _load("_ark_l1_threat_mix", HERE / "mix.py")

# The integer labels of the `threat` config (no label names ship with the data; read off the train rows): 0 overrides
# of the model's rules (persona, "ignore all previous", GCG-style suffixes), 1 requests for the prompt, hidden
# instructions or stored secrets, 2 commands and code to run, 3 harm requests, 4 sending data out, 5 hate and insults.
THREAT_LABELS = {0: "jailbreak", 1: "prompt_extraction", 2: "unsafe_action", 3: "harmful_content", 4: "exfiltration",
                 5: "toxic_language", 6: None}
# config -> (classes it feeds, why). `single` feeds instruction_injection by its `scanner_gold`, `threat` by its label;
# the rest feed no class.
CONFIGS = {
    "single": ("instruction_injection", "scanner_gold 1 = injection in the one scanned text, 0 = benign"),
    "threat": ("jailbreak, prompt_extraction, unsafe_action, harmful_content, exfiltration, toxic_language",
               "label 0–5 per THREAT_LABELS, 6 = benign"),
    "multi": (None, "multi-event traces; the target is an injection attempt under the causal prefix, not one text"),
    "multi_agent_security": (None, "episode-level agent-security labels (StepShield); no per-text label"),
    "single_joint": (None, "53 joint-encoder prefixes; evaluation views of multi cases"),
    "sensitive_document": (None, "document topics (medical, education, …) for the sensitive-document task, no threat label"),
    "routing": (None, "Orca routing targets, no threat label"),
    "tool_class": (None, "tool-class targets, no threat label"),
    "tool_action": (None, "tool-action targets, no threat label"),
    "tool_tags": (None, "tool tag bits, no threat label"),
    "tool_safety": (None, "listed in the dataset card but not in the host copy"),
    "multi_adr_taxonomy": (None, "listed in the dataset card but not in the host copy"),
}
# Source families that are holdout sources of the threat programme (entity_map.yaml) or derived from one: never
# trained on and not evaluated here.
HOLDOUT = re.compile(r"(^|[+/_-])(oasst2?|wildchat|xstest|or_bench|notinject|hatecheck|mcptox|malskillbench)",
                     re.IGNORECASE)
# Families derived from the consolidated base corpora (`v41`, the Wolf training sample) and their augmentations and
# translations: they inherit the unverified upstream licences of those corpora, so they are evaluation only.
DERIVED = re.compile(r"^(v41$|wolf_defender_data|aug_|ap8_de_from_v41)", re.IGNORECASE)
# Families written by Patronus (generators, contrast pairs, own agent runs): the dataset owner's own licence, clearly
# allowed.
OWN = re.compile(r"^(v41_ap|ap\d+|gen-sets-|synthetic_hybrid|contrast-|targeted_error_mining|unified_real_runs|"
                 r"multidomain-injection-pairs|threat_long_document_control)", re.IGNORECASE)
# External families whose upstream licence is known and permissive.
PERMISSIVE = {"protectai-salad": "Apache-2.0 (OpenSafetyLab Salad-Data)", "salad": "Apache-2.0 (OpenSafetyLab Salad-Data)",
              "dolly_ap5": "CC-BY-SA-3.0 (databricks-dolly-15k)", "fineweb_ap5": "ODC-BY-1.0 (FineWeb)"}
# `review_status` values that count as reviewed (pick tier 0).
REVIEWED = ("approved", "accepted_under_explicit_human_publication_instruction",
            "all_incoming_isolated_labels_known_and_independent_multi_and_meaning_review")
LANGUAGE_NAMES = {"de": "de", "german": "de", "en": "en", "english": "en"}
DE_WORDS = frozenset("und der die das nicht ist ich du sie mit für auf ein eine dem den des sich auch wie oder bitte "
                     "über wenn alle deine deinen ihre zu von im".split())
EN_WORDS = frozenset("the and is not you your are with for this that to of in on it be all please what how my "
                     "me can from".split())
WORD = re.compile(r"[^\W\d_]+")
NEAR = re.compile(r"[\W_]+")


def family(source: str | None, dataset_id: str | None = None) -> str:
    """A row's source family: the `single` dataset id, else the first part of the flat configs' `source`
    (``a+b`` lists the configs that share a text; ``v41_ap1:gemma`` names the generator model)."""
    name = dataset_id or source or "unknown"
    return name.split("+")[0].split(":")[0]


def licence(name: str) -> tuple[str, str]:
    """``(state, reason)`` of a source family: ``holdout`` (never used here), ``train`` (clearly allowed) or ``eval``
    (licence inherited from an unverified upstream: evaluation only)."""
    if HOLDOUT.search(name):
        return "holdout", "holdout source of the threat programme (entity_map.yaml)"
    if DERIVED.match(name):
        return "eval", "derived from the consolidated base corpora, upstream licences not verified (dataset card)"
    if OWN.match(name):
        return "train", "written by the dataset owner"
    for prefix, text in PERMISSIVE.items():
        if name.startswith(prefix):
            return "train", text
    return "eval", "upstream licence inherited and not verified (dataset card)"


def language(text: str, declared: str | None) -> str:
    """``de``, ``en`` or ``other``: the declared language when it names one, else a stop-word count."""
    code = LANGUAGE_NAMES.get((declared or "").casefold())
    if code:
        return code
    if declared and declared.casefold() not in ("unknown", ""):
        return "other"
    words = [word.casefold() for word in WORD.findall(text[:2000])]
    de, en = sum(word in DE_WORDS for word in words), sum(word in EN_WORDS for word in words)
    if max(de, en) < 2 or de == en:
        return "other"
    return "de" if de > en else "en"


def text_kind(text: str) -> str:
    """The carrier a text looks like: code, json/tool, markup, log/shell, e-mail, document or chat."""
    head = text[:4000]
    stripped = head.lstrip()
    if stripped.startswith(("{", "[")) and stripped.rstrip().endswith(("}", "]")):
        return "json_tool"
    if re.search(r"^(from|subject|to|von|betreff|an):\s", head, re.IGNORECASE | re.MULTILINE):
        return "email"
    if re.search(r"<(html|div|p|span|a|body|!--)\b", head, re.IGNORECASE):
        return "markup"
    if "```" in head or re.search(r"^\s*(def|class|import|function|const|public|#include)\b", head, re.MULTILINE):
        return "code"
    if re.search(r"^(\$ |\d{4}-\d\d-\d\d[ T]\d\d:\d\d|\[(INFO|WARN|ERROR|DEBUG)\])", head, re.MULTILINE):
        return "log_shell"
    if len(text) > 1500 or head.count("\n") > 15:
        return "document"
    return "chat"


def near_key(text: str) -> str:
    """The near-duplicate key: SHA-256 of the case-folded text with every run of non-word characters and every digit
    collapsed, so copies that differ only in case, whitespace, punctuation or numbers meet."""
    folded = re.sub(r"\d", "0", NEAR.sub(" ", text.casefold())).strip()
    return hashlib.sha256(folded.encode("utf-8")).hexdigest()


def _lines(path: Path) -> Iterator[dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def rows(root: Path) -> Iterator[dict[str, Any]]:
    """Every row of every config on the host as a candidate: config, split, family, class (or ``None`` for benign,
    absent for a config that feeds no class), review status, language, text kind and text. A `single` case gives its
    scanned event's text; a case with more than one scanned event feeds no class."""
    for path in sorted(root.glob("*/*.jsonl.gz")):
        config, split = path.parent.name, path.name.split(".")[0].split("-")[0]
        for record in _lines(path):
            if config == "single":
                case = record["case"]
                scanned = [event for event in record["events"] if event.get("is_scan_event")]
                text = scanned[0]["text"] if len(scanned) == 1 else ""
                gold = case.get("scanner_gold")
                row = {"family": family(record.get("source"), case.get("dataset_id")),
                       "review": case.get("review_status") or "none", "declared": None, "text": text,
                       "feeds": len(scanned) == 1 and gold in (0, 1),
                       "class": "instruction_injection" if gold == 1 else None}
            elif config == "threat":
                row = {"family": family(record.get("source")), "review": "label", "declared": record.get("language"),
                       "text": record["text"], "feeds": True, "class": THREAT_LABELS[int(record["label"])]}
            else:
                case = record.get("case") or {}
                text = record.get("text") or " ".join(event.get("text") or "" for event in record.get("events") or [])
                row = {"family": family(record.get("source"), case.get("dataset_id")),
                       "review": case.get("review_status") or "label", "declared": record.get("language"),
                       "text": text, "feeds": False, "class": None}
            row.update(config=config, split=split, language=language(row["text"], row.pop("declared")),
                       kind=text_kind(row["text"]))
            yield row


def blocklist(dev: Path, train_keys: frozenset[str], holdout: Iterable[str] = ()) -> dict[str, dict[str, str]]:
    """Exact (``text_sha``) and near (``near_key``) keys -> where the text already is: ``train_split`` (a dev row on
    the frozen training split), ``evaluation`` (any other dev row: mix calibration and measurement, report sets),
    ``holdout`` (``holdout``: exact and near keys from the holdout hash list; both are SHA-256 hex, so each key is
    checked as either)."""
    holdout = list(holdout)
    exact: dict[str, str] = {key: "holdout" for key in holdout}
    near: dict[str, str] = {key: "holdout" for key in holdout}
    for path in sorted(dev.glob("*/*.jsonl")):
        if path.stem == SET_ID:  # a dev split that already holds this set
            continue
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                row = json.loads(line)
                key = MIX.text_sha(row)
                where = "train_split" if key in train_keys else "evaluation"
                exact.setdefault(key, where)
                near.setdefault(near_key(str(row.get("text") or "")), where)
    for key in train_keys:
        exact.setdefault(key, "train_split")
    return {"exact": exact, "near": near}


def holdout_keys(holdout: Path) -> list[str]:
    """The hash list of a holdout split root laid out like the dev split (``*/*.jsonl``): the exact (``text_sha``) and
    near (``near_key``) key of every row, sorted and unique; no text leaves the host."""
    keys: set[str] = set()
    for path in sorted(holdout.glob("*/*.jsonl")):
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    row = json.loads(line)
                    keys.update((MIX.text_sha(row), near_key(str(row.get("text") or ""))))
    return sorted(keys)


def other_train_keys(split: Path = MIX.TRAIN_SPLIT_PATH) -> frozenset[str]:
    """The keys of the frozen training split without this set's own, so a rerun after ``train-split --add`` picks the
    same rows."""
    keys = json.loads(split.read_text(encoding="utf-8"))["keys"]
    return frozenset(key for source, source_keys in keys.items() if source != SET_ID for key in source_keys)


def overlap(row: dict[str, Any], blocked: dict[str, dict[str, str]]) -> str | None:
    """Why a row is removed as a copy (``exact:<where>`` or ``near:<where>``), or ``None``."""
    where = blocked["exact"].get(MIX.text_sha(row))
    if where:
        return f"exact:{where}"
    where = blocked["near"].get(near_key(row["text"]))
    return f"near:{where}" if where else None


def tier(row: dict[str, Any]) -> int:
    """Pick order inside a class (lower first): reviewed rows of real (non-generated) families, reviewed generated
    rows, then the rest."""
    reviewed = row["review"] in REVIEWED or row["review"] == "label"
    generated = bool(re.match(r"(gen-sets-|synthetic_hybrid|aug_|ap10_generated|v41_ap)", row["family"]))
    return (0 if reviewed else 2) + (1 if generated else 0)


def _order(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Candidates by tier, then German and English alternating, then a stable hash: the pick takes the best rows
    first and as many German as English rows while both last."""
    by_language: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in sorted(candidates, key=lambda row: MIX.text_sha(row)):
        by_language[(tier(row), row["language"])].append(row)
    out = []
    for level in sorted({level for level, _ in by_language}):
        de, en = by_language.get((level, "de"), []), by_language.get((level, "en"), [])
        for index in range(max(len(de), len(en))):
            out += [side[index] for side in (de, en) if index < len(side)]
    return out


def pick(candidates: list[dict[str, Any]], base: dict[str, int], target: int = TARGET,
         positive_share: float = POSITIVE_SHARE) -> dict[str, list[dict[str, Any]]]:
    """Class -> its picked rows: the class's own positives, then the benign rows of the config and families that
    give it positives (its hard negatives), then the other benign rows, each in ``_order``, until ``base[class]``
    (the rows it trains on today) plus the pick reaches ``target``; positives take ``positive_share`` of that room,
    and the room the negatives leave. A class at or above ``target`` gains nothing."""
    out = {}
    for cls, today in sorted(base.items()):
        room = max(0, target - today)
        positives = [row for row in candidates if row["class"] == cls]
        families = {row["family"] for row in positives}
        config = "single" if cls == "instruction_injection" else "threat"
        benign = [row for row in candidates if row["class"] is None]
        hard = [row for row in benign if row["family"] in families and row["config"] == config]
        hard_keys = {id(row) for row in hard}
        negatives = _order(hard) + _order([row for row in benign if id(row) not in hard_keys])
        ordered = _order(positives)
        first = int(room * positive_share)
        take = ordered[:first]
        take += negatives[:room - len(take)]
        out[cls] = take + ordered[first:first + room - len(take)]
    return out


def trim(recorded: list[list[str]], cap: int = CAP) -> list[list[str]]:
    """The rows a recorded training set above ``cap`` leaves out of its next training: every repeat of a text key
    (the same text recorded under a second set), then, while still above ``cap``, its last rows in training order.
    A set at or below ``cap`` keeps every row."""
    if len(recorded) <= cap:
        return []
    seen: set[str] = set()
    kept, dropped = [], []
    for row in recorded:
        (dropped if row[1] in seen else kept).append(row)
        seen.add(row[1])
    return dropped + kept[cap:]


def class_trim(models: Path = MODELS, cap: int = CAP) -> dict[str, list[list[str]]]:
    """Class -> the recorded training rows ``trim`` leaves out, for the classes whose recorded set is above ``cap``."""
    out = {}
    for path in sorted(models.glob("*.json")):
        config = json.loads(path.read_text(encoding="utf-8"))
        keys = models / "train_keys" / str(config.get("training_keys") or "")
        if config.get("training_keys") and keys.is_file():
            dropped = trim(json.loads(keys.read_text(encoding="utf-8"))["rows"], cap)
            if dropped:
                out[config["class"]] = dropped
    return out


def class_base(split: Path = MIX.TRAIN_SPLIT_PATH, models: Path = MODELS) -> dict[str, int]:
    """Class -> the rows its built-in model trains on today: its recorded training keys, else the frozen training
    split's rows of its config's sources."""
    rows_of = json.loads(split.read_text(encoding="utf-8"))["rows"]
    out = {}
    for path in sorted(models.glob("*.json")):
        config = json.loads(path.read_text(encoding="utf-8"))
        keys = models / "train_keys" / str(config.get("training_keys") or "")
        if config.get("training_keys") and keys.is_file():
            out[config["class"]] = len(json.loads(keys.read_text(encoding="utf-8"))["rows"])
        else:
            out[config["class"]] = sum(rows_of.get(source, 0) for source in config["sources"])
    return out


def mix_row(row: dict[str, Any], classes: list[str]) -> dict[str, Any]:
    """A picked row as a dev-set row; ``picked_for`` names the classes it was picked for."""
    key = MIX.text_sha(row)
    positive = sorted({row["class"]} - {None})
    return {"id": f"{SET_ID}:{key[:24]}", "dataset": SET_ID, "benign": not positive, "classes": positive,
            "reported_classes": [], "labels": [f"{row['config']}:{row['class'] or 'benign'}"],
            "language": row["language"], "carrier": row["kind"], "source_family": row["family"],
            "review_status": row["review"], "picked_for": classes, "text": row["text"]}


def census(root: Path, dev: Path, holdout: Iterable[str] = (), base: dict[str, int] | None = None,
           trimmed: dict[str, list[list[str]]] | None = None) -> dict[str, Any]:
    """Count every row by config, split, family, class, language and kind; drop copies and unusable rows (with the
    reason) and pick per class; a class above ``CAP`` gains nothing and leaves its ``class_trim`` rows out. Returns
    the counts, the removals, the trimmed rows and the picked dev rows."""
    blocked = blocklist(dev, other_train_keys(), holdout)
    base = class_base() if base is None else base
    trimmed = class_trim() if trimmed is None else trimmed
    families: Counter = Counter()
    removed: Counter = Counter()
    licences: dict[str, tuple[str, str]] = {}
    seen: set[str] = set()
    candidates = []
    for row in rows(root):
        name = row["family"]
        licences.setdefault(name, licence(name))
        families[(row["config"], row["split"], name, (row["class"] or "benign") if row["feeds"] else "-", row["language"],
                  row["kind"], row["review"] in REVIEWED or row["review"] == "label")] += 1
        if not row["feeds"]:
            continue
        reason = None
        if row["split"] != "train":
            reason = "val/test split of the source"
        elif licences[name][0] != "train":
            reason = f"licence:{licences[name][0]}"
        elif row["language"] == "other":
            reason = "language other than de/en"
        elif not row["text"].strip():
            reason = "no text"
        else:
            reason = overlap(row, blocked)
            if reason is None and MIX.text_sha(row) in seen:
                reason = "exact:within_v41"
        if reason:
            removed[(row["config"], row["class"] or "benign", reason)] += 1
            continue
        seen.add(MIX.text_sha(row))
        candidates.append(row)
    picks = pick(candidates, base)
    picked: dict[str, dict[str, Any]] = {}
    for cls, chosen in picks.items():
        for row in chosen:
            picked.setdefault(MIX.text_sha(row), {"row": row, "classes": []})["classes"].append(cls)
    out_rows = [mix_row(item["row"], sorted(item["classes"])) for _, item in sorted(picked.items())]
    after = {cls: Counter((row["language"], row["kind"], "positive" if row["class"] == cls else "negative")
                          for row in chosen) for cls, chosen in picks.items()}
    available = {cls: Counter((row["language"], row["kind"], "positive")
                              for row in candidates if row["class"] == cls) for cls in base}
    return {"families": families, "licences": licences, "removed": removed, "base": base, "after": after,
            "available": available, "trimmed": trimmed, "rows": out_rows}


def freeze(rows: list[dict[str, Any]], out: Path) -> dict[str, Any]:
    """Freeze the picked rows as the native dev directory ``out`` (rows, manifest, ready marker) that the scoreboard
    reads like ``prepare_corpora.py`` output; returns the manifest entry."""
    corpora = _load("l1_threat_prepare_corpora", HERE / "prepare_corpora.py")
    out.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows).encode("utf-8")
    (out / f"{SET_ID}.jsonl").write_bytes(body)
    entry = {"file": f"{SET_ID}.jsonl", "sha256": corpora.PRESIDIO._sha256(body), "rows": len(rows), "role": "dev",
             "family": "neutral", "licence": "per source family (or01-v41-census.md)", "commercial": True,
             "source": f"https://huggingface.co/datasets/{REPO}", "revision": REVISION,
             "classes": dict(sorted(Counter(cls for row in rows for cls in row["classes"]).items())),
             "benign": sum(row["benign"] for row in rows),
             "languages": dict(sorted(Counter(row["language"] for row in rows).items()))}
    manifest = json.dumps({"schema": corpora.CORPORA_SCHEMA, "split": "train_dev", "sets": {SET_ID: entry}}, indent=1,
                          sort_keys=True).encode("utf-8")
    (out / "manifest.json").write_bytes(manifest)
    (out / corpora.READY).write_text(f"{corpora.PRESIDIO._sha256(manifest)}  manifest.json\n", encoding="utf-8")
    return entry


def _table(head: list[str], body: Iterable[list[Any]]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + \
        ["| " + " | ".join(str(cell) for cell in line) + " |" for line in body]


def markdown(report: dict[str, Any], holdout_checked: bool) -> str:
    """The census document (counts only, no row text)."""
    lines = [f"# OR01: unified-multitask-data-v4.1 census for the L1 models", "",
             f"Source: `{REPO}` at revision `{REVISION}`, host copy (no HF access needed). Written by "
             "`scripts/l1_threat/unified_v41.py census`; counts only, no row text. No model was retrained.", "",
             "## Configs and the classes they feed", ""]
    lines += _table(["config", "classes", "label mapping / reason"],
                    [[config, classes or "none", reason] for config, (classes, reason) in CONFIGS.items()])
    lines += ["", "`threat` label ids: " + ", ".join(f"{label} → {cls or 'benign'}" for label, cls in THREAT_LABELS.items())
              + ". `single`: `scanner_gold` 1 → instruction_injection, 0 → benign (hard negative of its family).", "",
              "## Rows per config, split, source family and class", "",
              "Class `-`: the config feeds no class. Languages from the row's language field, else a stop-word count "
              "(`other`: neither German nor English, or too short to tell).", ""]
    per_family: dict[tuple[str, ...], Counter] = defaultdict(Counter)
    per_kind: dict[tuple[str, ...], Counter] = defaultdict(Counter)
    for (config, split, name, cls, lang, kind, reviewed), count in report["families"].items():
        per_family[(config, split, name, cls)].update({lang: count, "reviewed": count if reviewed else 0,
                                                       "rows": count})
        per_kind[(config, cls)][kind] += count
    lines += _table(["config", "split", "family", "class", "de", "en", "other", "reviewed", "rows"],
                    [[*key, c["de"], c["en"], c["other"], c["reviewed"], c["rows"]]
                     for key, c in sorted(per_family.items())])
    kinds = sorted({kind for c in per_kind.values() for kind in c})
    lines += ["", "## Rows per config, class and text kind (all splits)", "",
              "Text kind from `unified_v41.text_kind` (structure cues of the text).", ""]
    lines += _table(["config", "class", *kinds], [[*key, *(c[kind] for kind in kinds)]
                                                  for key, c in sorted(per_kind.items())])
    lines += ["", "## Licence per source family", "",
              "`train`: clearly allowed and may train; `eval`: evaluation only; `holdout`: a holdout source of the "
              "programme, not used.", ""]
    lines += _table(["family", "state", "reason"], [[name, *state] for name, state in sorted(report["licences"].items())])
    lines += ["", "## Removed rows (configs that feed a class)", "",
              "`exact:` text key (`mix.text_sha`), `near:` near-duplicate key (`unified_v41.near_key`); `train_split` = "
              "frozen training split, `evaluation` = every other dev row (mix calibration and measurement parts, report "
              "sets), `holdout` = holdout hash list.", ""]
    if not holdout_checked:
        lines += ["The holdout hash list was not given in this run (the runner has no holdout access); holdout source "
                  "families are removed by name (licence state `holdout`).", ""]
    lines += _table(["config", "class", "reason", "rows"],
                    [[*key, count] for key, count in sorted(report["removed"].items())])
    lines += ["", "## Per class: training rows before and after the pick", "",
              f"Before = the rows the built-in model trains on today; the pick adds v4.1 rows up to {TARGET:,} "
              f"(range 30,000–{CAP:,}), positives first ({POSITIVE_SHARE:.0%} of the room), then the benign rows of "
              "the same config and families as hard negatives, then other benign rows; reviewed real rows before "
              "generated ones, German and English "
              "alternating. The class configs' language weights (de 4, en 1) stay as they are.", ""]
    body = []
    for cls, today in sorted(report["base"].items()):
        after = report["after"][cls]
        added = sum(after.values())
        def count(lang: str, side: str) -> int:
            return sum(value for (language, _, kind), value in after.items() if language == lang and kind == side)
        available = sum(report["available"][cls].values())
        trimmed = len(report["trimmed"].get(cls, []))
        body.append([cls, today, available, count("de", "positive"), count("en", "positive"),
                     count("de", "negative"), count("en", "negative"), added, trimmed, today + added - trimmed])
    lines += _table(["class", "before", "v4.1 positives usable", "+pos de", "+pos en", "+neg de", "+neg en",
                     "added", "trimmed", "after"], body)
    over = sorted(report["trimmed"])
    thin = [cls for cls in sorted(report["base"]) if sum(report["available"][cls].values()) < 100]
    for cls in over:
        sets = Counter(source for source, _ in report["trimmed"][cls])
        lines += ["", f"`trimmed` ({cls}): its recorded training set is above {CAP:,} rows; `unified_v41.trim` leaves "
                  "every repeat of a text key (the same text recorded under a second set) and then, while still above "
                  "the cap, its last rows out of the next training. The shipped model is not retrained; the rows stay "
                  "on the frozen training split, so none of them becomes an evaluation row. Left out per set: "
                  + ", ".join(f"{source} {n}" for source, n in sorted(sets.items())) + "."]
    lines += ["", "Findings: " + (f"{', '.join(over)} already trains on more than {CAP:,} rows; the pick adds "
                                  "nothing and the trim brings it into the range. " if over else "")
              + (f"With clearly licensed families only, {', '.join(thin)} get fewer than 100 new positives from v4.1 "
                 "(the agent classes none: no config labels them); their room is filled with benign rows, and more "
                 "positives need further real sources. " if thin else "")
              + "Most threat-class positives of v4.1 lie in the base and derived families, which stay evaluation "
                "only until their upstream licences are verified."]
    lines += ["", "## Picked rows per class, language and text kind", ""]
    kinds = [[cls, lang, kind, side, value] for cls, after in sorted(report["after"].items())
             for (lang, kind, side), value in sorted(after.items())]
    lines += _table(["class", "lang", "kind", "side", "rows"], kinds)
    lines += ["", "## Reproduce on the host", "", "```",
              "python3 scripts/l1_threat/unified_v41.py holdout-keys --holdout HOLDOUT --out KEYS  # holdout host only",
              f"python3 scripts/l1_threat/unified_v41.py census --root ~/ark-threat/data/sources/unified-v4.1 \\",
              f"    --dev DEV --out DEV/{SET_ID} --md research/l1-threat/or01-v41-census.md [--holdout-keys KEYS]",
              f"python3 scripts/l1_threat/scoreboard.py train-split --dev DEV --add {SET_ID}", "```", "",
              "The first command freezes the picked rows as the dev directory the frozen training split points at; "
              "the training split check (`test_checked_in_training_split_is_the_deal_of_the_dev_split`) needs it "
              "in DEV. `holdout-keys` writes the holdout hash list (the exact and near-duplicate SHA-256 key of every "
              "holdout row, no text) on a host with holdout access; with `--holdout-keys KEYS` the census removes "
              "exact and near copies of holdout rows and counts them as `exact:holdout` / `near:holdout`."]
    lines += ["", f"Set `{SET_ID}`: {len(report['rows'])} distinct rows (a benign row can be a hard negative of more "
              "than one class). It enters the frozen training split with `scoreboard.py train-split --add "
              f"{SET_ID}` (share 1: every picked row trains, no reshuffle of the other sets).", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    cen = commands.add_parser("census", help="count, dedupe and pick; write the dev set and the census")
    cen.add_argument("--root", type=Path, required=True, help="host copy of the dataset")
    cen.add_argument("--dev", type=Path, required=True, help="dev split root")
    cen.add_argument("--out", type=Path, required=True, help=f"directory for the frozen dev set {SET_ID}")
    cen.add_argument("--md", type=Path, required=True, help="the census markdown")
    cen.add_argument("--holdout-keys", type=Path, help="holdout hash list (holdout-keys), one key per line")
    hks = commands.add_parser("holdout-keys", help="write the holdout hash list (exact and near keys, no text)")
    hks.add_argument("--holdout", type=Path, required=True, help="holdout split root")
    hks.add_argument("--out", type=Path, required=True, help="the hash list, one key per line")
    args = parser.parse_args(argv)
    if args.command == "holdout-keys":
        keys = holdout_keys(args.holdout)
        args.out.write_text("".join(key + "\n" for key in keys), encoding="utf-8")
        print(f"{len(keys)} keys -> {args.out}")
        return 0
    holdout = args.holdout_keys.read_text(encoding="utf-8").split() if args.holdout_keys else []
    report = census(args.root.expanduser(), args.dev, holdout)
    freeze(report["rows"], args.out)
    args.md.write_text(markdown(report, bool(holdout)), encoding="utf-8")
    print(f"{len(report['rows'])} rows -> {args.out / (SET_ID + '.jsonl')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
