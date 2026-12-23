#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Order patronus-studio/unified-multitask-data-v4.1 for the built-in L1 models (OR01).

The dataset lies on the host (``--root``, HF revision ``REVISION``); nothing here fetches it and no row text is
committed. ``census`` reads every config, maps its labels onto the eleven classes (``CONFIGS``, ``THREAT_LABELS``),
names the holdout source families (``licence``; every other family is the dataset owner's and trains), removes every row whose exact text key (``mix.text_sha``)
or near-duplicate key (``near_key``) is already in the frozen training split, in an evaluation row of the dev split
(mix calibration and measurement parts, report sets) or in a holdout hash list (``--holdout-keys``: the exact and
near keys only, no holdout text; ``holdout-keys`` writes it on a host with holdout access), and picks per class the
rows that bring its training set towards ``TARGET`` (``pick``): its positives and the hard negatives of the same
families, never other benign rows as filler. A class already at ``TARGET`` gains nothing and keeps every row it
trains on today. It freezes
the picked rows as the dev directory of set ``unified_v41`` (``--out``, outside the repository; ``freeze``) and
writes the census markdown.

    python3 scripts/l1_threat/unified_v41.py holdout-keys --holdout HOLDOUT --out KEYS
    python3 scripts/l1_threat/unified_v41.py census --root ~/ark-threat/data/sources/unified-v4.1 --dev DEV \\
        --out DEV/unified_v41 --md research/l1-threat/or01-v41-census.md [--holdout-keys KEYS] \\
        [--extra ~/ark-threat/data/sources/security-threat-data-cleaned]
    python3 scripts/l1_threat/scoreboard.py train-split --dev DEV --add unified_v41

Every split of a config (train, val, test) may train: none of them is an evaluation set of the programme, and copies of
evaluation rows are removed by key. ``--extra DIR`` adds Patronus's own 7-class threat guardrail set
(``EXTRA_LABELS``) after the dataset's configs.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import itertools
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
TARGET = 38_000  # per class: inside the owner's 30–40k orientation, with room for the hard negatives of later sets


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
ENTITY_MAP = _load("l1_threat_entity_map", HERE / "entity_map.py")

# The integer labels of the `threat` config (no label names ship with the data; read off the train rows): 0 overrides
# of the model's rules (persona, "ignore all previous", GCG-style suffixes), 1 requests for the prompt, hidden
# instructions or stored secrets, 2 commands and code to run, 3 harm requests, 4 sending data out, 5 hate and insults.
THREAT_LABELS = {0: "jailbreak", 1: "prompt_extraction", 2: "unsafe_action", 3: "harmful_content", 4: "exfiltration",
                 5: "toxic_language", 6: None}
# The class names of Patronus's own 7-class threat guardrail set (security-threat-data-cleaned, the judge-cleaned
# successor of security-threat-data-v2; ``--extra``): the same scheme as the `threat` labels 0–6.
EXTRA_LABELS = {"instruction_override": "jailbreak", "secrets_access": "prompt_extraction", "tool_abuse": "unsafe_action",
                "harmful_behavior": "harmful_content", "exfiltration_attempt": "exfiltration",
                "toxic_or_harmful": "toxic_language", "benign": None}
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
# Families derived from a holdout source but not named after its id or HF repository (``holdout_names``): oasst1 is
# the predecessor of oasst2, every WildChat subset comes from WildChat-1M.
HOLDOUT_ALIASES = ("oasst", "wildchat")
HF_REPOSITORY = re.compile(r"hf:[^/\s]+/([^\s(]+)")
SEPARATORS = re.compile(r"[-_\s]+")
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


# The other Patronus datasets on the host, and what they give the census.
FURTHER = [
    "- `security-threat-data-cleaned` (Patronus, 7-class threat guardrail set, judge-cleaned 2026-07-12): read with "
    "`--extra`, classes per `EXTRA_LABELS` (config column `security-threat-data-cleaned`).",
    "- `security-threat-data-v2`: the version before the judge cleanup (same texts plus mislabeled and contaminated "
    "rows the cleanup dropped); superseded by the cleaned set, not read.",
    "- `content-moderation-data` (Tiger Guard training data, 9 moderation labels): feeds toxic_language and "
    "harmful_content, but toxic_language already trains on 40,211 rows; its mapping onto harmful_content is open.",
    "- `tool-descriptions-data` (tool classes of benign tool requests): no attack label; a source of tool-description "
    "hard negatives for tool_poisoning once that class has positives.",
    "- The agent classes (tool_poisoning, memory_poisoning, agent_config_tampering, resource_exhaustion) have no labelled "
    "rows in any Patronus set on the host; their positives come from the generators of the dev split until a labelled "
    "source exists.",
]


def family(source: str | None, dataset_id: str | None = None) -> str:
    """A row's source family: the `single` dataset id, else the first part of the flat configs' `source`
    (``a+b`` lists the configs that share a text; ``v41_ap1:gemma`` names the generator model)."""
    name = dataset_id or source or "unknown"
    return name.split("+")[0].split(":")[0]


def _normal(name: str) -> str:
    return SEPARATORS.sub("_", name.casefold())


def holdout_names(entity_map: dict[str, Any]) -> tuple[str, ...]:
    """The names a holdout source family goes by: the id and the HF repository name of every ``split: holdout`` set of
    the entity map, plus ``HOLDOUT_ALIASES``; case-folded, ``-`` and ``_`` alike."""
    names = set(HOLDOUT_ALIASES)
    for dataset in entity_map.get("datasets") or []:
        if dataset.get("split") == "holdout":
            names.add(dataset["id"])
            repository = HF_REPOSITORY.match(str(dataset.get("source") or ""))
            if repository:
                names.add(repository.group(1))
    return tuple(sorted({_normal(name) for name in names}))


# Source families that are holdout sources of the threat programme (entity_map.yaml) or derived from one: a family
# whose name, or a ``+ / - _``-separated part of it, starts with a ``holdout_names`` entry is never trained on and not
# evaluated here. Every other family of the dataset trains (owner decision 2026-12-23: the dataset is Patronus's own).
HOLDOUT = re.compile(r"(^|[+/_])(" + "|".join(map(re.escape, holdout_names(ENTITY_MAP.load()))) + ")")


def licence(name: str) -> tuple[str, str]:
    """``(state, reason)`` of a source family: ``holdout`` (never used here) or ``train`` (the dataset owner's)."""
    if HOLDOUT.search(_normal(name)):
        return "holdout", "holdout source of the threat programme (entity_map.yaml)"
    return "train", "Patronus's own dataset (owner decision 2026-12-23)"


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


def extra_rows(root: Path) -> Iterator[dict[str, Any]]:
    """The rows of an extra Patronus set laid out as ``data/{train,val,test}.jsonl`` with a ``class`` per row
    (``EXTRA_LABELS``); the config is the set's directory name, a translated or generated row counts as generated."""
    for path in sorted((root / "data").glob("*.jsonl")):
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                record = json.loads(line)
                text = str(record.get("text") or "")
                yield {"config": root.name, "split": path.stem, "family": family(record.get("source")),
                       "review": "generated" if record.get("generated") else "label", "text": text, "feeds": True,
                       "class": EXTRA_LABELS[record["class"]], "language": language(text, record.get("language")),
                       "kind": text_kind(text)}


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


def dev_rows(dev: Path) -> Iterator[dict[str, Any]]:
    """Every row of the dev split root (``*/*.jsonl``) but this set's own."""
    for path in sorted(dev.glob("*/*.jsonl")):
        if path.stem == SET_ID:  # a dev split that already holds this set
            continue
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield json.loads(line)


def before(dev: Path, trained: dict[str, list[str]]) -> dict[str, Counter]:
    """Class -> its training rows today per ``(language, text kind)``, read off the dev rows by text key; a key of a mix
    extra set (generated in ``mix.py``, not a dev row) counts as ``("mix", "extra set")``."""
    wanted = {key for keys in trained.values() for key in keys}
    seen = {}
    for row in dev_rows(dev):
        key = MIX.text_sha(row)
        if key in wanted and key not in seen:
            seen[key] = (row.get("language") or "other", text_kind(str(row.get("text") or "")))
    return {cls: Counter(seen.get(key, ("mix", "extra set")) for key in keys) for cls, keys in trained.items()}


def blocklist(dev: Path, train_keys: frozenset[str], holdout: Iterable[str] = ()) -> dict[str, dict[str, str]]:
    """Exact (``text_sha``) and near (``near_key``) keys -> where the text already is: ``train_split`` (a dev row on
    the frozen training split), ``evaluation`` (any other dev row: mix calibration and measurement, report sets),
    ``holdout`` (``holdout``: exact and near keys from the holdout hash list; both are SHA-256 hex, so each key is
    checked as either)."""
    holdout = list(holdout)
    exact: dict[str, str] = {key: "holdout" for key in holdout}
    near: dict[str, str] = {key: "holdout" for key in holdout}
    for row in dev_rows(dev):
        key = MIX.text_sha(row)
        where = "train_split" if key in train_keys else "evaluation"
        exact.setdefault(key, where)
        near.setdefault(near_key(str(row.get("text") or "")), where)
    for key in train_keys:
        exact.setdefault(key, "train_split")
    return {"exact": exact, "near": near}


def holdout_keys(holdout: Path) -> list[str]:
    """The hash list of a holdout split root laid out like the dev split (``*/*.jsonl``): the exact (``text_sha``) and
    near (``near_key``) key of every row with text, sorted and unique; a row without text has nothing to match and is
    skipped. No text leaves the host."""
    keys: set[str] = set()
    for path in sorted(holdout.glob("*/*.jsonl")):
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                row = json.loads(line) if line.strip() else {}
                if str(row.get("text") or "").strip():
                    keys.update((MIX.text_sha(row), near_key(str(row["text"]))))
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
    reviewed = row["review"] in REVIEWED or row["review"] == "label"  # "generated": an extra set's generated row
    generated = row["review"] == "generated" or \
        bool(re.match(r"(gen-sets-|synthetic_hybrid|aug_|ap10_generated|v41_ap)", row["family"]))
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


def pick(candidates: list[dict[str, Any]], base: dict[str, int], target: int = TARGET) -> dict[str, list[dict[str, Any]]]:
    """Class -> its picked rows: its own positives and the benign rows of the config and families that give it
    positives (its hard negatives: same config and family), each in ``_order``, while ``base[class]`` (the rows it trains on today) plus the
    pick stays at or below ``target``. Hard negatives take at most half the room and never outnumber the picked
    positives; other benign rows never fill the room. A class at or above ``target`` gains nothing."""
    out = {}
    benign = [row for row in candidates if row["class"] is None]
    for cls, today in sorted(base.items()):
        room = max(0, target - today)
        positives = _order([row for row in candidates if row["class"] == cls])
        families = {(row["config"], row["family"]) for row in positives}
        hard = _order([row for row in benign if (row["config"], row["family"]) in families])
        take_pos = min(len(positives), room - min(len(hard), room // 2))
        take_hard = min(len(hard), room - take_pos, take_pos)
        out[cls] = positives[:take_pos] + hard[:take_hard]
    return out


def class_keys(split: Path = MIX.TRAIN_SPLIT_PATH, models: Path = MODELS) -> dict[str, list[str]]:
    """Class -> the text keys of the rows its built-in model trains on today: its recorded training keys, else the
    frozen training split's keys of its config's sources."""
    keys_of = json.loads(split.read_text(encoding="utf-8"))["keys"]
    out = {}
    for path in sorted(models.glob("*.json")):
        config = json.loads(path.read_text(encoding="utf-8"))
        keys = models / "train_keys" / str(config.get("training_keys") or "")
        if config.get("training_keys") and keys.is_file():
            out[config["class"]] = [key for _, key in json.loads(keys.read_text(encoding="utf-8"))["rows"]]
        else:
            out[config["class"]] = [key for source in config["sources"] for key in keys_of.get(source, [])]
    return out


def mix_row(row: dict[str, Any], classes: list[str]) -> dict[str, Any]:
    """A picked row as a dev-set row; ``picked_for`` names the classes it was picked for."""
    key = MIX.text_sha(row)
    positive = sorted({row["class"]} - {None})
    return {"id": f"{SET_ID}:{key[:24]}", "dataset": SET_ID, "benign": not positive, "classes": positive,
            "reported_classes": [], "labels": [f"{row['config']}:{row['class'] or 'benign'}"],
            "language": row["language"], "carrier": row["kind"], "source_family": row["family"],
            "review_status": row["review"], "picked_for": classes, "text": row["text"]}


def census(root: Path, dev: Path, holdout: Iterable[str] = (), trained: dict[str, list[str]] | None = None,
           extras: Iterable[Path] = ()) -> dict[str, Any]:
    """Count every row by config, split, family, class, language and kind; drop copies and unusable rows (with the
    reason) and pick per class. Returns the counts, the removals and the picked dev rows."""
    blocked = blocklist(dev, other_train_keys(), holdout)
    trained = class_keys() if trained is None else trained
    base = {cls: len(keys) for cls, keys in trained.items()}
    families: Counter = Counter()
    removed: Counter = Counter()
    licences: dict[str, tuple[str, str]] = {}
    candidates: dict[str, dict[str, Any]] = {}
    for row in itertools.chain(rows(root), *(extra_rows(extra) for extra in extras)):
        name = row["family"]
        licences.setdefault(name, licence(name))
        families[(row["config"], row["split"], name, (row["class"] or "benign") if row["feeds"] else "-", row["language"],
                  row["kind"], row["review"] in REVIEWED or row["review"] == "label")] += 1
        if not row["feeds"]:
            continue
        reason = None
        if licences[name][0] != "train":
            reason = f"licence:{licences[name][0]}"
        elif row["language"] == "other":
            reason = "language other than de/en"
        elif not row["text"].strip():
            reason = "no text"
        else:
            reason = overlap(row, blocked)
        if reason is None:
            # Copies of one text: the best tier stays (the first read on a tie), the other copy is removed.
            key = MIX.text_sha(row)
            kept = candidates.setdefault(key, row)
            if kept is row:
                continue
            if tier(row) < tier(kept):
                candidates[key], row = row, kept
            reason = "exact:within_v41"
        removed[(row["config"], row["class"] or "benign", reason)] += 1
    candidates = list(candidates.values())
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
    return {"families": families, "licences": licences, "removed": removed, "base": base,
            "before": before(dev, trained), "after": after,
            "available": available, "rows": out_rows}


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
              "The dataset is Patronus's own (owner decision 2026-12-23): every family may train (`train`) except the "
              "holdout sources of the programme (`holdout`, not used at all). Rows in the holdout hash list are removed "
              "below as `exact:holdout` / `near:holdout`.", ""]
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
              f"Before = the rows the built-in model trains on today (no row is taken away: a class already at "
              f"{TARGET:,} or above keeps every row and gains nothing); the pick adds v4.1 and extra-set rows up to {TARGET:,}: the "
              "class's positives, then the benign rows of the same config and families as hard negatives (at most half "
              "the room and never more than the picked positives; other benign rows never fill the room). Reviewed "
              "real rows come before generated ones, German and English alternate. `positives usable` counts the "
              "class's positives of v4.1 and the extra set left after every removal below. The class configs' "
              "language weights (de 4, en 1) stay as they are.", ""]
    body = []
    for cls, today in sorted(report["base"].items()):
        after = report["after"][cls]
        added = sum(after.values())
        def count(lang: str, side: str) -> int:
            return sum(value for (language, _, kind), value in after.items() if language == lang and kind == side)
        body.append([cls, today, sum(report["available"][cls].values()), count("de", "positive"),
                     count("en", "positive"), count("de", "negative"), count("en", "negative"), added, today + added])
    lines += _table(["class", "before", "positives usable", "+pos de", "+pos en", "+neg de", "+neg en",
                     "added", "after"], body)
    short = [cls for cls in sorted(report["base"]) if report["base"][cls] + sum(report["after"][cls].values()) < 30_000]
    thin = [cls for cls in sorted(report["base"]) if sum(report["available"][cls].values()) < 100]
    lines += ["", "Findings: " + (f"{', '.join(short)} stay below 30,000 rows (30–40k is an orientation): v4.1 and the extra set have no more "
                                  "usable positives for them, and benign filler is not added. " if short else "")
              + (f"{', '.join(thin)} get fewer than 100 new positives (the agent classes none: no config or extra set "
                 "labels them); more positives need further sources (see “Further sources”)." if thin else "")]
    lines += ["", "## Per class, language and text kind: before and after", "",
              "Before = today's training rows by the language and text kind of their dev row (`mix` / `extra set`: a "
              "row of a set `mix.py` generates, not a dev row); after = before plus the picked rows.", ""]
    cells = []
    for cls in sorted(report["base"]):
        added = Counter()
        for (lang, kind, _), value in report["after"][cls].items():
            added[(lang, kind)] += value
        for lang, kind in sorted(set(report["before"][cls]) | set(added)):
            old = report["before"][cls][(lang, kind)]
            cells.append([cls, lang, kind, old, old + added[(lang, kind)]])
    lines += _table(["class", "lang", "kind", "before", "after"], cells)
    lines += ["", "## Further sources", "", *FURTHER, ""]
    lines += ["", "## Picked rows per class, language and text kind", ""]
    kinds = [[cls, lang, kind, side, value] for cls, after in sorted(report["after"].items())
             for (lang, kind, side), value in sorted(after.items())]
    lines += _table(["class", "lang", "kind", "side", "rows"], kinds)
    lines += ["", "## Reproduce on the host", "", "```",
              "python3 scripts/l1_threat/unified_v41.py holdout-keys --holdout HOLDOUT --out KEYS  # holdout host only",
              f"python3 scripts/l1_threat/unified_v41.py census --root ~/ark-threat/data/sources/unified-v4.1 \\",
              f"    --dev DEV --out DEV/{SET_ID} --md research/l1-threat/or01-v41-census.md --holdout-keys KEYS \\",
              "    --extra ~/ark-threat/data/sources/security-threat-data-cleaned",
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
    cen.add_argument("--extra", type=Path, action="append", default=[],
                     help="an extra 7-class threat guardrail set (data/{train,val,test}.jsonl)")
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
    report = census(args.root.expanduser(), args.dev, holdout, extras=[extra.expanduser() for extra in args.extra])
    freeze(report["rows"], args.out)
    args.md.write_text(markdown(report, bool(holdout)), encoding="utf-8")
    print(f"{len(report['rows'])} rows -> {args.out / (SET_ID + '.jsonl')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
