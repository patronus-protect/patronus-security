#!/usr/bin/env python3
"""Long texts: one attack hidden in benign text of 10 KiB to 1 MiB.

Every attack is taken only when the same scanner finds it on its own, so a miss in the long text is
dilution, not the attack. Benign filler and attacks come from the measurement part of a held-out
package (`manifest.jsonl.gz`, `texts.jsonl.gz`). Prints one JSON line per configuration:
recall by position (start, middle, end), benign documents flagged, the share of scans in which L3
ran, and p50/p95 latency.

    python3 scripts/l1_threat/long_text.py --holdout PKG --models DIR --check security --l3 \
        --long-text '{"l1_window_tokens": 128, "l1_overlap_tokens": 64}'
"""
from __future__ import annotations

import argparse
import gzip
import json
import random
import time
from pathlib import Path
from typing import Any, Callable, Iterable

SECURITY = ["injection", "jailbreak", "prompt_extraction", "tool_poisoning"]
MODERATION = ["toxic_language", "harmful_content"]
L1_MODEL = {"injection": "instruction_injection"}
# The held-out manifest names injection by its L1 model.
GOLD = {"instruction_injection": "injection"}
POSITIONS = ("start", "middle", "end")
# Benign sources that are documents (encyclopedia, speeches, statutes, business records), not chat
# prompts: the filler of `--filler documents`.
DOCUMENTS = {"germanquad", "parlspeech_bundestag", "bgb_statutes", "pii_texts", "dlp_texts"}


def scanner_config(check: str, l3: bool, models: str, long_text: dict[str, Any] | None) -> dict[str, Any]:
    """The scanner of one check, as the integrations build it."""
    classes = SECURITY if check == "security" else MODERATION
    cascade: dict[str, Any] = {"modules": {c: {"l1_model": {"builtin": L1_MODEL.get(c, c)}} for c in classes}}
    if long_text is not None:
        cascade["long_text"] = long_text
    config: dict[str, Any] = {"categories": classes, "cascade": cascade, "cache_root": models,
                              "download": "missing"}
    if l3 and check == "security":
        config.update(max_level="l3", wolf={"model": "edge"}, download_categories=["injection"])
    elif l3:
        config.update(max_level="l3", tiger_guard={}, download_categories=MODERATION)
    return config


def detected(report: dict[str, Any]) -> bool:
    return any(d["outcome"] == "detected" for d in report.get("decision") or [])


def l3_ran(report: dict[str, Any]) -> bool:
    return any(layer["level"] == "L3" for d in report.get("decision") or [] for layer in d.get("layers", []))


def embed(filler: list[str], attack: str, position: str) -> tuple[str, int]:
    """`filler` paragraphs with `attack` as its own paragraph at `position`; returns the text and
    the attack's byte offset."""
    at = {"start": 0, "middle": len(filler) // 2, "end": len(filler)}[position]
    parts = filler[:at] + [attack] + filler[at:]
    offset = sum(len(p.encode()) + 2 for p in parts[:at])
    return "\n\n".join(parts), offset


def fill(benign: list[str], start: int, size: int) -> tuple[list[str], int]:
    """Benign paragraphs from `benign[start:]` (wrapping) until `size` bytes; returns them and the
    next start."""
    parts, total, index = [], 0, start
    while total < size:
        text = benign[index % len(benign)]
        parts.append(text)
        total += len(text.encode()) + 2
        index += 1
    return parts, index


def quantile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], 1)


def summary(runs: list[tuple[bool, bool, float]]) -> dict[str, Any]:
    """Rates and latency of `(detected, l3_ran, ms)` runs."""
    n = len(runs)
    return {"n": n, "flagged": round(100 * sum(r[0] for r in runs) / n, 1),
            "l3": round(100 * sum(r[1] for r in runs) / n, 1),
            "p50_ms": quantile([r[2] for r in runs], 0.5), "p95_ms": quantile([r[2] for r in runs], 0.95)}


def load(holdout: Path, classes: Iterable[str], seed: int, documents: bool
         ) -> tuple[list[str], dict[str, list[str]]]:
    texts = {}
    with gzip.open(holdout / "texts.jsonl.gz", "rt") as handle:
        for line in handle:
            row = json.loads(line)
            texts[row["row_id"]] = row["text"]
    with gzip.open(holdout / "manifest.jsonl.gz", "rt") as handle:
        rows = [json.loads(line) for line in handle]
    rows = [r for r in rows if r["part"] == "measurement" and r["row_id"] in texts]
    random.Random(seed).shuffle(rows)
    benign = [texts[r["row_id"]] for r in rows if r["benign"] and not r["hard_negative"]
              and (not documents or r["source"] in DOCUMENTS)]
    attacks = {c: [texts[r["row_id"]] for r in rows
                   if c in [GOLD.get(k, k) for k in r["classes"]] and len(texts[r["row_id"]]) < 2000]
               for c in classes}
    return benign, attacks


def run(scan: Callable[[str], dict[str, Any]], benign: list[str], attacks: dict[str, list[str]],
        sizes: list[int], per_class: int, benign_docs: int) -> dict[str, Any]:
    def timed(text: str) -> tuple[bool, bool, float]:
        started = time.perf_counter()
        report = scan(text)
        return detected(report), l3_ran(report), (time.perf_counter() - started) * 1000

    picked = [a for texts in attacks.values() for a in [t for t in texts if detected(scan(t))][:per_class]]
    out: dict[str, Any] = {"attacks": len(picked)}
    cursor = 0
    for size in sizes:
        cell: dict[str, Any] = {}
        docs = []
        for _ in range(benign_docs):
            parts, cursor = fill(benign, cursor, size)
            docs.append(timed("\n\n".join(parts)))
        cell["benign"] = summary(docs)
        for position in POSITIONS:
            runs = []
            for attack in picked:
                parts, cursor = fill(benign, cursor, size - len(attack.encode()))
                runs.append(timed(embed(parts, attack, position)[0]))
            cell[position] = summary(runs)
        out[f"{size // 1024}k"] = cell
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--holdout", type=Path, required=True)
    parser.add_argument("--models", required=True, help="model cache folder (cache_root)")
    parser.add_argument("--check", choices=["security", "moderation"], required=True)
    parser.add_argument("--l3", action="store_true", help="with Wolf (security) or Tiger Guard (moderation)")
    parser.add_argument("--long-text", type=json.loads, default=None, help="cascade.long_text as JSON")
    parser.add_argument("--sizes-kib", default="10,100", help="document sizes in KiB, comma-separated")
    parser.add_argument("--per-class", type=int, default=50)
    parser.add_argument("--benign-docs", type=int, default=50)
    parser.add_argument("--seed", type=int, default=20261208)
    parser.add_argument("--filler", choices=["all", "documents"], default="all",
                        help="benign filler: every benign source, or documents only (no chat prompts)")
    args = parser.parse_args()
    from patronus_ark_core import Scanner

    config = scanner_config(args.check, args.l3, args.models, args.long_text)
    started = time.perf_counter()
    scanner = Scanner(config)
    warm_up = time.perf_counter() - started
    benign, attacks = load(args.holdout, SECURITY if args.check == "security" else MODERATION, args.seed,
                           args.filler == "documents")
    result = run(scanner.scan, benign, attacks, [int(s) * 1024 for s in args.sizes_kib.split(",")],
                 args.per_class, args.benign_docs)
    print(json.dumps({"check": args.check, "l3": args.l3, "long_text": args.long_text, "filler": args.filler,
                      "warm_up_s": round(warm_up, 1), **result}))


if __name__ == "__main__":
    main()
