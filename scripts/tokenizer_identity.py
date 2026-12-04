#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check that the pinned Patronus models share one tokenizer.

A Hugging Face ``tokenizer.json`` splits into two parts here:

* the identity: vocabulary, merges, normaliser, pre-tokeniser, decoder and the
  id/content of every added token. Two files with the same identity produce the
  same token ids and offsets for every text, so one tokenizer instance serves both.
* the per-model parameters: truncation, padding, post-processor and the special
  flags of the added tokens. They differ between models without changing the
  ids, and stay settings of the one tokenizer.

``scripts/fixtures/tokenizer_identity_pins.json`` records the identity digest of
every pinned model, grouped by vocabulary. ``verify`` fetches (or reads) each
pinned ``tokenizer.json`` and fails when its identity is not the recorded one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = ROOT / "scripts" / "fixtures" / "tokenizer_identity_pins.json"
IDENTITY_KEYS = ("model", "normalizer", "pre_tokenizer", "decoder")
PARAMETER_KEYS = ("truncation", "padding", "post_processor")
ADDED_TOKEN_IDENTITY = ("id", "content")


def _merges(model: dict) -> list[list[str]]:
    # Older exports write a merge as "a b", newer ones as ["a", "b"]; both mean the same pair.
    return [merge.split(" ", 1) if isinstance(merge, str) else list(merge) for merge in model.get("merges", [])]


def identity(tokenizer: dict) -> dict:
    """The part of a tokenizer that decides ids and offsets."""
    part = {key: tokenizer.get(key) for key in IDENTITY_KEYS}
    if isinstance(part["model"], dict) and "merges" in part["model"]:
        part["model"] = {**part["model"], "merges": _merges(part["model"])}
    part["added_tokens"] = [
        {key: token.get(key) for key in ADDED_TOKEN_IDENTITY}
        for token in sorted(tokenizer.get("added_tokens", []), key=lambda token: token["id"])
    ]
    return part


def parameters(tokenizer: dict) -> dict:
    """The per-model settings of the shared tokenizer."""
    part = {key: tokenizer.get(key) for key in PARAMETER_KEYS}
    part["special_tokens"] = sorted(
        token["content"] for token in tokenizer.get("added_tokens", []) if token.get("special")
    )
    return part


def digest(value: dict) -> str:
    canonical = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def describe(tokenizer: dict) -> dict:
    model = tokenizer.get("model") or {}
    return {
        "identity": digest(identity(tokenizer)),
        "vocabulary_size": len(model.get("vocab") or {}),
        "parameters": parameters(tokenizer),
    }


def check(pins: dict, tokenizers: dict[str, dict]) -> list[str]:
    """Problems of `tokenizers` (model id -> parsed tokenizer.json) against `pins`."""
    problems = []
    for model in pins["models"]:
        tokenizer = tokenizers.get(model["id"])
        if tokenizer is None:
            problems.append(f"{model['id']}: no tokenizer.json to check")
            continue
        expected = pins["vocabularies"][model["vocabulary"]]
        found = describe(tokenizer)
        if found["identity"] != expected["identity"]:
            problems.append(
                f"{model['id']} ({model['repository']}@{model['revision']}): tokenizer identity "
                f"{found['identity'][:12]} with {found['vocabulary_size']} tokens, expected "
                f"{model['vocabulary']} {expected['identity'][:12]} with {expected['vocabulary_size']} tokens"
            )
    return problems


def fetch(model: dict, cache: Path) -> Path:
    path = cache / model["id"] / "tokenizer.json"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{model['repository']}/resolve/{model['revision']}/{model['file']}"
        with urllib.request.urlopen(url, timeout=120) as response:
            path.write_bytes(response.read())
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("describe", help="print identity digest and parameters of tokenizer.json files")
    show.add_argument("paths", nargs="+", type=Path)
    verify = commands.add_parser("verify", help="check every pinned model against its recorded identity")
    verify.add_argument("--cache", type=Path, required=True, help="directory with <model id>/tokenizer.json; missing files are fetched")
    verify.add_argument("--pins", type=Path, default=PINS)
    args = parser.parse_args(argv)
    if args.command == "describe":
        for path in args.paths:
            print(json.dumps({"path": str(path), **describe(json.loads(path.read_text()))}))
        return 0
    pins = json.loads(args.pins.read_text())
    tokenizers = {model["id"]: json.loads(fetch(model, args.cache).read_text()) for model in pins["models"]}
    problems = check(pins, tokenizers)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
