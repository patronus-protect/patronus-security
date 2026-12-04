from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("_ark_tokenizer_identity", ROOT / "scripts" / "tokenizer_identity.py")
IDENTITY = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = IDENTITY
SPEC.loader.exec_module(IDENTITY)


def _tokenizer() -> dict:
    return {
        "version": "1.0",
        "truncation": None,
        "padding": None,
        "added_tokens": [
            {"id": 0, "content": "<pad>", "lstrip": False, "rstrip": False, "normalized": False, "special": True},
            {"id": 1, "content": "<eos>", "lstrip": False, "rstrip": False, "normalized": False, "special": True},
            {"id": 2, "content": "<bos>", "lstrip": False, "rstrip": False, "normalized": False, "special": True},
        ],
        "normalizer": {"type": "NFC"},
        "pre_tokenizer": {"type": "Metaspace", "replacement": "▁"},
        "post_processor": {"type": "TemplateProcessing", "single": [{"Sequence": {"id": "A", "type_id": 0}}]},
        "decoder": {"type": "Metaspace", "replacement": "▁"},
        "model": {"type": "BPE", "vocab": {"<pad>": 0, "<eos>": 1, "<bos>": 2, "a": 3, "b": 4, "ab": 5}, "merges": [["a", "b"]]},
    }


def _pins(tokenizer: dict) -> dict:
    return {
        "vocabularies": {"shared": IDENTITY.describe(tokenizer) | {"parameters": None}},
        "models": [
            {"id": "first", "repository": "org/first", "revision": "r1", "file": "tokenizer.json", "vocabulary": "shared"},
            {"id": "second", "repository": "org/second", "revision": "r2", "file": "tokenizer.json", "vocabulary": "shared"},
        ],
    }


def test_truncation_padding_and_special_flags_are_parameters_not_identity():
    base = _tokenizer()
    tuned = copy.deepcopy(base)
    tuned["truncation"] = {"direction": "Right", "max_length": 256, "strategy": "LongestFirst", "stride": 0}
    tuned["padding"] = {"strategy": "BatchLongest", "pad_id": 0}
    tuned["post_processor"] = None
    tuned["added_tokens"][0]["special"] = False
    assert IDENTITY.describe(tuned)["identity"] == IDENTITY.describe(base)["identity"]
    assert IDENTITY.parameters(tuned) != IDENTITY.parameters(base)
    assert IDENTITY.parameters(tuned)["truncation"]["max_length"] == 256
    assert IDENTITY.parameters(base)["special_tokens"] == ["<bos>", "<eos>", "<pad>"]


def test_string_and_pair_merges_are_the_same_identity():
    base = _tokenizer()
    legacy = copy.deepcopy(base)
    legacy["model"]["merges"] = ["a b"]
    assert IDENTITY.describe(legacy)["identity"] == IDENTITY.describe(base)["identity"]


def test_vocabulary_normaliser_pre_tokeniser_and_added_ids_are_identity():
    base = _tokenizer()
    changes = [
        lambda tok: tok["model"]["vocab"].update({"ab": 6}),
        lambda tok: tok["model"]["merges"].append(["b", "a"]),
        lambda tok: tok.update(normalizer={"type": "NFKC"}),
        lambda tok: tok.update(pre_tokenizer={"type": "Whitespace"}),
        lambda tok: tok["added_tokens"][2].update(id=7),
    ]
    for change in changes:
        changed = copy.deepcopy(base)
        change(changed)
        assert IDENTITY.describe(changed)["identity"] != IDENTITY.describe(base)["identity"]


def test_check_fails_when_a_pinned_model_ships_a_different_vocabulary():
    base = _tokenizer()
    pins = _pins(base)
    tuned = copy.deepcopy(base)
    tuned["truncation"] = {"max_length": 256}
    assert IDENTITY.check(pins, {"first": base, "second": tuned}) == []
    pruned = copy.deepcopy(base)
    del pruned["model"]["vocab"]["ab"]
    problems = IDENTITY.check(pins, {"first": base, "second": pruned})
    assert len(problems) == 1 and problems[0].startswith("second (org/second@r2)")
    assert IDENTITY.check(pins, {"first": base}) == ["second: no tokenizer.json to check"]


def test_verify_reads_cached_files_and_exits_nonzero_on_a_mismatch(tmp_path):
    base = _tokenizer()
    pins_path = tmp_path / "pins.json"
    pins_path.write_text(json.dumps(_pins(base)))
    for model, tokenizer in (("first", base), ("second", base)):
        (tmp_path / "cache" / model).mkdir(parents=True)
        (tmp_path / "cache" / model / "tokenizer.json").write_text(json.dumps(tokenizer))
    args = ["verify", "--cache", str(tmp_path / "cache"), "--pins", str(pins_path)]
    assert IDENTITY.main(args) == 0
    pruned = copy.deepcopy(base)
    pruned["model"]["vocab"].pop("ab")
    (tmp_path / "cache" / "second" / "tokenizer.json").write_text(json.dumps(pruned))
    assert IDENTITY.main(args) == 1


def test_every_pin_matches_a_revision_the_runtime_downloads():
    pins = json.loads(IDENTITY.PINS.read_text())
    sources = "\n".join(
        path.read_text()
        for crate in ("ark-core/src", "rust/src")
        for path in (ROOT / crate).rglob("*.rs")
    )
    for model in pins["models"]:
        assert model["vocabulary"] in pins["vocabularies"]
        pinned = re.search(
            re.escape(f'"{model["repository"]}"') + r"\s*,\s*(?:revision:\s*)?\"" + re.escape(model["revision"]) + '"',
            sources,
        )
        assert pinned, f"{model['id']}: {model['repository']}@{model['revision']} is not pinned in the runtime"


def _pruned(tokenizer: dict) -> dict:
    pruned = copy.deepcopy(tokenizer)
    pruned["model"]["vocab"] = {"<pad>": 0, "<eos>": 1, "<bos>": 2, "a": 3, "b": 4}
    pruned["model"]["merges"] = []
    return pruned


def test_a_pruned_vocabulary_is_a_subset_of_the_full_one():
    base = _tokenizer()
    assert IDENTITY.pruned_problems(base, _pruned(base)) == []
    changes = [
        (lambda tok: tok["model"]["vocab"].update({"c": 5}), "tokens not in the full vocabulary"),
        (lambda tok: tok["model"]["merges"].append(["b", "a"]), "merges not in the full tokenizer"),
        (lambda tok: tok.update(normalizer={"type": "NFKC"}), "normalizer differs"),
        (lambda tok: tok.update(pre_tokenizer={"type": "Whitespace"}), "pre_tokenizer differs"),
        (lambda tok: tok["added_tokens"].append({"id": 9, "content": "<x>"}), "added tokens not in"),
    ]
    for change, message in changes:
        changed = _pruned(base)
        change(changed)
        problems = IDENTITY.pruned_problems(base, changed)
        assert len(problems) == 1 and message in problems[0], problems


def test_check_pruned_compares_the_pruned_pin_with_its_full_vocabulary():
    base = _tokenizer()
    pruned = _pruned(base)
    pins = _pins(base)
    pins["vocabularies"]["edge"] = IDENTITY.describe(pruned) | {"parameters": None, "pruned_from": "shared"}
    pins["models"].append({"id": "edge", "repository": "org/edge", "revision": "r3", "file": "tokenizer.json", "vocabulary": "edge"})
    assert IDENTITY.check(pins, {"first": base, "second": base, "edge": pruned}) == []
    assert IDENTITY.check_pruned(pins, {"first": base, "second": base, "edge": pruned}) == []
    grown = copy.deepcopy(pruned)
    grown["model"]["vocab"]["z"] = 9
    problems = IDENTITY.check_pruned(pins, {"first": base, "edge": grown})
    assert len(problems) == 1 and problems[0].startswith("edge: pruned from shared: 1 tokens")
    assert IDENTITY.check_pruned(pins, {"edge": pruned}) == [
        "edge: no shared tokenizer.json to check the pruned vocabulary against"
    ]


def test_the_edge_pin_is_pruned_from_the_shared_mmbert_vocabulary():
    pins = json.loads(IDENTITY.PINS.read_text())
    edge = pins["vocabularies"]["mmbert-128k-edge"]
    assert edge["pruned_from"] == "mmbert-256k"
    assert edge["vocabulary_size"] < pins["vocabularies"]["mmbert-256k"]["vocabulary_size"]
