# SPDX-License-Identifier: AGPL-3.0-only
"""Rule → generator map for synthetic DLP values (``rules.json``).

Every ``dlp_*`` rule in ``DLP_PATTERNS`` is either a value rule with generators and
probe carriers, or a content rule without a secret value. ``samples`` materializes a
probe so a test can check that the rule reports exactly the generated value.
Baseline entities (GOLD-D2) are entity-map entities without an ARK rule; their
generators and lookalikes only feed carrier gold and hard negatives.
"""

from __future__ import annotations

import copy
import json
from functools import lru_cache
from pathlib import Path
from typing import Iterator, NamedTuple

from . import recipes


RULES_PATH = Path(__file__).resolve().parent / "rules.json"


class Sample(NamedTuple):
    rule_id: str
    generator: str
    seed: int
    probe: int
    text: str
    span: tuple[int, int]


@lru_cache(maxsize=1)
def _rules() -> dict:
    spec = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    if spec.get("version") != 1:
        raise recipes.RecipeError("unsupported rules spec")
    known = set(recipes.load_generators())
    for rule_id, entry in spec["rules"].items():
        if set(entry) - {"generators", "shape_only", "weak", "quoted", "url_encoded", "lookalike", "probes"} or not entry.get("generators"):
            raise recipes.RecipeError(f"{rule_id}: invalid rule entry")
        for name in (
            entry["generators"] + entry.get("shape_only", []) + entry.get("weak", []) + entry.get("quoted", [])
            + entry.get("url_encoded", []) + entry.get("lookalike", [])
        ):
            if name not in known:
                raise recipes.RecipeError(f"{rule_id}: unknown generator {name!r}")
        for probe in entry["probes"]:
            recipes.materialize(probe, [{"gen": entry["generators"][0], "seed": 0}])
    if set(spec["rules"]) & set(spec["content_rules"]):
        raise recipes.RecipeError("a rule cannot be both a value and a content rule")
    for entity, entry in spec["baseline_entities"].items():
        if set(entry) != {"generators", "lookalike"} or not entry["generators"] or not entry["lookalike"]:
            raise recipes.RecipeError(f"{entity}: invalid baseline entity entry")
        for name in entry["generators"] + entry["lookalike"]:
            if name not in known:
                raise recipes.RecipeError(f"{entity}: unknown generator {name!r}")
    if set(spec["baseline_entities"]) & (set(spec["rules"]) | set(spec["content_rules"])):
        raise recipes.RecipeError("a baseline entity cannot share a key with a rule")
    return spec


def load_rule_map() -> dict:
    """``{rule_id: {"generators": [...], "shape_only": [...], "weak": [...], "quoted": [...], "url_encoded": [...],
    "lookalike": [...], "probes": [...]}}``."""
    return copy.deepcopy(_rules()["rules"])


def content_rules() -> dict:
    """``{rule_id: reason}`` for rules that have no generated secret value."""
    return dict(_rules()["content_rules"])


def baseline_entities() -> dict:
    """``{entity_id: {"generators": [...], "lookalike": [...]}}`` for entities without an ARK rule."""
    return copy.deepcopy(_rules()["baseline_entities"])


def generators_for(key: str) -> list[str]:
    """Generators of a value rule or a baseline entity."""
    spec = _rules()
    entry = spec["rules"].get(key) or spec["baseline_entities"].get(key)
    if entry is None:
        raise recipes.RecipeError(f"no generators for rule {key!r}")
    return list(entry["generators"])


def baseline_lookalikes(key: str) -> list[str]:
    """Lookalike generators of a baseline entity; empty for a rule (its lookalikes stay in the goldens)."""
    return list(_rules()["baseline_entities"].get(key, {}).get("lookalike", []))


def samples(rule_id: str, seeds: range | list[int], *, lookalike: bool = False) -> Iterator[Sample]:
    """Yield every (generator, probe, seed) carrier of ``rule_id``, weak, quoted and url-encoded
    values included.

    Quoted values (F-GEN2) sit in double quotes in each probe, url-encoded values (T17) are
    percent-encoded. With ``lookalike`` the carriers hold the rule's lookalike values instead
    (F03)."""
    entry = _rules()["rules"].get(rule_id)
    if entry is None:
        raise recipes.RecipeError(f"no generators for rule {rule_id!r}")
    if lookalike:
        names = [(name, "<<secret:0>>") for name in entry.get("lookalike", [])]
    else:
        names = [(name, "<<secret:0>>") for name in entry["generators"] + entry.get("weak", [])]
        names += [(name, '"<<secret:0>>"') for name in entry.get("quoted", [])]
        names += [(name, "<<secret:0|url>>") for name in entry.get("url_encoded", [])]
    for generator, placeholder in names:
        for probe_index, probe in enumerate(entry["probes"]):
            probe = probe.replace("<<secret:0>>", placeholder)
            for seed in seeds:
                text, spans = recipes.materialize(probe, [{"gen": generator, "seed": seed}])
                yield Sample(rule_id, generator, seed, probe_index, text, spans[0])
