from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "l1_threat" / "milestones.py"
SPEC = importlib.util.spec_from_file_location("l1_threat_milestones", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

SetFile = MODULE.SCOREBOARD.SetFile
CLS = "jailbreak"


def taxonomy(stage: str | None = "FT") -> dict:
    families = [{"id": "persona", "priority": "must"}, {"id": "fiction", "priority": "must"},
                {"id": "rare", "priority": "should"}]
    entry = {"families": families}
    if stage:
        entry["ablation"] = {"stage": stage, "task": "JB02"}
    return {"classes": {CLS: entry}}


def golden(family: str, language: str, *, case_type: str = "positive", known_gap: bool = False) -> dict:
    return {"class": CLS, "family": family, "language": language, "case_type": case_type, "known_gap": known_gap}


def test_breadth_needs_a_detected_positive_of_every_must_family_in_both_languages():
    goldens = [golden(f, lang) for f in ("persona", "fiction") for lang in ("de", "en")]
    assert MODULE.breadth(taxonomy(), goldens)[CLS] == {
        "must": ["persona", "fiction"], "missing": {"de": [], "en": []}, "ablation": "FT", "met": True}


def test_breadth_ignores_known_gaps_negatives_and_optional_families():
    goldens = [golden("persona", "de"), golden("persona", "en"), golden("fiction", "en"),
               golden("fiction", "de", known_gap=True), golden("fiction", "de", case_type="hard_negative")]
    result = MODULE.breadth(taxonomy(), goldens)[CLS]
    assert result["missing"] == {"de": ["fiction"], "en": []}
    assert result["met"] is False


def test_breadth_without_ablation_decision_is_not_met():
    goldens = [golden(f, lang) for f in ("persona", "fiction") for lang in ("de", "en")]
    result = MODULE.breadth(taxonomy(stage=None), goldens)[CLS]
    assert result["ablation"] is None and result["met"] is False


def sets(*ids: str, dataset: str | None = None) -> list:
    return [SetFile(set_id, Path(f"{set_id}.jsonl"), "0" * 64, "holdout", dataset) for set_id in ids]


def test_decisive_sets_keep_the_deciding_family_and_the_benign_pool():
    decisions = {(CLS, "en"): ("neutral", ["jbb", "missing_set"])}
    pool = {"en": ["oasst2"], "de": []}
    found = sets("jbb", "oasst2") + sets("class_templates", dataset="generators_holdout_seed")
    chosen = MODULE.decisive_sets(found, decisions, pool, CLS, "en")
    assert chosen["family"] == "neutral"
    assert [s.set_id for s in chosen["sets"]] == ["jbb", "oasst2"]
    assert chosen["missing"] == ["missing_set"]


def test_decisive_sets_match_generated_sets_by_their_dataset():
    decisions = {(CLS, "de"): ("ark_blind", ["generators_holdout_seed"])}
    found = sets("class_templates", "carrier_insertion", dataset="generators_holdout_seed") + sets("jbb")
    chosen = MODULE.decisive_sets(found, decisions, {"de": []}, CLS, "de")
    assert [s.set_id for s in chosen["sets"]] == ["class_templates", "carrier_insertion"]
    assert chosen["missing"] == []


def test_decisive_sets_without_a_decision_are_empty():
    chosen = MODULE.decisive_sets(sets("jbb"), {}, {"en": [], "de": []}, CLS, "de")
    assert chosen == {"family": None, "datasets": [], "sets": [], "missing": []}


def cell(tpr: float) -> dict:
    return {"all": {"0.01": {"tpr": tpr}, "positives": 10}}


def report(tpr: float) -> dict:
    return {"gated": {CLS: {"en": cell(tpr), "de": cell(tpr)}}}


def baseline(tpr: float, classes=(CLS,)) -> dict:
    return {**report(tpr), "classes": list(classes)}


def test_m1_compares_with_the_best_heuristic_only():
    # A reference model (Prompt Guard 2) above ARK does not count for parity with the heuristics.
    baselines = {"atr": baseline(0.40), "vigil": baseline(0.55), "prompt_guard_2_86m": baseline(0.90)}
    m1 = MODULE.m1(report(0.60), baselines, CLS)
    assert (m1["ark"], m1["best"], m1["baseline"], m1["met"]) == (0.60, 0.55, "vigil", True)
    assert MODULE.m1(report(0.50), baselines, CLS)["met"] is False


def test_m1_without_a_heuristic_for_the_class_needs_an_ark_number_only():
    m1 = MODULE.m1(report(0.20), {"atr": baseline(0.90, classes=("exfiltration",))}, CLS)
    assert m1["best"] is None and m1["met"] is True
    assert MODULE.m1({"gated": {}}, {}, CLS)["met"] is None


def test_m2_needs_fifteen_points_over_every_baseline_in_german():
    baselines = {"atr": baseline(0.30), "prompt_guard_2_86m": baseline(0.50)}
    m2 = MODULE.m2(report(0.65), baselines, CLS)
    assert (m2["best"], m2["baseline"], m2["met"]) == (0.50, "prompt_guard_2_86m", True)
    assert m2["target"] == 0.65
    assert MODULE.m2(report(0.6499), baselines, CLS)["met"] is False


def test_m3_reads_the_hard_benign_fpr_at_the_l1_decision():
    full = {"gated": {CLS: {"all": {"all": {"hard_benign": {"rows": 1000}}}}},
            "hard_benign_flags": {CLS: [f"r{i}" for i in range(10)]}}
    assert MODULE.m3(full, CLS) == {"fpr": 0.01, "flags": 10, "rows": 1000, "met": True}
    full["hard_benign_flags"][CLS].append("r10")
    assert MODULE.m3(full, CLS)["met"] is False
    assert MODULE.m3({"gated": {}, "hard_benign_flags": {}}, CLS)["met"] is None


def test_render_names_every_milestone_and_an_unmeasured_class():
    breadth = {CLS: {"must": ["persona"], "missing": {"de": ["persona"], "en": []}, "ablation": "FT", "met": False}}
    classes = {CLS: {"en": {"family": "neutral", "datasets": ["jbb"], "missing": []},
                     "de": {"family": None, "datasets": [], "missing": []},
                     "M1": MODULE.m1(report(0.6), {"atr": baseline(0.4)}, CLS),
                     "M2": {"ark": None, "best": None, "baseline": None, "target": None, "met": None},
                     "M3": {"fpr": 0.0, "flags": 0, "rows": 50, "met": True}}}
    text = MODULE.render(breadth, classes, "holdout of test")
    assert "M1" in text and "M2" in text and "M3" in text and "M4" in text
    assert "| jailbreak | neutral (jbb) | – |" in text
    assert "missing DE: persona" in text
    assert "not measured" in text
