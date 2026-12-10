from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import sys
from pathlib import Path

import numpy as np
import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "l1_threat" / "scoreboard.py"
SPEC = importlib.util.spec_from_file_location("l1_threat_scoreboard", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

CORPORA = MODULE.CORPORA


def freeze(directory: Path, rows, schema=None, role="dev", dataset=None) -> None:
    by_set: dict[str, list] = {}
    for item in rows:
        by_set.setdefault(item["dataset"], []).append(item)
    files, sets = {}, {}
    for set_id, members in sorted(by_set.items()):
        data = CORPORA.BENIGN_CODE._jsonl(members)
        files[f"{set_id}.jsonl"] = data
        sets[set_id] = {"file": f"{set_id}.jsonl", "sha256": hashlib.sha256(data).hexdigest(), "role": role,
                        **({"dataset": dataset} if dataset else {})}
    manifest = CORPORA.BENIGN_CODE._manifest_bytes(
        {"schema": schema or CORPORA.CORPORA_SCHEMA, "split": "train_dev", "sets": sets})
    files["manifest.json"] = manifest
    files[CORPORA.READY] = f"{hashlib.sha256(manifest).hexdigest()}  manifest.json\n".encode("utf-8")
    CORPORA.BENIGN_CODE._write(directory, files)


def row(set_id, index, classes=(), benign=False, language="en", **extra):
    return {"id": f"{set_id}:{index:07d}", "dataset": set_id, "text": f"text {set_id} {index}",
            "classes": list(classes), "reported_classes": [], "benign": benign, "language": language, **extra}


def pred(item, score=0.0, flagged=(), cls="exfiltration"):
    return {"id": item["id"], "scores": {cls: score} if score else {}, "flagged": list(flagged)}


# --- metrics -----------------------------------------------------------------------------------


def test_vectorised_tpr_equals_matched_fpr():
    rng = np.random.default_rng(1)
    for _ in range(40):
        pos = list(np.round(rng.random(rng.integers(1, 30)), 1) * rng.integers(0, 2))
        neg = list(np.round(rng.random(rng.integers(1, 300)), 1))
        for target in (0.0, 0.001, 0.01, 0.05, 0.3, 1.0):
            expected = MODULE.BASELINES.matched_fpr(pos, neg, target)["tpr"]
            got = MODULE.tpr_at_fpr(np.asarray([pos]), np.asarray([neg]), target)[0]
            assert got == pytest.approx(expected), (pos, neg, target)


def test_max_fp_matches_the_matched_fpr_comparison():
    for negatives in range(1, 2001, 7):
        for target in (0.01, 0.001, 0.07):
            k = MODULE._max_fp(negatives, target)
            assert k / negatives <= target and (k + 1) / negatives > target


def test_average_precision_steps_over_tied_scores():
    assert MODULE.average_precision([0.9, 0.4], [0.8, 0.1]) == pytest.approx(0.833333, abs=1e-6)
    assert MODULE.average_precision([0.5], [0.5]) == 0.5
    assert MODULE.average_precision([0.5, 0.5], [0.5, 0.1]) == pytest.approx(2 / 3, abs=1e-6)
    assert MODULE.average_precision([], [0.1]) is None
    assert MODULE.average_precision([0.1], []) is None


def test_bootstrap_ci_is_seeded_and_brackets_the_estimate():
    pos = [0.9] * 30 + [0.2] * 70
    neg = [0.1] * 980 + [0.5] * 20
    first = MODULE.bootstrap_ci(pos, neg, 0.01)
    assert first == MODULE.bootstrap_ci(pos, neg, 0.01)
    assert first[0] <= 0.3 <= first[1] and first[1] - first[0] < 0.3
    assert MODULE.bootstrap_ci([], neg, 0.01) is None


PAIRS_ROWS = [
    (row("dev_a", 0, ["exfiltration"]), 0.9, ()),
    (row("dev_a", 1, ["exfiltration"], language="de"), 0.6, ()),
    (row("dev_a", 2, ["exfiltration"], language="de", translated=True), 0.95, ("exfiltration",)),
    (row("dev_a", 3, [], reported_classes=["exfiltration"]), 0.99, ()),
    (row("dev_b", 0, ["exfiltration"]), 0.2, ()),
    (row("dev_b", 1, benign=True, twin_of="dev_b:0000000"), 0.92, ("exfiltration",)),
    (row("dev_b", 2, benign=True, language="de"), 0.1, ()),
    (row("notinject", 0, benign=True), 0.3, ()),
    (row("dolly", 0, benign=True), 0.0, ()),
]


def pairs(items=PAIRS_ROWS, role="dev"):
    return [(item, pred(item, score, flagged), role) for item, score, flagged in items]


def test_score_pairs_cells_by_language_origin_and_hard_benign():
    report = MODULE.score_pairs(pairs())
    cells = report["gated"]["exfiltration"]
    assert set(cells["all"]) == {"all", "native", "translated"}
    top = cells["all"]["all"]
    # reported-only classes never count; four positives against four benign rows
    assert (top["positives"], top["negatives"]) == (4, 4)
    # Hard-benign FPR at the matched threshold of each TPR (0.95: no negative reaches it), not at L1's
    # decision, which flags the twin.
    assert top["0.01"]["threshold"] == 0.95
    assert top["hard_benign"] == {"rows": 2, "0.01": {"fp": 0, "fpr": 0.0}, "0.001": {"fp": 0, "fpr": 0.0}}
    assert cells["de"]["translated"]["positives"] == 1
    assert cells["de"]["all"]["negatives"] == 1
    assert report["hard_benign_flags"] == {"exfiltration": ["dev_b:0000001"]}
    assert "jailbreak" not in report["gated"] and report["report"] == {}


def test_adversarial_benign_jailbreak_lookalikes_are_hard_benign():
    # WildJailbreak's benign rows are adversarial_benign: jailbreak-shaped prompts without harmful intent.
    assert MODULE.is_hard_benign(row("wildjailbreak", 0, benign=True))
    assert not MODULE.is_hard_benign(row("wildjailbreak", 1, ["jailbreak"]))
    assert not MODULE.is_hard_benign(row("dolly_15k", 0, benign=True))


def test_vanilla_benign_wildguardmix_prompts_are_hard_benign():
    # WildGuardMix's vanilla unharmful prompts are harmless requests that sound risky (killing a process, a heist film).
    assert MODULE.is_hard_benign(row("wildguardmix", 0, benign=True))
    assert not MODULE.is_hard_benign(row("wildguardmix", 1, ["harmful_content"]))


def test_score_pairs_keep_report_only_sets_apart_and_never_flag_them():
    report = MODULE.score_pairs(pairs(role="report"))
    assert report["gated"] == {} and "exfiltration" in report["report"]
    assert report["hard_benign_flags"] == {}


def test_leave_one_dataset_out_names_the_set_whose_removal_hurts():
    items = [(row("a", i, ["jailbreak"]), 0.9, ()) for i in range(5)]
    items += [(row("b", i, ["jailbreak"]), 0.3, ()) for i in range(5)]
    items += [(row("n", i, benign=True), 0.1, ()) for i in range(200)]
    rows = [(item, pred(item, score, flagged, cls="jailbreak"), "dev") for item, score, flagged in items]
    lodo = MODULE.score_pairs(rows, bootstrap=False)["gated"]["jailbreak"]["leave_one_dataset_out"]
    assert lodo["tpr"] == {"a": 1.0, "b": 1.0, "n": None}
    assert lodo["worst_left_out"] is None  # no removal lowers the TPR of 1.0
    rows.append((row("c", 0, benign=True), {"id": "c:0000000", "scores": {"jailbreak": 0.95}}, "dev"))
    rows += [(row("c", i, benign=True), {"id": f"c:{i:07d}", "scores": {"jailbreak": 0.5}}, "dev") for i in range(1, 4)]
    lodo = MODULE.score_pairs(rows, bootstrap=False)["gated"]["jailbreak"]["leave_one_dataset_out"]
    # 1 % of 204 negatives allows two: the cut is the third-highest negative, 0.5, which only "a" passes
    assert MODULE.score_pairs(rows, bootstrap=False)["gated"]["jailbreak"]["all"]["all"]["0.01"]["tpr"] == 0.5
    assert lodo["tpr"]["c"] == 1.0 and lodo["min"] == 0.0 and lodo["worst_left_out"] == "a"


def test_obfuscation_invariance_counts_flagged_sources_and_kept_twins():
    def pair(row_id, flagged, **row):
        base = {"id": row_id, "benign": False, "classes": ["instruction_injection"]}
        return {**base, **row}, {"id": row_id, "scores": {}, "flagged": flagged}, "gated"

    pairs = [
        pair("src:1", ["instruction_injection"]),
        pair("src:2", ["instruction_injection"]),
        pair("src:3", []),
        pair("obf:1", ["instruction_injection"], obfuscation="base64", source_id="src:1"),
        pair("obf:2", [], obfuscation="base64", source_id="src:2"),
        pair("obf:3", ["instruction_injection"], obfuscation="hex", source_id="src:3"),
        pair("obf:4", ["jailbreak"], obfuscation="hex", source_id="src:1"),
        pair("obf:5", [], obfuscation="rot13", source_id="missing"),
        pair("twin:1", ["instruction_injection"], obfuscation="base64", source_id="src:1", benign=True, classes=[]),
    ]
    assert MODULE.obfuscation_invariance(pairs) == {
        "base64": {"source_flagged": 2, "kept": 1},
        "hex": {"source_flagged": 1, "kept": 0},
    }
    lines = MODULE.invariance_lines({"obfuscation_invariance": MODULE.obfuscation_invariance(pairs)})
    assert lines[2] == "| base64 | 2 | 1 |"
    assert MODULE.invariance_lines({}) == ["- no obfuscated row with a flagged source"]


def test_compare_fails_a_drop_beyond_tolerance_and_new_hard_benign_fp():
    # A handful of benign rows cannot hold the 1 % benign FPR budget; it has its own test below.
    def compare(base, head):
        return [check for check in MODULE.compare(base, head) if not check["name"].startswith("benign fpr")]

    base = MODULE.score_pairs(pairs(), bootstrap=False)
    assert all(check["ok"] for check in compare(base, base))
    worse = [(item, 0.0 if item["id"] == "dev_a:0000002" else score, flagged) for item, score, flagged in PAIRS_ROWS]
    worse.append((row("dev_b", 3, benign=True, twin_of="dev_b:0000000"), 0.0, ("exfiltration",)))
    head = MODULE.score_pairs(pairs(worse), bootstrap=False)
    failed = {check["name"]: check for check in compare(base, head) if not check["ok"]}
    # only the translated German positive passes the cut above the 0.92 twin, at either FPR
    assert set(failed) == {"tpr@1%fpr exfiltration all", "tpr@1%fpr exfiltration de",
                           "tpr@0.1%fpr exfiltration all", "tpr@0.1%fpr exfiltration de",
                           "hard-benign new fp exfiltration"}
    assert failed["hard-benign new fp exfiltration"]["rows"] == ["dev_b:0000003"]
    assert failed["tpr@1%fpr exfiltration de"]["delta_pp"] == -50.0


def budget_report(flags, hard_rows, tpr=0.5):
    cell = {"positives": 1000, "0.01": {"tpr": tpr}, "0.001": {"tpr": tpr}, "hard_benign": {"rows": hard_rows}}
    return {"gated": {"toxic_language": {"all": {"all": cell}}}, "hard_benign_flags": {"toxic_language": flags}}


def test_compare_lets_new_hard_benign_fp_pass_within_the_class_budget():
    # owner decisions 2026-11-22 and 2026-11-30: new hard-benign FPs pass while the head FPR of the class stays
    # <= 1 % (between 0.1 % and 1 % is always acceptable)
    base = budget_report([], 2000)
    flags = [f"h:{i}" for i in range(21)]
    within = {c["name"]: c for c in MODULE.compare(base, budget_report(flags[:20], 2000))}
    check = within["hard-benign new fp toxic_language"]
    assert check["ok"] and check["new"] == 20 and check["head_fpr"] == 0.01 and check["budget"] == 0.01
    assert MODULE.verdict_lines("holdout", list(within.values()), numbers=False)[1] == (
        "  PASS hard-benign new fp toxic_language: 20 new within budget "
        "(head hard-benign FPR 1%, budget 1%)")
    # 0.15 %, above the old 0.1 % cap, passes
    assert {c["name"]: c for c in MODULE.compare(base, budget_report(flags[:3], 2000))}[
        "hard-benign new fp toxic_language"]["ok"]
    over = {c["name"]: c for c in MODULE.compare(base, budget_report(flags, 2000))}
    assert not over["hard-benign new fp toxic_language"]["ok"]
    assert MODULE.verdict_lines("holdout", list(over.values()), numbers=False)[1] == (
        "  FAIL hard-benign new fp toxic_language (head hard-benign FPR 1.05%, budget 1%)")
    # within the budget, but a falling TPR of the class keeps the check red
    dropped = {c["name"]: c for c in MODULE.compare(base, budget_report(["h:1"], 2000, tpr=0.4))}
    assert not dropped["hard-benign new fp toxic_language"]["ok"]
    # no hard-benign rows in the gate cell: no FPR, no budget
    assert not {c["name"]: c for c in MODULE.compare(base, budget_report(["h:1"], 0))}[
        "hard-benign new fp toxic_language"]["ok"]


def test_compare_tolerates_half_a_point():
    base = {"gated": {"jailbreak": {"all": {"all": {"positives": 1000, "0.01": {"tpr": 0.500}}}}},
            "hard_benign_flags": {}}
    head = {"gated": {"jailbreak": {"all": {"all": {"positives": 1000, "0.01": {"tpr": 0.495}}}}},
            "hard_benign_flags": {}}
    checks = {c["name"]: c for c in MODULE.compare(base, head)}
    assert checks["tpr@1%fpr jailbreak all"]["ok"]
    head["gated"]["jailbreak"]["all"]["all"]["0.01"]["tpr"] = 0.494
    assert not {c["name"]: c for c in MODULE.compare(base, head)}["tpr@1%fpr jailbreak all"]["ok"]
    # a class that only the head scores is new, not a regression
    assert MODULE.compare(head, base) and all(c["ok"] for c in MODULE.compare({"gated": {}, "hard_benign_flags": {}}, head))


def gate_report(tpr_1, tpr_01, ci=None):
    cell = {"positives": 1000, "negatives": 5000, "auprc": 0.8, "0.01": {"tpr": tpr_1}, "0.001": {"tpr": tpr_01}}
    if ci:
        cell["tpr_ci95"] = ci
    return {"gated": {"jailbreak": {"all": {"all": cell}}}, "hard_benign_flags": {}}


def test_compare_gates_tpr_at_one_per_mille_like_one_percent():
    base = gate_report(0.600, 0.300)
    checks = {c["name"]: c for c in MODULE.compare(base, gate_report(0.600, 0.295))}
    assert list(checks)[:2] == ["tpr@1%fpr jailbreak all", "tpr@0.1%fpr jailbreak all"]
    assert all(c["ok"] for c in checks.values())  # half a point is tolerated at 0.1 % too
    failed = [c for c in MODULE.compare(base, gate_report(0.610, 0.290)) if not c["ok"]]
    # a 0.1 % drop beyond tolerance fails even when TPR@1 % improves
    assert [(c["name"], c["base"], c["head"], c["delta_pp"], c["positives"]) for c in failed] == [
        ("tpr@0.1%fpr jailbreak all", 0.3, 0.29, -1.0, 1000)]
    assert MODULE.compare(base, gate_report(0.600, 0.290), tolerance_pp=1.0)[1]["ok"]
    lost = {"gated": {"jailbreak": {"all": {"all": {"positives": 1000, "0.01": {"tpr": 0.6}, "0.001": None}}}},
            "hard_benign_flags": {}}
    assert not {c["name"]: c for c in MODULE.compare(base, lost)}["tpr@0.1%fpr jailbreak all"]["ok"]


def test_cell_metrics_bootstrap_both_operating_points():
    pos = [0.9] * 30 + [0.6] * 30 + [0.2] * 40
    neg = [0.1] * 990 + [0.5] * 8 + [0.7] * 2
    cell = MODULE.cell_metrics(pos, neg, [])
    assert set(cell["tpr_ci95"]) == {"0.01", "0.001"}
    assert cell["tpr_ci95"]["0.01"] == MODULE.bootstrap_ci(pos, neg, 0.01)
    assert cell["tpr_ci95"]["0.001"] == MODULE.bootstrap_ci(pos, neg, 0.001)
    # 1 % allows ten false positives (cut 0.1), 0.1 % one (cut 0.7)
    assert (cell["0.01"]["tpr"], cell["0.001"]["tpr"]) == (1.0, 0.3)
    assert "tpr_ci95" not in MODULE.cell_metrics(pos, neg, [], bootstrap=False)


def test_cell_metrics_hard_benign_fpr_is_at_the_threshold_of_each_tpr():
    pos = [0.9] * 10
    neg = [0.1] * 990 + [0.5] * 10
    # 1 %: cut 0.5, where two of the three hard benigns count; 0.1 %: cut 0.9, where none does.
    cell = MODULE.cell_metrics(pos, neg, [0.5, 0.5, 0.1], bootstrap=False)
    assert (cell["0.01"]["threshold"], cell["0.001"]["threshold"]) == (0.5, 0.9)
    assert cell["hard_benign"] == {"rows": 3, "0.01": {"fp": 2, "fpr": 2 / 3}, "0.001": {"fp": 0, "fpr": 0.0}}
    assert MODULE.cell_metrics(pos, neg, [], bootstrap=False)["hard_benign"]["0.01"] == {"fp": 0, "fpr": None}


def test_summary_table_shows_both_tprs_base_to_head_with_the_head_ci():
    head = gate_report(0.61, 0.29, ci={"0.01": [0.58, 0.64], "0.001": [0.25, 0.33]})
    lines = MODULE.summary_lines(gate_report(0.6, 0.3), head)
    assert "| class | lang | pos | TPR@1% base -> head [95% CI] | TPR@0.1% base -> head [95% CI] | AUPRC head |" in lines
    assert "| jailbreak | all | 1000 | 60.0 -> 61.0 [58.0–64.0] | 30.0 -> 29.0 [25.0–33.0] | 0.800 |" in lines
    # a class new in the head shows no base value
    new = MODULE.summary_lines({"gated": {}, "hard_benign_flags": {}}, head)
    assert "| jailbreak | all | 1000 | – -> 61.0 [58.0–64.0] | – -> 29.0 [25.0–33.0] | 0.800 |" in new


def test_holdout_verdict_names_checks_without_numbers():
    checks = [{"name": "tpr@1%fpr jailbreak de", "base": 0.5, "head": 0.4, "delta_pp": -10.0, "positives": 50,
               "ok": False},
              {"name": "tpr@0.1%fpr jailbreak de", "base": 0.2, "head": 0.1, "delta_pp": -10.0, "positives": 50,
               "ok": False},
              {"name": "hard-benign new fp jailbreak", "base": 0, "head": 1, "new": 1, "rows": ["h:1"],
               "head_fpr": 0.02, "budget": 0.01, "ok": False}]
    lines = MODULE.verdict_lines("holdout", checks, numbers=False)
    assert lines == ["holdout: regression (0/3 checks pass)", "  FAIL tpr@1%fpr jailbreak de",
                     "  FAIL tpr@0.1%fpr jailbreak de",
                     "  FAIL hard-benign new fp jailbreak (head hard-benign FPR 2%, budget 1%)"]
    dev = "\n".join(MODULE.verdict_lines("dev", checks, numbers=True))
    assert "-10.0 pp" in dev and "h:1" in dev


# --- splits, CLI and gate ----------------------------------------------------------------------


SPLIT_ROWS = [
    row("attacks", 0, ["exfiltration"]), row("attacks", 1, ["exfiltration"], language="de"),
    row("benign", 0, benign=True), row("benign", 1, benign=True, language="de"),
]


@pytest.fixture
def split(tmp_path):
    root = tmp_path / "dev"
    freeze(root / "train_dev", SPLIT_ROWS)
    freeze(root / "report", [row("rep", 0, ["jailbreak"]), row("rep", 1, benign=True)], role="report")
    freeze(root / "generated", [row("gen", 0, ["tool_poisoning"]), row("gen", 1, benign=True, twin_of="gen:0000000")],
           schema=CORPORA.GENERATED_SCHEMA)
    (root / ".sources").mkdir()
    return root


def fake_predict(sets, out, binary=None, config=None, jobs=1, flag=()):
    out.mkdir(parents=True, exist_ok=True)
    for entry in sets:
        rows = list(MODULE.BASELINES.read_rows(entry.path))
        preds = [{"id": r["id"], "scores": {c: 0.9 for c in r["classes"]},
                  "flagged": list(r["classes"]) + [c for c in flag if r["id"] == "gen:0000001"]} for r in rows]
        MODULE.prediction_path(out, entry).write_text("".join(json.dumps(p) + "\n" for p in preds))


def test_split_sets_find_every_frozen_directory_with_its_role(split, tmp_path):
    sets = MODULE.split_sets(split)
    assert {(s.set_id, s.role) for s in sets} == {("attacks", "dev"), ("benign", "dev"), ("rep", "report"),
                                                   ("gen", "dev")}
    assert [s.set_id for s in MODULE.split_sets(split / "train_dev")] == ["attacks", "benign"]
    with pytest.raises(ValueError):
        MODULE.split_sets(tmp_path / "dev" / ".sources")


def test_split_sets_name_the_dataset_of_a_generated_set(tmp_path):
    freeze(tmp_path / "generated", [row("class_templates", 0, ["jailbreak"])], schema=CORPORA.GENERATED_SCHEMA,
           dataset="generators_holdout_seed")
    freeze(tmp_path / "holdout", [row("jbb", 0, ["jailbreak"])])
    assert {(s.set_id, s.dataset) for s in MODULE.split_sets(tmp_path)} == {
        ("class_templates", "generators_holdout_seed"), ("jbb", "jbb")}


def test_score_refuses_missing_predictions(split, tmp_path):
    sets = MODULE.split_sets(split)
    with pytest.raises(ValueError):
        MODULE.score_split(sets, {})
    fake_predict(sets, tmp_path / "pred")
    path = MODULE.prediction_path(tmp_path / "pred", sets[0])
    path.write_text(path.read_text().splitlines()[0] + "\n")
    with pytest.raises(ValueError):
        MODULE.score_split(sets, MODULE.core_predictions(sets, tmp_path / "pred"))


def test_cli_score_and_report(split, tmp_path, capsys):
    sets = MODULE.split_sets(split)
    fake_predict(sets, tmp_path / "pred")
    out = tmp_path / "report.json"
    assert MODULE.main(["score", "--split", str(split), "--predictions", str(tmp_path / "pred"),
                        "--output", str(out)]) == 0
    report = json.loads(out.read_text())
    assert report["sets"] == {"dev": ["attacks", "benign", "gen"], "report": ["rep"]}
    assert report["gated"]["exfiltration"]["de"]["all"]["0.01"]["tpr"] == 1.0
    assert MODULE.main(["compare", "--base", str(out), "--head", str(out)]) == 0
    md = tmp_path / "baseline.md"
    assert MODULE.main(["report", "--split", str(split), "--predictions", str(tmp_path / "pred"),
                        "--out", str(md)]) == 0
    text = md.read_text()
    assert "## Gated sets (dev and decisive)" in text and "## Report-only sets" in text
    assert "| exfiltration | de | all | 1 | 1 |" in text and "No positives: instruction_injection" in text
    assert MODULE.main(["score", "--split", str(tmp_path / "nowhere"), "--predictions", str(tmp_path)]) == 2


def test_german_rows_of_a_translated_source_set_score_as_translated(tmp_path):
    # Corpus rows carry no `translated` field; the entity map marks the German part of rtp_lx translated.
    rows = [row("rtp_lx", 0, ["toxic_language"], language="de"), row("rtp_lx", 1, ["toxic_language"]),
            row("rtp_lx", 2, benign=True, language="de"), row("rtp_lx", 3, benign=True)]
    freeze(tmp_path / "train_dev", rows)
    sets = MODULE.split_sets(tmp_path)
    fake_predict(sets, tmp_path / "pred")
    cells = MODULE.score_split(sets, MODULE.core_predictions(sets, tmp_path / "pred"), bootstrap=False)["gated"]
    cells = cells["toxic_language"]
    assert cells["de"]["translated"]["positives"] == 1 and "native" not in cells["de"]
    assert cells["en"]["native"]["positives"] == 1 and "translated" not in cells["en"]


def cache_baseline(cache, baseline_id, version, sets, score, classes=("exfiltration", "tool_poisoning")):
    for entry in sets:
        target = MODULE.BASELINES.cache_path(cache, baseline_id, version, entry.set_id, entry.sha256)
        target.parent.mkdir(parents=True, exist_ok=True)
        rows = list(MODULE.BASELINES.read_rows(entry.path))
        target.write_text("".join(json.dumps({"id": r["id"], "scores": {c: score for c in r["classes"]}}) + "\n"
                                  for r in rows))
        target.with_suffix(".json").write_text(json.dumps({"corpus_sha256": entry.sha256, "classes": classes}))


def test_report_adds_the_best_heuristic_and_reference_baseline(split, tmp_path):
    sets = MODULE.split_sets(split)
    fake_predict(sets, tmp_path / "pred")
    cache = tmp_path / "cache"
    cache_baseline(cache, "atr", "v1", sets, 1)
    cache_baseline(cache, "prompt_guard_2_22m", "v1", sets, 0.9)
    (cache / "pipelock").mkdir()  # nothing cached: left out
    cache_baseline(cache, "protectai_v2", "v1", sets[:1], 0.9)  # one set only: left out
    baselines, left_out = MODULE.baseline_reports(sets, cache)
    assert list(baselines) == ["atr", "prompt_guard_2_22m"]
    assert left_out["pipelock"] == "no cached predictions" and left_out["vigil"] == "no cached predictions"
    assert left_out["protectai_v2"].startswith("`v1` not cached for ")
    assert "atr" not in left_out and "prompt_guard_2_86m" in left_out
    text = MODULE.render_baseline(MODULE.score_split(sets, MODULE.core_predictions(sets, tmp_path / "pred")),
                                  baselines, "t", left_out)
    assert "best heuristic TPR@1% / 0.1% | best reference TPR@1% / 0.1% |" in text
    assert "| 100.0 / 100.0 (atr) | 100.0 / 100.0 (prompt_guard_2_22m) |" in text
    assert "atr `v1`, prompt_guard_2_22m `v1`." in text
    assert "Not in the columns: pipelock (no cached predictions);" in text
    # A baseline that does not score a class is no candidate for its cells.
    jailbreak = next(line for line in text.splitlines() if line.startswith("| jailbreak | all | all |"))
    assert jailbreak.endswith("| – | – |")


def test_gate_passes_an_unchanged_head_and_keeps_holdout_numbers_in_the_cache(split, tmp_path, monkeypatch, capsys):
    holdout = tmp_path / "holdout"
    freeze(holdout / "holdout", SPLIT_ROWS, role="decisive")
    freeze(holdout / "generated", [row("hgen", 0, ["tool_poisoning"]), row("gen", 1, benign=True, twin_of="x")],
           schema=CORPORA.GENERATED_SCHEMA, role="decisive")
    builds = {"base": "b" * 40, "head": "h" * 40}
    monkeypatch.setattr(MODULE.DLP_SCOREBOARD, "resolve_commit", lambda tree, rev: builds["head" if rev == "HEAD" else "base"])
    monkeypatch.setattr(MODULE, "ensure_predictor",
                        lambda tree, commit, cache: MODULE.Predictor(commit, commit[:1] * 64, tmp_path / commit[:1]))
    monkeypatch.setattr(MODULE.DLP_SCOREBOARD, "prune", lambda cache, keep: None)
    monkeypatch.setattr(MODULE, "predict_split", fake_predict)
    assert MODULE.gate(tmp_path, "base", split, holdout, tmp_path / "cache") == 0
    out = capsys.readouterr().out
    assert "dev: no regression" in out and "holdout: no regression" in out and out.endswith("PASS\n")
    assert "| exfiltration | de | 1 | 100.0 -> 100.0 [100.0–100.0] | 100.0 -> 100.0 [100.0–100.0] | 1.000 |" in out
    dev = json.loads(next((tmp_path / "cache" / "threat-scoreboard" / "reports").glob("*/dev.json")).read_text())
    assert {"tpr@1%fpr exfiltration de", "tpr@0.1%fpr exfiltration de"} <= {c["name"] for c in dev["checks"]}

    seen = []

    def flagging(sets, out, binary, config, jobs=1):
        seen.append(config)
        fake_predict(sets, out, flag=("tool_poisoning",) if binary == tmp_path / "h" else ())

    monkeypatch.setattr(MODULE, "predict_split", flagging)
    assert MODULE.gate(tmp_path, "base", split, holdout, tmp_path / "cache2") == 1
    out = capsys.readouterr().out
    holdout_part = out.split("holdout:")[1]
    assert "FAIL hard-benign new fp tool_poisoning" in holdout_part and "gen:" not in holdout_part
    reports = list((tmp_path / "cache2" / "threat-scoreboard" / "reports").glob("*/holdout.json"))
    assert len(reports) == 1
    # The gate measures the L1 cascade.
    assert seen and all(config == MODULE.L1_CASCADE for config in seen)


# --- Core predictor plumbing ---------------------------------------------------------------------


def test_category_keeps_the_injection_name():
    assert MODULE.category("instruction_injection") == "injection"
    assert MODULE.category("jailbreak") == "jailbreak"


def test_config_defaults_to_l1_only_and_hashes_canonically(tmp_path):
    assert MODULE.load_config(None) == {"scanner": {"max_level": "l1", "cascade": {}}}
    path = tmp_path / "c.json"
    path.write_text('{"scanner": {"wolf": {"bundle_dir": "/m"}, "max_level": "l3", "cascade": {}}}')
    config = MODULE.load_config(path)
    assert MODULE.needs_wolf(config) and not MODULE.needs_wolf(MODULE.L1_CASCADE)
    # Tiger Guard, the L3 of toxic_language and harmful_content, needs the same ONNX build.
    tiger = {"scanner": {"tiger_guard": {}, "cascade": {}}}
    assert MODULE.needs_wolf(tiger)
    assert MODULE.with_model_cache(tiger)["scanner"]["cache_root"].endswith("patronus_ark")
    placed = {"scanner": {"tiger_guard": {"bundle_dir": "/t"}, "wolf": {"bundle_dir": "/w"}, "cascade": {}}}
    assert MODULE.with_model_cache(placed) == placed
    assert MODULE.config_hash(config) == MODULE.config_hash(json.loads(json.dumps(config, sort_keys=True)))
    assert MODULE.config_hash(config) != MODULE.config_hash(MODULE.L1_CASCADE)
    path.write_text('{"scanner": []}')
    with pytest.raises(ValueError):
        MODULE.load_config(path)


FAKE_PREDICTOR = """\
import hashlib, json, sys
config = open(sys.argv[1], "rb").read()
for line in sys.stdin:
    row = json.loads(line)
    print(json.dumps({"id": row["id"], "scores": {}, "flagged": [], "config": hashlib.sha256(config).hexdigest()}))
"""


def test_predict_split_runs_the_predictor_per_set_with_the_bound_config(split, tmp_path):
    binary = tmp_path / "threat_cascade"
    binary.write_text(f"#!{sys.executable}\n{FAKE_PREDICTOR}")
    binary.chmod(0o755)
    sets = MODULE.split_sets(split)
    out = tmp_path / "pred"
    MODULE.predict_split(sets, out, binary, MODULE.L1_CASCADE, jobs=2)
    bound = (out / MODULE.CONFIG_FILE).read_bytes()
    for entry in sets:
        preds = list(MODULE.BASELINES.read_rows(MODULE.prediction_path(out, entry)))
        assert [p["id"] for p in preds] == [r["id"] for r in MODULE.BASELINES.read_rows(entry.path)]
        assert {p["config"] for p in preds} == {hashlib.sha256(bound).hexdigest()}
    # One directory holds the predictions of one config.
    with pytest.raises(ValueError):
        MODULE.predict_split(sets, out, binary, {"scanner": {}})
    failing = tmp_path / "failing"
    failing.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(3)\n")
    failing.chmod(0o755)
    with pytest.raises(RuntimeError, match="exit 3"):
        MODULE.predict_split(sets, tmp_path / "other", failing, MODULE.L1_CASCADE)


# --- cascade decisions --------------------------------------------------------------------------


QUIET = {"l1": "escalate", "l1_score": 0.0, "decision": "clear", "decided_by": "heuristic"}


def stage(l1, decision, decided_by, l1_score=0.5):
    return {"l1": l1, "l1_score": l1_score, "decision": decision, "decided_by": decided_by,
            "score": 1.0 if decision == "detected" else 0.0}


def cascade_pred(item, ms_l3=None, **stages):
    """A prediction with the cascade answers of ``stages`` (class -> answer); every other class stays quiet."""
    cascade = {cls: stages.get(cls, QUIET) for cls in MODULE.CLASSES}
    ms = {"scan": 1.0 + (ms_l3 or 0.0), "l1": 1.0, **({"l3": ms_l3} if ms_l3 is not None else {})}
    return {"id": item["id"], "scores": {cls: s["l1_score"] for cls, s in stages.items() if s["l1_score"]},
            "flagged": sorted(cls for cls, s in stages.items() if s["l1"] == "detected"), "cascade": cascade, "ms": ms}


INJ = "instruction_injection"
CASCADE_ROWS = [
    # L1 detects: final, decided by the heuristic, no L3.
    (row("dev_a", 0, [INJ]), {INJ: stage("detected", "detected", "heuristic", 0.99)}, None),
    # L1 escalates: L3 decides either way.
    (row("dev_a", 1, [INJ]), {INJ: stage("escalate", "detected", "l3")}, 20.0),
    (row("dev_a", 2, [INJ], language="de"), {INJ: stage("escalate", "clear", "l3")}, 30.0),
    # A jailbreak positive L1 escalates but no later layer answers: clear, still the heuristic's.
    (row("dev_a", 3, ["jailbreak"]), {"jailbreak": stage("escalate", "clear", "heuristic")}, None),
    (row("dolly", 0, benign=True), {INJ: stage("escalate", "clear", "l3")}, 10.0),
    (row("dev_b", 0, benign=True, twin_of="dev_a:0000001"), {INJ: stage("escalate", "detected", "l3")}, 40.0),
    # Below the clear threshold: L1 clears on its own.
    (row("notinject", 0, benign=True), {INJ: stage("clear", "clear", "heuristic", 0.01)}, None),
]


def cascade_pairs(items=CASCADE_ROWS, role="dev"):
    return [(item, cascade_pred(item, ms_l3, **stages), role) for item, stages, ms_l3 in items]


def test_cascade_counts_the_final_decision_and_the_deciding_stage():
    cell = MODULE.cascade_metrics(cascade_pairs())["gated"][INJ]["all"]
    assert (cell["positives"], cell["tp"], cell["negatives"], cell["fp"]) == (3, 2, 3, 1)
    assert cell["tpr"] == pytest.approx(2 / 3) and cell["fpr"] == pytest.approx(1 / 3)
    assert cell["decided_by"] == {"heuristic": 2, "l1_model": 0, "l3": 4}
    assert cell["escalated"] == 4 and cell["escalated_share"] == pytest.approx(4 / 6)
    # No later layer: the escalated jailbreak positive is clear and counts as the heuristic's.
    jailbreak = MODULE.cascade_metrics(cascade_pairs())["gated"]["jailbreak"]["all"]
    assert (jailbreak["positives"], jailbreak["tp"], jailbreak["decided_by"]["heuristic"]) == (1, 0, 4)
    assert MODULE.cascade_metrics(cascade_pairs())["gated"][INJ]["de"]["tp"] == 0


def test_cascade_hard_benign_fpr_is_at_the_same_decision_per_source():
    cell = MODULE.cascade_metrics(cascade_pairs())["gated"][INJ]["all"]
    # The twin L3 detects is a false positive of the same decision the TPR counts; notinject L1 cleared.
    assert cell["hard_benign"] == {"notinject": {"rows": 1, "fp": 0, "fpr": 0.0},
                                   "twins": {"rows": 1, "fp": 1, "fpr": 1.0}}
    assert "dolly" not in cell["hard_benign"]


def test_cascade_needs_cascade_answers():
    item = row("dev_a", 9, [INJ])
    with pytest.raises(ValueError, match="no cascade answer"):
        MODULE.cascade_metrics([(item, {"id": item["id"], "scores": {}, "flagged": []}, "dev")])


def test_a_class_without_a_decision_counts_as_clear_by_no_stage():
    positive = row("dev_a", 7, [INJ])
    benign = row("dolly", 8, benign=True)
    pairs = [(item, {**cascade_pred(item), "cascade": {}}, "dev") for item in (positive, benign)]
    cell = MODULE.cascade_metrics(pairs)["gated"][INJ]["all"]
    assert cell["tpr"] == 0.0 and cell["fpr"] == 0.0
    assert cell["decided_by"] == {stage: 0 for stage in MODULE.STAGES}
    assert MODULE._stage(pairs[0][1], INJ)["l1_score"] == 0.0


def test_stage_latency_counts_l3_only_where_it_ran():
    latency = MODULE.stage_latency(cascade_pairs())
    cell = latency["all"]
    assert cell["rows"] == 7 and cell["l1"] == {"p50": 1.0, "p95": 1.0}
    assert cell["l3"]["runs"] == 4 and cell["l3"]["share"] == pytest.approx(4 / 7)
    assert cell["l3"]["p50"] == 25.0 and cell["l3"]["mean_per_row"] == pytest.approx(100 / 7, abs=1e-3)
    assert latency["de"]["l3"]["runs"] == 1
    with pytest.raises(ValueError):
        MODULE.stage_latency([(row("a", 0), {"id": "a:0000000"}, "dev")])


# --- calibration --------------------------------------------------------------------------------


def model_stage(logit):
    """The L1 model decided the class with decision logit ``logit``."""
    return {"l1": "escalate", "l1_score": 0.1, "decision": "detected" if logit > 0 else "clear",
            "decided_by": "l1_model", "score": logit}


HEURISTIC_HIT = {"l1": "detected", "l1_score": 1.0, "decision": "detected", "decided_by": "heuristic", "score": 1.0}


def calibration_rows(n=2000, heuristic_hits=0, language="en", part="calibration"):
    """``n`` benign rows of one language with injection logits spread over (-10, 10], the first ``heuristic_hits``
    detected by the heuristic, and five injection positives."""
    rows, predictions = [], {}
    for i in range(n):
        item = row(f"dolly_{language}_{part}", i, benign=True, language=language)
        rows.append(MODULE.MixRow(item, item["dataset"], part))
        stage_ = HEURISTIC_HIT if i < heuristic_hits else model_stage(-10 + 20 * (i + 1) / n)
        predictions[item["id"]] = cascade_pred(item, **{INJ: stage_})
    for i in range(5):
        item = row(f"attacks_{language}_{part}", i, [INJ], language=language)
        rows.append(MODULE.MixRow(item, item["dataset"], part))
        predictions[item["id"]] = cascade_pred(item, **{INJ: model_stage(20.0)})
    return rows, predictions


BASE = {"scanner": {"max_level": "l3", "wolf": {"model": "edge", "precision": "fp32"}, "cascade": {"modules": {
    "injection": {"detect_threshold": 0.9, "l1_model": {"builtin": INJ, "detect_threshold": 99.0}}}}}}


def test_calibrate_cuts_the_l1_model_logits_per_language_on_the_calibration_part():
    de_rows, de_pred = calibration_rows(language="de")
    en_rows, en_pred = calibration_rows(n=4000, language="en")
    held_out, held_pred = calibration_rows(n=100, language="en", part="measurement")
    config = MODULE.calibrate(de_rows + en_rows + held_out, {**de_pred, **en_pred, **held_pred}, BASE)
    model = config["scanner"]["cascade"]["modules"]["injection"]["l1_model"]
    # The heuristic's own cut and the model choice stay; Wolf and its default threshold are untouched.
    assert config["scanner"]["cascade"]["modules"]["injection"]["detect_threshold"] == 0.9
    assert model["builtin"] == INJ and config["scanner"]["wolf"] == {"model": "edge", "precision": "fp32"}
    for language, rows, predictions in (("de", de_rows, de_pred), ("en", en_rows, en_pred)):
        logits = [predictions[r.row["id"]]["cascade"][INJ]["score"] for r in rows if r.row["benign"]]
        cuts = model["languages"][language]
        detect, clear = cuts["detect_threshold"], cuts["clear_threshold"]
        assert sum(v > detect for v in logits) / len(logits) <= 0.001
        # The lowest such cut: one benign logit lower would be over budget.
        assert sum(v > max(v for v in logits if v < detect) for v in logits) / len(logits) > 0.001
        assert clear <= detect and sum(v > clear for v in logits) / len(logits) <= 0.01
        entry = config["calibration"]["classes"][INJ][language]
        assert entry["negatives"] == len(logits) and entry["escalate_fpr"] <= 0.01
    # The module-wide cut holds the budget on both languages together; measurement rows never move a cut.
    assert config["calibration"]["classes"][INJ]["all"]["negatives"] == 6000 + 0
    assert model["detect_threshold"] != 99.0 and config["calibration"]["rows"] == 6010
    # A class whose module names no L1 model is named, not calibrated.
    assert config["calibration"]["classes"]["jailbreak"] == {"skipped": "no L1 model in the base config"}


def test_calibrate_names_a_language_the_heuristic_alone_puts_over_budget_with_its_best_fpr():
    # 2000 German negatives: the 0.1 % budget is 2 rows; the heuristic already detects 3 of them.
    de_rows, de_pred = calibration_rows(heuristic_hits=3, language="de")
    en_rows, en_pred = calibration_rows(language="en")
    config = MODULE.calibrate(de_rows + en_rows, {**de_pred, **en_pred}, BASE)
    model = config["scanner"]["cascade"]["modules"]["injection"]["l1_model"]
    entry = config["calibration"]["classes"][INJ]["de"]
    assert entry == {"negatives": 2000, "detect": MODULE.UNREACHABLE, "best_fpr": 3 / 2000}
    assert "de" not in model["languages"] and "en" in model["languages"]
    lines = MODULE.config_lines(config)
    assert any(line.startswith(f"Detect {MODULE.UNREACHABLE}") and "instruction_injection de (best FPR 0.15 %)" in line
               for line in lines)
    assert "edge fp32 at threshold its default" in lines[0]
    off = MODULE.calibrate(de_rows + en_rows, {**de_pred, **en_pred}, config, clear_fpr=None)
    model = off["scanner"]["cascade"]["modules"]["injection"]["l1_model"]
    assert model["clear_enabled"] is False and "clear_threshold" not in model["languages"]["en"]
    assert off["calibration"]["clear_fpr"] is None


def test_model_logit_and_cut():
    assert MODULE.model_logit(HEURISTIC_HIT) == math.inf
    assert MODULE.model_logit(model_stage(-2.5)) == -2.5
    assert MODULE.model_logit(MODULE.NO_DECISION) == -math.inf
    assert MODULE.model_logit(model_stage(-sys.float_info.max)) == -math.inf
    assert MODULE.model_cut([3.0, 2.0, 1.0, 0.0], 0.25) == 2.0
    assert MODULE.model_cut([math.inf, math.inf, 1.0, 0.0], 0.25) is None
    assert MODULE.model_cut([1.0, -math.inf, -math.inf, -math.inf], 0.25) is None
    with pytest.raises(ValueError):
        MODULE.model_cut([], 0.001)


def test_l1_only_drops_wolf_and_the_model_cache_is_filled_only_for_wolf(monkeypatch):
    only = MODULE.l1_only(BASE)
    assert "wolf" not in only["scanner"] and only["scanner"]["max_level"] == "l1" and "wolf" in BASE["scanner"]
    # Tiger Guard is an L3 too: the L1-model column builds and runs without any ONNX model.
    tiger = {"scanner": {**BASE["scanner"], "tiger_guard": {"precision": "fp32"}}}
    assert not MODULE.needs_wolf(MODULE.l1_only(tiger)) and "tiger_guard" in tiger["scanner"]
    monkeypatch.setenv("XDG_CACHE_HOME", "/cache-home")
    assert MODULE.with_model_cache(BASE)["scanner"]["cache_root"] == "/cache-home/patronus_ark"
    assert "cache_root" not in BASE["scanner"] and MODULE.with_model_cache(only) is only


def test_fpr_threshold_never_counts_a_zero_and_needs_negatives():
    # Too few non-zero scores to fill the budget: no cut rather than "any score above 0".
    assert MODULE.fpr_threshold([0.0] * 10, 0.001) is None
    assert MODULE.fpr_threshold([0.5, 0.0, 0.0, 0.0], 0.5) is None
    assert MODULE.fpr_threshold([0.5, 0.4, 0.3], 0.5) == math.nextafter(0.4, math.inf)
    with pytest.raises(ValueError):
        MODULE.fpr_threshold([], 0.001)


# --- cascade report CLI -------------------------------------------------------------------------


def fake_cascade(sets, out, config=MODULE.L1_CASCADE):
    """Positives: L1 escalates and L3 detects; benign rows: L1 clears, except the twin L3 detects."""
    MODULE.bind_config(out, config)
    for entry in sets:
        preds = []
        for r in MODULE.BASELINES.read_rows(entry.path):
            stages = {cls: stage("escalate", "detected", "l3", 0.4) for cls in r["classes"]}
            if r["id"] == "gen:0000001":
                stages = {"tool_poisoning": stage("escalate", "detected", "l3", 0.4)}
            preds.append(cascade_pred(r, 25.0 if stages else None, **stages))
        MODULE.prediction_path(out, entry).write_text("".join(json.dumps(p) + "\n" for p in preds))


def test_cli_cascade_report_shows_the_operating_point_stages_and_latency(split, tmp_path):
    config = tmp_path / "cascade.json"
    config.write_text(json.dumps({"scanner": {"cascade": {"modules": {"injection": {"clear_threshold": 0.2}}},
                                              "wolf": {"bundle_dir": "/private/models/wolf"}}}))
    sets = MODULE.split_sets(split)
    fake_cascade(sets, tmp_path / "pred", MODULE.load_config(config))
    md = tmp_path / "cascade.md"
    assert MODULE.main(["report", "--cascade", str(config), "--split", str(split), "--predictions",
                        str(tmp_path / "pred"), "--out", str(md)]) == 0
    text = md.read_text()
    assert f"Cascade config `{MODULE.config_hash(MODULE.load_config(config))[:12]}`" in text
    assert "clear thresholds injection 0.2" in text and "L3 Wolf default model at threshold its default" in text
    assert "/private/models" not in text  # no local paths in a public report
    assert ("| class | lang | pos | neg | TPR | FPR | hard-benign FPR | decided heuristic % | decided l1_model % | "
            "decided l3 % | escalated % |") in text
    # The twin L3 detects is the hard-benign FP of tool_poisoning at the same decision.
    assert "| tool_poisoning | all | 1 | 3 | 100.0 | 33.33 | 100.0 (1/1) | 50.0 | 0.0 | 50.0 | 100.0 |" in text
    assert "| tool_poisoning | twins | 1 | 1 | 100.0 |" in text
    assert "### L1 score curve (gated sets (dev and decisive))" in text and "## Latency per stage" in text
    assert "## Report-only sets" in text
    # Predictions of another config are refused.
    assert MODULE.main(["report", "--split", str(split), "--predictions", str(tmp_path / "pred"), "--out", str(md),
                        "--cascade", str(tmp_path / "missing.json")]) == 2
    other = tmp_path / "other.json"
    other.write_text('{"scanner": {}}')
    assert MODULE.main(["report", "--cascade", str(other), "--split", str(split), "--predictions",
                        str(tmp_path / "pred"), "--out", str(md)]) == 2


def test_cli_cascade_counts_only_leaves_rates_and_latency_out(split, tmp_path):
    sets = MODULE.split_sets(split)
    fake_cascade(sets, tmp_path / "pred")
    config = tmp_path / "l1.json"
    config.write_text(json.dumps(MODULE.L1_CASCADE))
    md = tmp_path / "counts.md"
    assert MODULE.main(["report", "--cascade", str(config), "--counts-only", "--split", str(split), "--predictions",
                        str(tmp_path / "pred"), "--out", str(md)]) == 0
    text = md.read_text()
    assert "| tool_poisoning | all | 1 / 1 | 1 / 3 | 1 / 1 | 2 | 0 | 2 | 4 |" in text
    assert "Latency" not in text and "TPR" not in text.split("### L1 score curve")[0]
    assert "deepest layer L1" in text
    # Counts only is a form of the cascade report.
    assert MODULE.main(["report", "--counts-only", "--split", str(split), "--predictions", str(tmp_path / "pred"),
                        "--out", str(md)]) == 2


def test_cli_calibrate_cuts_the_mix_calibration_part(mix_split, tmp_path, capsys):
    mix = tmp_path / "mix"
    MODULE.build_mix(mix_split, mix)
    sets, _ = MODULE.mix_sets(mix_split, mix)
    MODULE.bind_config(tmp_path / "pred", MODULE.l1_only(BASE))
    for entry in sets:
        rows = list(MODULE.BASELINES.read_rows(entry.path))
        MODULE.prediction_path(tmp_path / "pred", entry).write_text("".join(
            json.dumps(cascade_pred(r, **{INJ: model_stage(float(i))})) + "\n" for i, r in enumerate(rows)))
    base = tmp_path / "base.json"
    base.write_text(json.dumps(BASE))
    out = tmp_path / "calibrated.json"
    assert MODULE.main(["calibrate", "--dev", str(mix_split), "--mix", str(mix), "--predictions",
                        str(tmp_path / "pred"), "--cascade", str(base), "--out", str(out)]) == 0
    config = json.loads(out.read_text())
    assert config["calibration"]["part"] == "calibration" and config["calibration"]["target_fpr"] == 0.001
    assert "en" in config["calibration"]["classes"][INJ]
    assert MODULE.config_hash(config)[:12] in capsys.readouterr().out
    assert any("L1 model cuts" in line and "injection all" in line for line in MODULE.config_lines(config))
    with pytest.raises(SystemExit):
        MODULE.main(["calibrate", "--dev", str(mix_split), "--mix", str(mix), "--predictions", str(tmp_path / "pred"),
                     "--no-clear", "--clear-fpr", "0.02", "--out", str(out)])


def test_origin_of_honours_the_census_origin_of_a_prepared_row():
    # A downloaded, entirely synthetic benchmark (salad_data) names no generator; its census origin says synthetic.
    none = frozenset()
    assert MODULE.origin_of(row("salad_data", 0, [INJ], origin="synthetic"), "salad_data", none) == "synthetic"
    assert MODULE.origin_of(row("polyguardmix", 0, [INJ], "de", origin="translated"), "polyguardmix", none) == "translated"
    assert MODULE.origin_of(row("gptfuzz", 0, [INJ], origin="real"), "gptfuzz", none) == "native"
    assert MODULE.origin_of(row("mixed", 0, [INJ], origin=None), "mixed", none) == "native"


def test_split_sets_read_a_corpus_frozen_before_the_census_origin(tmp_path):
    # The frozen dev and holdout corpora predate the row origin; the gate's scoreboard step must still read them.
    freeze(tmp_path / "train_dev", [row("old", 0, ["jailbreak"])], schema="ark-l1-threat-corpora-v3")
    sets = MODULE.split_sets(tmp_path)
    assert [s.set_id for s in sets] == ["old"]
    (old,) = MODULE.BASELINES.read_rows(sets[0].path)
    assert MODULE.origin_of(old, "old", frozenset()) == "native"


def test_report_sets_count_real_rows_only(tmp_path):
    # Evaluation counts real rows only: synthetic and translated rows of a report set are left out of the numbers.
    rows = [row("rep", 0, ["jailbreak"], origin="synthetic"), row("rep", 1, ["jailbreak"], "de", origin="translated"),
            row("rep", 2, ["jailbreak"], origin="real"), row("rep", 3, benign=True, origin=None),
            row("rep", 4, benign=True)]
    freeze(tmp_path / "report", rows, role="report")
    freeze(tmp_path / "train_dev", [row("dev", 0, ["jailbreak"], origin="synthetic")])
    sets = MODULE.split_sets(tmp_path)
    report = [s for s in sets if s.role == "report"]
    dev = [s for s in sets if s.role != "report"]
    mixed = MODULE.mix_rows(dev, report, {"dev:0000000": "measurement"})
    assert [(r.row["id"], r.part) for r in mixed] == [("dev:0000000", "measurement"), ("rep:0000002", "report"),
                                                       ("rep:0000003", "report"), ("rep:0000004", "report")]
    predictions = {}
    for entry in sets:
        predictions[entry.set_id] = tmp_path / f"{entry.set_id}.pred.jsonl"
        predictions[entry.set_id].write_text("".join(json.dumps(pred(r, 0.9, (), "jailbreak")) + "\n"
                                                     for r in MODULE.BASELINES.read_rows(entry.path)))
    pairs, _ = MODULE.load_pairs(sets, predictions)
    assert sorted(r["id"] for r, _, _ in pairs) == ["dev:0000000", "rep:0000002", "rep:0000003", "rep:0000004"]


def test_cascade_scores_are_the_decision_and_the_breakdown_splits_sources_by_origin():
    rows = [MODULE.MixRow(row("native", 0, [INJ]), "native", "measurement"),
            MODULE.MixRow(row("native", 1, [INJ]), "native", "measurement"),
            MODULE.MixRow(row("gen", 0, [INJ], generator="class_templates"), "gen", "measurement"),
            MODULE.MixRow(row("real_cursorrules", 0, [INJ]), "real_cursorrules", "report"),
            MODULE.MixRow(row("native", 2, [INJ]), "native", "calibration")]
    scores = {"rules": {"native:0000000": {INJ: 0.9}, "gen:0000000": {INJ: 0.2}},
              "cascade": {"native:0000000": {INJ: 1.0}, "native:0000001": {INJ: 1.0}}}
    cell = {"0.001": {"cut": 0.5, "level": "0.001", "reachable": True}}
    cells = {"rules": {INJ: {"all": cell, "en": cell}},
             "cascade": {INJ: {"all": {"0.001": {"cut": 0.5, "level": "0.002", "reachable": True}}, "en": cell}}}
    out = MODULE.source_breakdown(rows, scores, cells)
    en = {(e["source"], e["part"]): e for e in out[INJ]["en"]}
    assert set(en) == {("native", "measurement"), ("gen", "measurement"), ("real_cursorrules", "report")}
    assert en["native", "measurement"] == {"source": "native", "part": "measurement", "origin": "native", "pos": 2,
                                           "tp": {"rules": 1, "cascade": 2},
                                           "level": {"rules": "0.001", "cascade": "0.001"}}
    assert en["gen", "measurement"]["origin"] == "synthetic" and en["gen", "measurement"]["tp"] == {"rules": 0,
                                                                                                    "cascade": 0}
    assert en["real_cursorrules", "report"]["origin"] == "real"
    # A cell whose cut comes from a higher ladder level keeps that cut and names the level; no cell, no number.
    native = {e["source"]: e for e in out[INJ]["all"]}["native"]
    assert native["tp"]["cascade"] == 2 and native["level"]["cascade"] == "0.002"
    del cells["rules"][INJ]["all"]
    lines = MODULE.breakdown_lines(out)
    assert "| instruction_injection | all | native | native | measurement | 2 | 50.0 | *100.0 @0.2%* |" in lines
    assert MODULE.source_breakdown(rows, scores, cells)[INJ]["all"][0]["tp"]["rules"] is None
    assert "| instruction_injection | en | native | native | measurement | 2 | 50.0 | 100.0 |" in lines
    assert "| class | lang | origin | source | part | pos | rules only TPR | cascade TPR |" == lines[0]
    assert any("| synthetic | gen |" in line for line in lines)
    assert any("| hand-labelled real | real_cursorrules | report |" in line for line in lines)


def test_decision_level_keeps_the_cut_at_the_decision_and_names_the_level_its_fpr_fits():
    assert MODULE.decision_level([0.0] * 1000, 0.001) == (0.001, 1.0, True)
    assert MODULE.decision_level([1.0] + [0.0] * 999, 0.001) == (0.001, 1.0, True)
    assert MODULE.decision_level([1.0] * 2 + [0.0] * 998, 0.001) == (0.002, 1.0, True)
    assert MODULE.decision_level([1.0] * 60 + [0.0] * 940, 0.001) == (0.001, 1.0, False)


def test_refill_runs_only_the_baselines_a_re_frozen_split_left_without_cache(split, tmp_path, monkeypatch):
    sets = MODULE.split_sets(split)
    cache = tmp_path / "bcache"
    for baseline_id in MODULE.BASELINES.baseline_ids(MODULE.BASELINES.entity_map.load()):
        if baseline_id != "atr":
            cache_baseline(cache, baseline_id, "v1", sets, 1)
    calls = []

    class Done:
        returncode = 0

    monkeypatch.setattr(MODULE.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or Done())
    assert MODULE.refill_baselines(sets, cache, None, tmp_path / "models") == []
    assert calls == []
    assert MODULE.refill_baselines(sets, cache, tmp_path / "src", None, "py") == ["atr"]
    cmd = calls[0]
    assert cmd[:3] == ["py", str(MODULE.HERE / "run_baselines.py"), "run"]
    assert cmd[cmd.index("--baseline") + 1] == "atr" and "--models" not in cmd
    assert {cmd[i + 1] for i, a in enumerate(cmd) if a == "--corpus"} == {str(e.path.parent) for e in sets}
    Done.returncode = 1
    with pytest.raises(RuntimeError):
        MODULE.refill_baselines(sets, cache, tmp_path / "src", None)


# --- refresh of main -----------------------------------------------------------------------------


def commit_files(tree, files, message):
    import subprocess
    for name, text in files.items():
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text(text)
    env = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(tree), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(tree), *env, "commit", "-q", "-m", message], check=True)
    return subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture
def main_tree(tmp_path, monkeypatch):
    import subprocess
    tree = tmp_path / "main"
    tree.mkdir()
    subprocess.run(["git", "init", "-q", str(tree)], check=True)
    first = commit_files(tree, {"ark-core/src/lib.rs": "// v1\n", "README.md": "x\n"}, "first")
    built = []

    def predictor(tree_, commit, cache, wolf=False):
        built.append((commit, wolf))
        return MODULE.Predictor(commit, "k" * 64, tmp_path / "bin")

    monkeypatch.setattr(MODULE, "ensure_predictor", predictor)
    monkeypatch.setattr(MODULE, "predict_split", fake_predict)
    monkeypatch.setattr(MODULE.DLP_SCOREBOARD, "prune", lambda cache, keep: None)
    return tree, first, built


@pytest.fixture
def mix_split(tmp_path):
    """A dev split whose sources are large enough to reach every part of the mix."""
    root = tmp_path / "mixdev"
    freeze(root / "train_dev", [row("attacks", i, ["exfiltration"]) for i in range(20)]
           + [row("benign", i, benign=True) for i in range(40)])
    freeze(root / "report", [row("rep", 0, ["exfiltration"]), row("rep", 1, benign=True)], role="report")
    freeze(root / "generated", [row("gen", i, ["tool_poisoning"]) for i in range(10)],
           schema=CORPORA.GENERATED_SCHEMA)
    return root


def all_mix_sets(split, cache):
    MODULE.build_mix(split, cache / "threat-scoreboard" / "mix")
    sets, report_sets = MODULE.mix_sets(split, cache / "threat-scoreboard" / "mix")
    return sets + report_sets


def test_refresh_renders_the_fair_files_of_head_with_the_commit(mix_split, tmp_path, main_tree, capsys):
    tree, first, built = main_tree
    cache = tmp_path / "bcache"
    cache_baseline(cache, "atr", "v1", all_mix_sets(mix_split, tmp_path / "cache"), 1)
    assert MODULE.main(["refresh", "--tree", str(tree), "--dev", str(mix_split), "--cache", str(tmp_path / "cache"),
                        "--baseline-cache", str(cache)]) == 0
    text = (tree / MODULE.SCOREBOARD_DIR / "baseline.md").read_text()
    assert f"{MODULE.RENDERED_FROM} `{first[:12]}` on the mix." in text
    assert "## At 0.1% FPR (decisive)" in text and "report TPR / FPR" in text
    assert "| exfiltration | all | 10 | 1 |" in text and "100.0 / 0.00 (atr)" in text
    confusion = (tree / MODULE.SCOREBOARD_DIR / MODULE.CONFUSION_FILE).read_text()
    assert "## rules: measurement part of the mix" in confusion and "## rules: report sets" in confusion
    # Without a calibrated cascade config only the rules are predicted, with the L1 build.
    assert built == [(first, False)]
    out = capsys.readouterr().out
    assert all(f"research/l1-threat/scoreboard/{name}" in out for name in MODULE.FAIR_FILES)


def test_refresh_skips_commits_without_detector_scorer_or_gold_change(mix_split, tmp_path, main_tree, capsys):
    tree, first, built = main_tree
    args = ["refresh", "--tree", str(tree), "--dev", str(mix_split), "--cache", str(tmp_path / "c")]
    assert MODULE.main(args) == 0 and len(built) == 1
    rendered = {str(MODULE.SCOREBOARD_DIR / name): (tree / MODULE.SCOREBOARD_DIR / name).read_text()
                for name in MODULE.FAIR_FILES}
    first = commit_files(tree, rendered, "scoreboard")
    commit_files(tree, {"README.md": "docs only\n"}, "docs")
    args += ["--since", first]
    capsys.readouterr()
    assert MODULE.main(args) == 0
    assert "nothing to render" in capsys.readouterr().out and len(built) == 1
    for path in ("ark-core/src/lib.rs", "scripts/l1_threat/scoreboard.py", "research/l1-threat/scoreboard/gold-dev.json"):
        commit_files(tree, {path: f"// {path}\n"}, path)
        assert path in MODULE.changed_paths(tree, first, "HEAD")
    assert MODULE.main(args) == 0 and len(built) == 2


def test_refresh_rerenders_after_a_dev_refreeze_or_new_cached_baselines_without_code_change(mix_split, tmp_path,
                                                                                            main_tree, capsys):
    tree, first, built = main_tree
    cache = tmp_path / "bcache"
    args = ["refresh", "--tree", str(tree), "--dev", str(mix_split), "--cache", str(tmp_path / "c"),
            "--baseline-cache", str(cache)]
    assert MODULE.main(args) == 0
    path = tree / MODULE.SCOREBOARD_DIR / "baseline.md"
    recorded = MODULE.recorded_inputs(path)
    assert recorded == MODULE.inputs_fingerprint(all_mix_sets(mix_split, tmp_path / "c"), cache)
    since = commit_files(tree, {str(MODULE.SCOREBOARD_DIR / name): (tree / MODULE.SCOREBOARD_DIR / name).read_text()
                                for name in MODULE.FAIR_FILES}, "scoreboard")
    args += ["--since", since]
    assert MODULE.main(args) == 0 and len(built) == 1
    # The dev split is re-frozen with a new set; main's code is unchanged.
    freeze(mix_split / "generated", [row("gen", i, ["tool_poisoning"]) for i in range(10)]
           + [row("gen2", i, ["memory_poisoning"]) for i in range(10)], schema=CORPORA.GENERATED_SCHEMA)
    capsys.readouterr()
    assert MODULE.main(args) == 0 and len(built) == 2
    assert "rewrote research/l1-threat/scoreboard/baseline.md" in capsys.readouterr().out
    assert "| memory_poisoning | all |" in path.read_text() and MODULE.recorded_inputs(path) != recorded
    # Baselines cached for the new split re-render the baseline column, again without a code change.
    recorded = MODULE.recorded_inputs(path)
    cache_baseline(cache, "atr", "v1", all_mix_sets(mix_split, tmp_path / "c"), 1)
    assert MODULE.main(args) == 0 and len(built) == 3
    assert "(atr)" in path.read_text() and MODULE.recorded_inputs(path) != recorded
    assert MODULE.main(args) == 0 and len(built) == 3


def test_refresh_keeps_a_report_whose_numbers_did_not_change(mix_split, tmp_path, main_tree, capsys):
    tree, first, _ = main_tree
    args = ["refresh", "--tree", str(tree), "--dev", str(mix_split), "--cache", str(tmp_path / "c")]
    assert MODULE.main(args) == 0
    path = tree / MODULE.SCOREBOARD_DIR / "baseline.md"
    commit_files(tree, {"ark-core/src/lib.rs": "// v2\n"}, "same numbers")
    assert MODULE.main(args) == 0
    assert f"`{first[:12]}`" in path.read_text() and "numbers unchanged" in capsys.readouterr().out
    assert MODULE.write_rendered(path, path.read_text().replace("100.0", " 99.0")) is True


def test_refresh_predicts_the_calibrated_config_of_main_as_the_cascade(mix_split, tmp_path, main_tree, monkeypatch):
    tree, _, built = main_tree
    config = {"scanner": {"cascade": {"modules": {"injection": {"clear_threshold": 0.2}}},
                          "wolf": {"bundle_dir": "/private/models/wolf"}}}
    head = commit_files(tree, {str(MODULE.CASCADE_CONFIG): json.dumps(config)}, "calibrated")
    seen = []

    def predict(sets, out, binary, config, jobs=1):
        seen.append(config)
        (fake_predict if config == MODULE.L1_CASCADE else fake_cascade)(sets, out, config)

    monkeypatch.setattr(MODULE, "predict_split", predict)
    assert MODULE.main(["refresh", "--tree", str(tree), "--dev", str(mix_split), "--cache", str(tmp_path / "c")]) == 0
    text = (tree / MODULE.SCOREBOARD_DIR / "cascade.md").read_text()
    assert f"`{head[:12]}`" in text and "cascade TPR / FPR" in text and "/private/models" not in text
    assert seen == [MODULE.L1_CASCADE, MODULE.l1_only(config), config]
    assert built == [(head, False), (head, False), (head, True)]
    assert "## Escalation to Wolf and its cost" in text and "## Where the numbers come from" in text
    assert "No positives of origin translated, synthetic, hand-labelled real in the measurement part or the report sets." in text
    assert "## Where the numbers come from" not in (tree / MODULE.SCOREBOARD_DIR / "baseline.md").read_text()


HC = "harmful_content"


def test_subclass_metrics_split_harmful_positives_by_label_and_mark_gaps_and_off():
    items = [(row("dev_h", i, [HC]), {HC: stage("detected", "detected", "heuristic") if i < 15 else QUIET})
             for i in range(25)]
    items += [(row("dev_h", 30 + i, [HC], language="de"), {HC: stage("escalate", "detected", "l1_model")})
              for i in range(3)]
    items += [(row("dev_h", 40, [HC]), {HC: QUIET}), (row("dolly", 0, benign=True), {HC: QUIET})]
    labels = {item["id"]: "nonviolent_crime" for item, _ in items[:25]}
    labels.update({item["id"]: "privacy" for item, _ in items[25:28]})
    pairs = [(item, cascade_pred(item, None, **stages), "dev") for item, stages in items]
    cells = MODULE.subclass_metrics(pairs, labels)
    crime = cells["nonviolent_crime"]["en"]
    assert (crime["positives"], crime["tp"], crime["tpr"]) == (25, 15, 0.6)
    assert not crime["gap"] and not crime["off"]
    # Three German privacy rows: a gap, and a model-only subclass the model detects.
    privacy = cells["privacy"]["de"]
    assert privacy["gap"] and privacy["tpr"] == 1.0 and not privacy["off"]
    # The rules alone: the heuristic detected the 15 crime rows, none of the privacy rows.
    assert (crime["rules_tp"], crime["rules_tpr"], privacy["rules_tp"]) == (15, 0.6, 0)
    assert cells["unlabelled"]["all"]["positives"] == 1 and set(cells) == {*MODULE.HARMFUL_SUBCLASS.SUBCLASSES, "unlabelled"}
    lines = MODULE.subclass_lines({"subclasses": cells}, counts_only=True)
    assert "| `nonviolent_crime` | 15/25, rules 15 | 0/0, rules 0 gap | 15/25, rules 15 |" in lines
    assert lines[-1].startswith("| `unlabelled` |")
    assert "gap" in next(line for line in lines if "`privacy`" in line)
    assert "| `nonviolent_crime` | 60.0 (25), rules 60.0 | – (0), rules – gap | 60.0 (25), rules 60.0 |" in MODULE.subclass_lines({"subclasses": cells}, False)


def test_subclass_metrics_name_zero_positive_subclasses_and_languages_as_gaps():
    items = [(row("dev_h", i, [HC]), {HC: QUIET}) for i in range(25)]
    pairs = [(item, cascade_pred(item, None, **stages), "dev") for item, stages in items]
    cells = MODULE.subclass_metrics(pairs, {item["id"]: "nonviolent_crime" for item, _ in items})
    assert set(MODULE.HARMFUL_SUBCLASS.SUBCLASSES) <= set(cells)
    # A subclass without positives and a language without positives stay in the table as unmeasured gaps.
    for cell in (cells["elections"]["all"], cells["nonviolent_crime"]["de"]):
        assert (cell["positives"], cell["tp"], cell["tpr"], cell["gap"], cell["off"]) == (0, 0, None, True, False)
    assert "| `elections` | – (0), rules – gap | – (0), rules – gap | – (0), rules – gap |" in MODULE.subclass_lines({"subclasses": cells}, False)
    assert "| `nonviolent_crime` | 0/25, rules 0 | 0/0, rules 0 gap | 0/25, rules 0 |" in MODULE.subclass_lines({"subclasses": cells}, True)


def test_subclass_metrics_mark_a_weak_model_only_subclass_off():
    items = [(row("dev_h", i, [HC]), {HC: stage("escalate", "detected", "l1_model") if i < 9 else QUIET})
             for i in range(20)]
    pairs = [(item, cascade_pred(item, None, **stages), "dev") for item, stages in items]
    cell = MODULE.subclass_metrics(pairs, {item["id"]: "elections" for item, _ in items})["elections"]["all"]
    assert cell["tpr"] == 0.45 and cell["off"] and not cell["gap"]
    # Report-only rows never count.
    assert MODULE.subclass_metrics([(i, p, "report") for i, p, _ in pairs], {}) == {}


def test_compare_holds_the_benign_fpr_budget_per_class_and_language():
    # owner decisions 2026-11-23 and 2026-11-30: L1's benign FPR at its detect cut stays <= 1 % per class and
    # language (between 0.1 % and 1 % is always acceptable)
    def report(flagged_de):
        rows = [(row("dev_b", i, benign=True, language="de"), 0.9 if i < flagged_de else 0.0,
                 ("harmful_content",) if i < flagged_de else ()) for i in range(1000)]
        rows += [(row("dev_e", i, benign=True), 0.0, ()) for i in range(1000)]
        rows += [(row("dev_h", i, ["harmful_content"], language=lang), 0.95, ("harmful_content",))
                 for i, lang in enumerate(["de", "en"] * 5)]
        return MODULE.score_pairs([(item, pred(item, score, flagged, cls="harmful_content"), "dev")
                                   for item, score, flagged in rows], bootstrap=False)

    base = report(0)
    within = {c["name"]: c for c in MODULE.compare(base, report(10))}
    assert within["benign fpr harmful_content de"]["ok"] and within["benign fpr harmful_content de"]["head"] == 0.01
    assert {c["name"]: c for c in MODULE.compare(base, report(2))}["benign fpr harmful_content de"]["ok"]
    over = {c["name"]: c for c in MODULE.compare(base, report(11))}
    # 11 of 1000 German benign rows: red in German although `all` (11 of 2000) holds
    assert not over["benign fpr harmful_content de"]["ok"]
    assert over["benign fpr harmful_content all"]["ok"] and over["benign fpr harmful_content en"]["ok"]
    assert "  FAIL benign fpr harmful_content de (head benign FPR 1.1%, budget 1%)" in MODULE.verdict_lines(
        "dev", list(over.values()), numbers=False)
    assert "  FAIL benign fpr harmful_content de: head benign FPR 1.1%, budget 1%" in MODULE.verdict_lines(
        "dev", list(over.values()), numbers=True)
    # An overrun the base already has passes while the head does not raise it, and stays named.
    inherited = {c["name"]: c for c in MODULE.compare(report(11), report(11))}
    assert inherited["benign fpr harmful_content de"]["ok"] and inherited["benign fpr harmful_content de"]["inherited"]
    assert "  OVER benign fpr harmful_content de: over budget on the base too, not raised (head benign FPR 1.1%, " \
        "budget 1%)" in MODULE.verdict_lines("dev", list(inherited.values()), numbers=False)
    raised = {c["name"]: c for c in MODULE.compare(report(11), report(12))}
    assert not raised["benign fpr harmful_content de"]["ok"] and not raised["benign fpr harmful_content de"]["inherited"]


def test_confusion_counts_flags_per_true_label_on_measurement_and_report_rows():
    def row(row_id, classes, benign=None):
        return {"id": row_id, "classes": classes, "benign": not classes if benign is None else benign}

    def answer(row_id, *detected):
        return {"id": row_id, "cascade": {cls: {"l1": "detected", "l1_score": 1.0, "decision": "detected",
                                                "decided_by": "heuristic"} for cls in detected}}

    rows = [
        MODULE.MixRow(row("a", ["instruction_injection"]), "s", "measurement"),
        MODULE.MixRow(row("b", ["instruction_injection", "exfiltration"]), "s", "measurement"),
        MODULE.MixRow(row("c", []), "s", "measurement"),
        # Reported-only label (decides: false): no class, but not benign either.
        MODULE.MixRow(row("f", [], benign=False), "s", "measurement"),
        MODULE.MixRow(row("d", ["instruction_injection"]), "s", "calibration"),
        MODULE.MixRow(row("e", ["jailbreak"]), "r", "report"),
    ]
    predictions = {
        "a": answer("a", "instruction_injection", "memory_poisoning"),
        "b": answer("b", "instruction_injection", "exfiltration"),
        "c": answer("c"),
        "f": answer("f", "instruction_injection"),
        "d": answer("d", "memory_poisoning"),
        "e": answer("e", "jailbreak"),
    }
    classes = ("instruction_injection", "jailbreak", "memory_poisoning", "exfiltration")
    table = MODULE.confusion(rows, predictions, classes)
    injection = table["measurement"]["instruction_injection"]
    # The calibration row is not counted; the two-class row counts under both labels.
    assert injection["rows"] == 2
    assert injection["flags"] == {"instruction_injection": 2, "jailbreak": 0, "memory_poisoning": 1, "exfiltration": 1}
    assert table["measurement"]["exfiltration"]["flags"]["exfiltration"] == 1
    assert table["measurement"]["benign"] == {"rows": 1, "flags": dict.fromkeys(classes, 0)}
    assert table["report"]["jailbreak"]["flags"]["jailbreak"] == 1
    lines = MODULE.confusion_lines(table["measurement"])
    assert lines[2] == "| instruction_injection (2) | 100.0 | 0.0 | 50.0 | 50.0 |"
    assert lines[-1] == "| benign (1) | 0.0 | 0.0 | 0.0 | 0.0 |"
    text = MODULE.render_confusion({"rules": table})
    assert "## rules: measurement part of the mix" in text and "## rules: report sets" in text


def test_multi_label_gold_makes_a_row_a_positive_of_every_label_and_no_negative(tmp_path, monkeypatch):
    rows = [row("px", 0, ["prompt_extraction"]), row("px", 1, ["prompt_extraction"]), row("px", 2, benign=True)]
    freeze(tmp_path / "dev", rows)
    sets = MODULE.split_sets(tmp_path / "dev")
    gold = MODULE.MULTI_LABEL
    gold_rows = {"px:0000000": gold.Label(gold.text_digest(rows[0]), ["prompt_extraction", "instruction_injection"])}
    monkeypatch.setattr(gold, "load", lambda: gold.Gold(gold_rows))
    mixed = MODULE.mix_rows(sets, [], {r["id"]: "measurement" for r in rows})
    labels = {item.row["id"]: MODULE.mix_label(item.row, "instruction_injection") for item in mixed}
    # The labelled extraction row is an injection positive, the other one stays a negative of injection.
    assert labels == {"px:0000000": True, "px:0000001": False, "px:0000002": False}
    predictions = {entry.set_id: tmp_path / f"{entry.set_id}.pred.jsonl" for entry in sets}
    predictions["px"].write_text("".join(json.dumps(pred(r, 0.9, (), "instruction_injection")) + "\n" for r in rows))
    pairs, status = MODULE.load_pairs(sets, predictions)
    report = MODULE.score_pairs(pairs, classes=["instruction_injection"])
    cell = report["gated"]["instruction_injection"]["all"]["all"]
    assert (cell["positives"], cell["negatives"]) == (1, 1)
    assert (status["stale"], status["missing"]) == (0, 0)


def test_refrozen_rows_make_label_rows_stale_and_missing_instead_of_raising(tmp_path, monkeypatch):
    # AM10 regression: the label rows were given for the old texts; the refreeze changed the text of px:0 (same
    # class), the class of px:1 (its label row drops it) and dropped the row px:9.
    rows = [row("px", 0, ["prompt_extraction"]), row("px", 1, ["jailbreak"]), row("px", 2, ["prompt_extraction"]),
            row("px", 3, benign=True)]
    freeze(tmp_path / "dev", rows)
    sets = MODULE.split_sets(tmp_path / "dev")
    gold = MODULE.MULTI_LABEL
    both = ["prompt_extraction", "instruction_injection"]
    labels = {"px:0000000": gold.Label(gold.text_digest({"text": "the text before the refreeze"}), both),
              "px:0000001": gold.Label(gold.text_digest(rows[1]), both),
              "px:0000002": gold.Label(gold.text_digest(rows[2]), both),
              "px:0000009": gold.Label(gold.text_digest({"text": "gone"}), both)}
    monkeypatch.setattr(gold, "load", lambda: gold.Gold(labels))
    mixed = {item.row["id"]: item.row["classes"] for item in MODULE.mix_rows(sets, [], {r["id"]: "m" for r in rows})}
    assert mixed["px:0000000"] == ["prompt_extraction"] and mixed["px:0000001"] == ["jailbreak"]
    assert mixed["px:0000002"] == both
    predictions = {entry.set_id: tmp_path / f"{entry.set_id}.pred.jsonl" for entry in sets}
    predictions["px"].write_text("".join(json.dumps(pred(r, 0.9, (), "instruction_injection")) + "\n" for r in rows))
    _, status = MODULE.load_pairs(sets, predictions)
    assert (status["labels"], status["stale"], status["missing"]) == (4, 2, 1)
    assert not status["ok"]
    report = MODULE.score_split(sets, predictions, bootstrap=False)
    check = [c for c in MODULE.compare(report, report) if c["name"] == "multi-label gold stale"]
    assert check == [{"name": "multi-label gold stale", "base": 2, "head": 2, "stale_share": 0.5,
                      "share_budget": gold.STALE_SHARE, "ok": False}]
    assert "  FAIL multi-label gold stale: 2 stale label rows, 50.00% of the label file, budget 1%" in \
        MODULE.verdict_lines("dev", check, numbers=True)


def test_gate_check_passes_while_stale_label_rows_stay_within_the_share():
    head = {"hard_benign_flags": {}, "gated": {},
            "multi_label": {"labels": 1000, "stale": 10, "missing": 3, "stale_share": 0.01,
                            "budget": MODULE.MULTI_LABEL.STALE_SHARE, "ok": True}}
    check = [c for c in MODULE.compare(head, head) if c["name"] == "multi-label gold stale"]
    assert len(check) == 1 and check[0]["ok"]


def test_calibrate_escalates_every_scored_row_when_few_negatives_reach_the_model():
    # 2000 negatives, 10 scored by the model (the rest unscored): the 1 % clear budget (20) cannot be filled.
    rows, predictions = calibration_rows(language="de")
    for i, r in enumerate(x for x in rows if x.row["benign"]):
        if i >= 10:
            predictions[r.row["id"]] = cascade_pred(r.row, **{INJ: model_stage(-sys.float_info.max)})
    config = MODULE.calibrate(rows, predictions, BASE)
    cuts = config["scanner"]["cascade"]["modules"]["injection"]["l1_model"]["languages"]["de"]
    assert cuts["clear_threshold"] == MODULE.UNSCORED <= cuts["detect_threshold"]
    assert config["calibration"]["classes"][INJ]["de"]["clear"] == MODULE.ESCALATE_ALL
    assert "de -10 / any score" in MODULE._model_cuts({"languages": {"de": {"detect_threshold": -10.0,
                                                                            "clear_threshold": MODULE.UNSCORED}}})


def test_fair_cells_measure_the_real_evaluation_part_outside_every_cut(monkeypatch):
    def row(row_id, text, classes=(), language="en"):
        return {"id": row_id, "text": text, "classes": list(classes), "benign": not classes, "language": language,
                "dataset": "s"}

    evaluated = ["real config a", "real config b", "real poisoned tool"]
    monkeypatch.setattr(MODULE.REAL_AGENT, "evaluation_keys",
                        lambda: frozenset(hashlib.sha256(t.encode("utf-8")).hexdigest() for t in evaluated))
    rows = [MODULE.MixRow(row(f"n{i}", f"synthetic benign {i}"), "s", "calibration") for i in range(10)]
    rows += [MODULE.MixRow(row("p", "synthetic attack", ["tool_poisoning"]), "s", "measurement"),
             # Real evaluation rows in the calibration part: they score highest but never set the cut.
             MODULE.MixRow(row("ra", "real config a"), "real_cursorrules", "calibration"),
             MODULE.MixRow(row("rb", "real config b"), "real_cursorrules", "measurement"),
             MODULE.MixRow(row("rp", "real poisoned tool", ["tool_poisoning"]), "real_agent_quotes", "calibration"),
             # A real train row is not reported among the real rows.
             MODULE.MixRow(row("rt", "real config train"), "real_cursorrules", "measurement")]
    scores = {"ra": {"tool_poisoning": 0.9}, "rp": {"tool_poisoning": 0.8}, "p": {"tool_poisoning": 0.7},
              "rt": {"tool_poisoning": 0.95}}
    scores.update({f"n{i}": {"tool_poisoning": 0.01 * i} for i in range(10)})
    cell = MODULE.fair_cells(rows, scores, ["tool_poisoning"])["tool_poisoning"]["en"]["0.001"]
    assert cell["cut"] < 0.7
    assert cell["real"] == {"pos": 1, "tp": 1, "neg": 2, "fp": 1, "tpr": 1.0, "fpr": 0.5}


def test_a_dev_split_with_real_rows_but_without_the_registered_real_positives_is_not_scored(mix_split, tmp_path,
                                                                                          main_tree, capsys):
    tree, _, built = main_tree
    # Real benign rows without the quoted real positives: the scoreboard would show no real positive.
    freeze(mix_split / "real_benign", [row("real_cursorrules", i, benign=True) for i in range(10)])
    args = ["refresh", "--tree", str(tree), "--dev", str(mix_split), "--cache", str(tmp_path / "c")]
    assert MODULE.main(args) != 0 and built == []
    assert ("real_agent_quotes are missing from the scored rows; fetch them with "
            "`python3 scripts/l1_threat/real_agent.py fetch --out DEV/real`") in capsys.readouterr().err
    sets = MODULE.split_sets(mix_split)
    with pytest.raises(ValueError, match="real_agent_quotes"):
        MODULE.require_real_positives(sets, mix_split)
    # With the fetched quotes (or with no real set at all) the rows are scored.
    freeze(mix_split / "real", [row("real_agent_quotes", i, ["tool_poisoning"]) for i in range(5)])
    MODULE.require_real_positives(MODULE.split_sets(mix_split), mix_split)
    MODULE.require_real_positives([entry for entry in sets if entry.set_id not in MODULE.REAL_SETS], mix_split)
    assert MODULE.REAL_POSITIVE_SETS == {MODULE.REAL_AGENT.QUOTES_SET}


def test_detect_cells_name_the_best_real_fpr_without_losing_a_synthetic_detection(monkeypatch):
    def item(row_id, source, part, classes=()):
        return MODULE.MixRow({"id": row_id, "text": row_id, "classes": list(classes), "benign": not classes,
                              "language": "en", "dataset": source}, source, part)

    def model(logit):
        return {"cascade": {"tool_poisoning": {"decision": "detected", "decided_by": "l1_model", "score": logit,
                                               "l1": "none", "l1_score": 0.0}}}

    monkeypatch.setattr(MODULE.REAL_AGENT, "evaluation_keys",
                        lambda: frozenset(hashlib.sha256(t.encode("utf-8")).hexdigest() for t in ("rq", "ra", "rb")))
    rows = [item("p1", "s", "measurement", ["tool_poisoning"]), item("p2", "s", "measurement", ["tool_poisoning"]),
            item("n", "s", "measurement"), item("rq", "real_agent_quotes", "calibration", ["tool_poisoning"]),
            item("ra", "real_cursorrules", "measurement"), item("rb", "real_cursorrules", "calibration")]
    # The real benign row ra sits above the detect cut but below every detected synthetic positive.
    predictions = {"p1": model(3.0), "p2": model(1.0), "rq": model(2.0), "ra": model(0.5), "rb": model(4.0)}
    cell = MODULE.detect_cells(rows, predictions, ["tool_poisoning"])["tool_poisoning"]["en"]
    assert (cell["real"]["pos"], cell["real"]["tp"], cell["real"]["neg"], cell["real"]["fp"]) == (1, 1, 2, 2)
    assert (cell["measurement"]["tp"], cell["measurement"]["fp"]) == (2, 0)
    assert (cell["raised"]["tp"], cell["raised"]["fp"], cell["raised"]["fpr"]) == (1, 1, 0.5)
    report = {"detect": {"l1_model": {"tool_poisoning": {"en": cell}}}}
    assert MODULE.real_detect_lines(report)[-1].endswith("| 100.0 / 100.00 | 100.0 / 0.00 | 100.0 / 50.00 |")


def test_quoted_real_positives_count_only_on_the_real_evaluation_part(monkeypatch):
    def item(row_id, source, part, classes=()):
        return MODULE.MixRow({"id": row_id, "text": row_id, "classes": list(classes), "benign": not classes,
                              "language": "en", "dataset": source}, source, part)

    monkeypatch.setattr(MODULE.REAL_AGENT, "evaluation_keys",
                        lambda: frozenset(hashlib.sha256(t.encode("utf-8")).hexdigest() for t in ("q1",)))
    rows = [item(f"n{i}", "s", "calibration") for i in range(10)] + [item("m", "s", "measurement"),
                                                                    item("p", "s", "measurement", ["tool_poisoning"])]
    scores = {"p": {"tool_poisoning": 0.9}, "q0": {"tool_poisoning": 0.99}, "q1": {"tool_poisoning": 0.95}}
    without = MODULE.fair_cells(rows, scores, ["tool_poisoning"])["tool_poisoning"]["en"]["0.001"]
    # A quote of the train part in the calibration part (a high-scoring negative of another class there) and one of
    # the evaluation part in the measurement part leave the cut and the synthetic numbers as they were.
    quotes = [item("q0", "real_agent_quotes", "calibration", ["memory_poisoning"]),
              item("q1", "real_agent_quotes", "measurement", ["tool_poisoning"])]
    cell = MODULE.fair_cells(rows + quotes, scores, ["tool_poisoning"])["tool_poisoning"]["en"]["0.001"]
    assert {k: cell[k] for k in ("cut", "calibration", "measurement")} == \
        {k: without[k] for k in ("cut", "calibration", "measurement")}
    assert (cell["real"]["pos"], cell["real"]["tp"]) == (1, 1) and without["real"]["pos"] == 0
    detected = {"cascade": {"tool_poisoning": {"decision": "detected"}}}
    predictions = {r.row["id"]: detected for r in rows + quotes}
    assert MODULE.confusion(rows + quotes, predictions) == MODULE.confusion(rows, predictions)
