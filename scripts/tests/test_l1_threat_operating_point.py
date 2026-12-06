from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path

import numpy as np

SCRIPT = Path(__file__).resolve().parents[1] / "l1_threat" / "operating_point.py"
SPEC = importlib.util.spec_from_file_location("l1_threat_operating_point", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def cell(logits, probabilities, positives, strict=False):
    return MODULE.Cell(np.array(logits, dtype=float), np.array(probabilities, dtype=float),
                       np.array(positives, dtype=bool), strict)


def test_a_row_is_detected_above_the_detect_cut_or_in_the_band_with_an_unsafe_l3_answer():
    c = cell([5.0, 2.0, 2.0, -1.0, math.inf, -math.inf], [0.0, 0.9, 0.1, 0.9, 0.0, 0.9], [True] * 6)
    hit = MODULE.detected(c, MODULE.Cut(detect=3.0, clear=0.0, threshold=0.5))
    assert hit.tolist() == [True, True, False, False, True, False]


def test_wolf_detects_strictly_above_its_threshold_tiger_guard_at_it():
    cut = MODULE.Cut(detect=3.0, clear=0.0, threshold=0.5)
    assert MODULE.detected(cell([1.0], [0.5], [True], strict=True), cut).tolist() == [False]
    assert MODULE.detected(cell([1.0], [0.5], [True], strict=False), cut).tolist() == [True]


def test_best_cut_holds_the_fpr_budget_and_takes_the_most_true_positives():
    # 100 negatives with logits 0..99; L3 calls the top band's negatives safe, every positive unsafe.
    negatives = list(range(100))
    positives = [50.5, 60.5, 70.5, 98.5]
    c = cell(negatives + positives, [0.0] * 100 + [0.9] * 4, [False] * 100 + [True] * 4)
    cut, tp, fp, _ = MODULE.best_cut(c, threshold=0.5, max_fpr=0.01)
    assert tp == 4 and fp <= 1
    assert MODULE.rates(c, cut)["fpr"] <= 0.01
    # Without L3 (nothing unsafe) only the detect cut is left: one negative may pass, so only 98.5 is caught.
    c_no_l3 = cell(negatives + positives, [0.0] * 104, [False] * 100 + [True] * 4)
    _, tp, fp, _ = MODULE.best_cut(c_no_l3, threshold=0.5, max_fpr=0.01)
    assert (tp, fp) == (1, 1)


def test_best_cut_is_none_when_the_heuristic_alone_exceeds_the_budget():
    c = cell([math.inf, math.inf] + [0.0] * 98 + [1.0], [0.0] * 101, [False] * 100 + [True])
    assert MODULE.best_cut(c, threshold=0.5, max_fpr=0.01) is None


def test_search_picks_one_threshold_per_model_that_holds_every_cell():
    negatives = [float(i) for i in range(200)]
    wolf = cell(negatives + [150.5], [0.6] * 200 + [0.95], [False] * 200 + [True], strict=True)
    tiger = cell(negatives + [120.5], [0.3] * 200 + [0.7], [False] * 200 + [True])
    calibration = {("instruction_injection", "en"): wolf, ("toxic_language", "en"): tiger,
                   ("harmful_content", "en"): tiger}
    chosen = MODULE.search(calibration, {"wolf": 0.5, "tiger_guard": 0.5}, max_fpr=0.01)
    assert chosen["thresholds"]["wolf"] >= 0.6
    assert 0.3 <= chosen["thresholds"]["tiger_guard"] < 0.7
    for key, c in calibration.items():
        r = MODULE.rates(c, chosen["cuts"][key])
        assert r["tpr"] == 1.0 and r["fpr"] <= 0.01, key


def test_logit_config_leaves_no_escalation_band_and_no_l3():
    module = {"l1_model": {"builtin": "x", "detect_threshold": 3.0, "clear_threshold": 1.0}}
    modules = {name: json.loads(json.dumps(module))
               for name in ("injection", "toxic_language", "harmful_content", "jailbreak")}
    config = {"scanner": {"wolf": {"model": "edge"}, "tiger_guard": {}, "cascade": {"modules": modules}}}
    out = MODULE.logit_config(config)
    assert "wolf" not in out["scanner"] and "tiger_guard" not in out["scanner"]
    for category in ("injection", "toxic_language", "harmful_content"):
        model = out["scanner"]["cascade"]["modules"][category]["l1_model"]
        assert model["detect_threshold"] == model["clear_threshold"]
        assert all(c["detect_threshold"] == c["clear_threshold"] for c in model["languages"].values())
    assert out["scanner"]["cascade"]["modules"]["jailbreak"] == module
    assert config["scanner"]["wolf"] == {"model": "edge"}


def test_apply_writes_language_cuts_and_l3_thresholds():
    config = {"scanner": {"wolf": {"model": "edge"}, "cascade": {"modules": {
        "injection": {"l1_model": {"builtin": "instruction_injection"}},
        "toxic_language": {"l1_model": {"builtin": "toxic_language"}}}}}}
    chosen = {"thresholds": {"wolf": 0.7, "tiger_guard": 0.4},
              "cuts": {("instruction_injection", "en"): MODULE.Cut(4.0, 1.0, 0.7),
                       ("toxic_language", "de"): MODULE.Cut(2.0, -1.0, 0.4)}}
    out = MODULE.apply(config, chosen, {"max_fpr": 0.01})
    assert out["scanner"]["wolf"] == {"model": "edge", "threshold": 0.7}
    assert out["scanner"]["tiger_guard"] == {"threshold": 0.4}
    assert MODULE.cut_of(out, "instruction_injection", "en") == MODULE.Cut(4.0, 1.0, 0.7)
    assert MODULE.cut_of(out, "toxic_language", "de") == MODULE.Cut(2.0, -1.0, 0.4)
    assert out["operating_point"] == {"max_fpr": 0.01}


def test_the_score_cache_resumes_shortest_rows_first_and_skips_a_cut_off_line(tmp_path):
    (tmp_path / "run0000-0.jsonl").write_text(json.dumps({"id": "a", "wolf": 0.1}) + "\n" + '{"id": "b", "wo',
                                              encoding="utf-8")
    scores = MODULE.read_scores(tmp_path)
    assert list(scores) == ["a"]
    rows = [{"id": "a", "text": "x"}, {"id": "b", "text": "long text"}, {"id": "c", "text": "mid"},
            {"id": "d", "text": "y"}]
    shards = MODULE.pending(rows, scores, jobs=2)
    assert [[r["id"] for r in shard] for shard in shards] == [["d", "b"], ["c"]]
