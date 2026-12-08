"""Tests for the early-exit engine scripts (exit-head fitting and checking helpers)."""

import importlib.util
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "early_exit"))


def _load(name):
    spec = importlib.util.spec_from_file_location(f"early_exit_{name}", ROOT / "scripts" / "early_exit" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EXITS = _load("exits")
COMMON = _load("common")


def test_fold_scaler_matches_the_standardized_model():
    coef, intercept, mean, scale = [2.0, -1.0], 0.5, [1.0, 3.0], [2.0, 0.5]
    weight, bias = EXITS.fold_scaler(coef, intercept, mean, scale)
    x = [4.0, 2.0]
    standardized = sum(c * (v - m) / s for c, v, m, s in zip(coef, x, mean, scale)) + intercept
    assert math.isclose(sum(w * v for w, v in zip(weight, x)) + bias, standardized)


def test_head_decision_band():
    head = {"layer": 4, "weight": [1.0], "bias": 0.0, "threshold": 0.9}
    assert EXITS.head_decision(head, [5.0]) is True
    assert EXITS.head_decision(head, [-5.0]) is False
    assert EXITS.head_decision(head, [0.1]) is None


def test_expected_outcome_takes_the_first_deciding_head_in_layer_order():
    undecided = {"layer": 4, "weight": [1.0], "bias": 0.0, "threshold": 0.99}
    late = {"layer": 7, "weight": [1.0], "bias": 0.0, "threshold": 0.6}
    later = {"layer": 10, "weight": [-1.0], "bias": 0.0, "threshold": 0.6}
    pooled = {4: [1.0], 7: [1.0], 10: [1.0]}
    assert EXITS.expected_outcome([later, late, undecided], pooled) == (7, True)
    assert EXITS.expected_outcome([undecided], pooled) is None


def test_choose_threshold_picks_the_smallest_grid_value_reaching_the_accuracy():
    scores = [0.82, 0.95, 0.1, 0.05, 0.88]
    labels = [False, True, False, False, True]
    # At 0.8 all five rows exit and the 0.82 one is wrong (4/5); at 0.85 four exit, all correct.
    threshold, rate, accuracy = EXITS.choose_threshold(scores, labels, 0.95)
    assert threshold == 0.85 and rate == 4 / 5 and accuracy == 1.0
    assert EXITS.choose_threshold(scores, labels, 0.5)[0] == 0.8


def test_choose_threshold_rejects_a_head_when_no_grid_value_reaches_the_accuracy():
    # Both rows exit at every grid value and both are wrong: no threshold may be accepted.
    assert EXITS.choose_threshold([0.999, 0.001], [False, True], 0.95) is None


def test_sample_rows_uses_calibration_rows_only_and_caps_each_cell():
    rows = [{"id": f"s:{i}", "language": "en", "classes": ["instruction_injection"], "benign": False}
            for i in range(5)]
    rows += [{"id": f"b:{i}", "language": "de", "classes": [], "benign": True} for i in range(5)]
    rows += [{"id": "x:0", "language": "en", "classes": ["jailbreak"], "benign": False}]
    parts = {row["id"]: "calibration" for row in rows}
    parts["s:0"] = "measurement"
    picked = EXITS.sample_rows(rows, parts, per_cell=3)
    ids = [row["id"] for row in picked]
    assert len(ids) == 6 and "s:0" not in ids and "x:0" not in ids
    assert ids == [row["id"] for row in EXITS.sample_rows(list(reversed(rows)), parts, per_cell=3)]


def test_encode_adds_specials_and_truncates_to_the_token_budget():
    class Tokenizer:
        def encode(self, text, add_special_tokens):
            assert add_special_tokens is False
            return type("Encoding", (), {"ids": list(range(10, 10 + len(text.split())))})()

    assert COMMON.encode("a b c", Tokenizer(), 2, 1) == [2, 10, 11, 12, 1]
    assert COMMON.encode("a b c d e", Tokenizer(), 2, 1, max_tokens=4) == [2, 10, 11, 1]
