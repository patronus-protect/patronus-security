from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "l1_threat" / "loso.py"
SPEC = importlib.util.spec_from_file_location("l1_threat_loso", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

CLS = "jailbreak"


def row(dataset: str, number: int, *, positive: bool, language: str = "en") -> dict:
    return {"id": f"{dataset}:{number}", "dataset": dataset, "language": language,
            "classes": [CLS] if positive else [], "benign": not positive}


def test_held_out_cut_ignores_the_source():
    # The source's own negatives score high; with them in calibration the cut rises above every positive.
    source = [(row("a", i, positive=True), True, 5.0) for i in range(10)]
    source += [(row("a", 10 + i, positive=False), False, 9.0) for i in range(5)]
    other = [(row("b", i, positive=False), False, 1.0) for i in range(2000)]
    result = MODULE.held_out(other + source[10:], [], source, "a")["0.1"]["held_out"]["en"]
    assert result["tpr"] == 1.0
    assert result["fpr"] == 1.0  # the source's negatives are read at the cut, never set it


def test_seen_number_reads_the_measurement_rows_of_the_source_only():
    calibration = [(row("b", i, positive=False), False, 1.0) for i in range(2000)]
    measurement = [(row("a", 0, positive=True), True, 5.0), (row("c", 0, positive=True), True, 0.0)]
    seen = MODULE.held_out(calibration, measurement, [], "a")["0.1"]["seen"]["en"]
    assert seen["positives"] == 1 and seen["tpr"] == 1.0


def test_rates_use_the_cut_of_the_row_language():
    rows = [(row("a", 0, positive=True, language="de"), True, 2.0),
            (row("a", 1, positive=True, language="en"), True, 2.0)]
    result = MODULE.rates(rows, {"all": 1.0, "de": 1.0, "en": 3.0})
    assert result["de"]["tpr"] == 1.0 and result["en"]["tpr"] == 0.0 and result["all"]["tpr"] == 0.5


def test_positive_sources_need_the_minimum():
    rows = [row("a", i, positive=True) for i in range(3)] + [row("b", 0, positive=True)]
    assert MODULE.positive_sources(rows, CLS, 2) == ["a"]


def test_markdown_marks_a_missing_model_run():
    cell = {"positives": 1, "tpr": 1.0, "negatives": 1, "fpr": 0.0}
    report = {"classes": {CLS: {"rules": {"a": {"0.1": {"seen": {"en": cell}, "held_out": {"en": cell}}}}}}}
    assert "| jailbreak | a | en | 100.0 | 100.0 | 0.0 | n/r | n/r | n/r |" in MODULE.markdown(report)
