from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "l1_threat" / "l3_categories.py"
SPEC = importlib.util.spec_from_file_location("l1_threat_l3_categories", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def stage(l1: str, decision: str, decided_by: str, l1_score: float, score: float) -> dict:
    return {"l1": l1, "l1_score": l1_score, "decision": decision, "decided_by": decided_by, "score": score}


def test_tiger_guard_answers_only_in_the_l3_systems():
    # L1 escalated the row; without L3 the cascade ends clear, with Tiger Guard it detects.
    without = {"id": "r", "scores": {"toxic_language": 0.4},
               "cascade": {"toxic_language": stage("escalate", "clear", "l1_model", 0.4, 1.0)}}
    with_l3 = {"id": "r", "scores": {"toxic_language": 0.4},
               "cascade": {"toxic_language": stage("escalate", "detected", "l3", 0.4, 0.93)}}
    scores = MODULE.system_scores(without, with_l3)
    assert scores["rules"] == {"toxic_language": 0.4}
    assert scores["cascade"] == {"toxic_language": 0.0}
    assert scores["cascade_tiger"] == {"toxic_language": 1.0}
    assert scores["cascade_tiger_score"] == {"toxic_language": 0.93}
    assert 0.73 < scores["l1_model"]["toxic_language"] < 0.74  # sigmoid of the L1 model's logit 1.0


def test_l3_share_counts_measurement_rows_per_class_and_language():
    def prediction(decided_by: str, l3_ms: float | None) -> dict:
        ms = {"scan": 1.0, "l1": 1.0} | ({} if l3_ms is None else {"l3": l3_ms})
        return {"cascade": {"toxic_language": stage("escalate", "clear", decided_by, 0.1, 0.1),
                            "harmful_content": stage("clear", "clear", "heuristic", 0.0, 0.0)}, "ms": ms}

    rows = [
        ({"language": "de"}, prediction("l3", 100.0), "measurement"),
        ({"language": "en"}, prediction("heuristic", None), "measurement"),
        ({"language": "en"}, prediction("l3", 50.0), "calibration"),
    ]
    share = MODULE.l3_share(iter(rows))  # a one-pass iterable serves every class
    assert share["toxic_language"]["all"] == {"rows": 2, "l3_rows": 1, "share": 0.5, "l3_ms_per_row": 50.0}
    assert share["toxic_language"]["de"]["share"] == 1.0
    assert share["toxic_language"]["en"]["share"] == 0.0
    assert share["harmful_content"]["all"]["l3_rows"] == 0


def test_markdown_renders_every_system_at_both_levels():
    part = {"pos": 10, "tp": 5, "neg": 1000, "fp": 1, "tpr": 0.5, "fpr": 0.001}
    cell = {f"{level:g}": {"measurement": part, "reachable": True, "level": f"{level:g}"}
            for level in MODULE.SCOREBOARD.FPRS}
    report = {"classes": ["toxic_language"], "references": ["wolf_threat"],
              "systems": {name: {"toxic_language": {"de": cell}} for name, _ in MODULE.SYSTEMS}
              | {"wolf_threat": {}},
              "l3": {"toxic_language": {"de": {"rows": 4, "l3_rows": 1, "share": 0.25, "l3_ms_per_row": 9.5}}}}
    text = "\n".join(MODULE.markdown(report))
    assert text.count("| toxic_language | de | 10 | 1000 |") == 2
    assert "cascade with Tiger Guard" in text and "wolf_threat" in text
    assert "n/r: class" in text
    assert "| toxic_language | de | 4 | 1 | 25.00 % | 9.5 |" in text
