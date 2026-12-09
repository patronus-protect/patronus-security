from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "l1_threat"))

import long_text  # noqa: E402


def test_embed_places_the_attack_as_its_own_paragraph():
    filler = ["aa", "bb", "cc", "dd"]
    for position, expected in [("start", 0), ("middle", 8), ("end", 16)]:
        text, offset = long_text.embed(filler, "XX", position)
        assert text[offset:offset + 2] == "XX"
        assert text.count("XX") == 1 and len(text.split("\n\n")) == 5
        assert offset == expected


def test_fill_wraps_and_reaches_the_size():
    parts, cursor = long_text.fill(["abc", "de"], 1, 12)
    assert parts == ["de", "abc", "de"]
    assert cursor == 4


def test_summary_rates_and_quantiles():
    runs = [(True, False, 1.0), (False, True, 3.0), (True, True, 2.0), (False, False, 10.0)]
    assert long_text.summary(runs) == {"n": 4, "flagged": 50.0, "l3": 50.0, "p50_ms": 3.0, "p95_ms": 10.0}


def test_scanner_config_matches_the_integrations():
    config = long_text.scanner_config("security", True, "/m", {"l1_window_tokens": 256})
    assert config["cascade"]["modules"]["injection"] == {"l1_model": {"builtin": "instruction_injection"}}
    assert config["cascade"]["long_text"] == {"l1_window_tokens": 256}
    assert config["wolf"] == {"model": "edge"} and config["max_level"] == "l3"
    moderation = long_text.scanner_config("moderation", False, "/m", None)
    assert "long_text" not in moderation["cascade"] and "tiger_guard" not in moderation
