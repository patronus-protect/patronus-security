"""The scanner settings every Patronus filter carries: the `scanner_config` and `timeout_ms` valves."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FILES = ["privacy/patronus_privacy.py", "security/patronus_security.py",
         "moderation/patronus_moderation.py"]
START, END = "# --- Scanner settings", "# --- End of the scanner settings. ---"


@pytest.fixture(params=FILES)
def module(request):
    spec = importlib.util.spec_from_file_location(Path(request.param).stem, ROOT / request.param)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Recorder:
    def __init__(self):
        self.controls = []

    def scan(self, text, control=None):
        self.controls.append(control)
        return {"native": []}


def test_every_filter_carries_the_same_settings_block():
    blocks = {f: (ROOT / f).read_text().split(START, 1)[1].split(END, 1)[0] for f in FILES}
    assert len(set(blocks.values())) == 1, "copy the block from one filter into the others"


def test_every_filter_has_both_valves_off_by_default(module):
    valves = module.Filter.Valves()
    assert valves.scanner_config == "" and valves.timeout_ms == 0


@pytest.mark.parametrize("text, expected", [
    ("", None),
    ("  \n", None),
    ('{"max_level": "l1", "wolf": {"threshold": 0.7}}', {"max_level": "l1", "wolf": {"threshold": 0.7}}),
    ('{"download_categories": null}', {"download_categories": None}),
])
def test_scanner_config_becomes_the_overrides(module, text, expected):
    assert module._overrides("Patronus X", text) == expected


@pytest.mark.parametrize("text, reason", [
    ("{max_level: l1}", "is not valid JSON"),
    ('{"max_level": "l1"', "is not valid JSON"),
    ("[]", "must be a JSON object"),
    ("0.7", "must be a JSON object"),
])
def test_an_invalid_scanner_config_names_the_filter_and_the_reason(module, text, reason):
    with pytest.raises(RuntimeError, match=f"^Patronus X: the scanner_config valve {reason}"):
        module._overrides("Patronus X", text)


def test_timeout_ms_sets_a_deadline_only_when_given(module):
    scanner = Recorder()
    module._scan("Patronus X", scanner, "text", 0)
    module._scan("Patronus X", scanner, "text", 500)
    assert scanner.controls[0] is None
    assert isinstance(scanner.controls[1], module.ScanControl)


def test_a_passed_deadline_names_the_filter_and_the_valve(module):
    class Late:
        def scan(self, text, control=None):
            raise TimeoutError("scan deadline exceeded")

    with pytest.raises(RuntimeError, match=r"^Patronus X did not finish .* timeout_ms \(5 ms\)"):
        module._scan("Patronus X", Late(), "text", 5)
