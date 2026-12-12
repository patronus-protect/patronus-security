"""The tiny test encoders of the early-exit tests (scripts/l3_early_exit/tiny_encoder.py)."""
import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("onnx")

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(f"l3_early_exit_{name}", ROOT / "scripts" / "l3_early_exit" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tiny_encoder = load("tiny_encoder")


@pytest.mark.parametrize("name, shape", [("l3_early_exit", {}), ("l3_early_exit_wide", tiny_encoder.WIDE),
                                         ("l3_early_exit_wolf", tiny_encoder.WOLF)])
def test_checked_in_rust_fixtures_match_the_builder(tmp_path, name, shape):
    tiny_encoder.write(tmp_path, **shape)
    fixture = ROOT / "rust" / "tests" / "fixtures" / name
    assert (fixture / "model.onnx").read_bytes() == (tmp_path / "model.onnx").read_bytes()
