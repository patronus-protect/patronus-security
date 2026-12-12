import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

onnx = pytest.importorskip("onnx")

ROOT = Path(__file__).resolve().parents[2]


def load(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tiny_encoder = load("scripts/l3_early_exit/tiny_encoder.py", "tiny_encoder_for_package")
tiny_package = load("scripts/ntdb_layered/tiny_package.py", "tiny_package")


@pytest.mark.parametrize("name, shape", [("l3_early_exit", {}), ("l3_early_exit_wide", tiny_encoder.WIDE),
                                         ("l3_early_exit_wolf", tiny_encoder.WOLF)])
def test_checked_in_packages_match_the_builder(tmp_path, name, shape):
    encoder = tmp_path / name
    tiny_encoder.write(encoder, **shape)
    built = tiny_package.write(encoder, **shape)
    fixture = ROOT / "rust" / "tests" / "fixtures" / name / "package"
    assert (fixture / "manifest.json").read_text() == (built / "manifest.json").read_text()
    for path in sorted(built.rglob("*.onnx")):
        relative = path.relative_to(built)
        assert (fixture / relative).read_bytes() == path.read_bytes(), relative


def test_package_exits_follow_the_encoder(tmp_path):
    tiny_encoder.write(tmp_path, **tiny_encoder.WIDE)
    manifest = json.loads((tiny_package.write(tmp_path, **tiny_encoder.WIDE) / "manifest.json").read_text())
    assert [exit["layer"] for exit in manifest["exits"]] == [0, 3, 5, 7]
    assert manifest["l3_model"]["layers"] == 9
    assert manifest["l3_model"]["sha256"] == hashlib.sha256((tmp_path / "model.onnx").read_bytes()).hexdigest()
    assert manifest["exits"][1]["thresholds"]["exit_at_5"] == tiny_package.CONTINUE
    assert manifest["exits"][2]["thresholds"]["exit_at_5"] == tiny_package.EXIT
