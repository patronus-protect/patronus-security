import os

import pytest

from patronus_ark_core import (
    asset_readiness, default_cache_root, model_paths, prepare_assets,
)


def test_default_cache_root_is_below_the_user_cache():
    root = default_cache_root()
    assert root is not None
    assert os.path.basename(root) == "patronus_ark"
    # A config without `cache_root` keeps its models there.
    assert model_paths()["cache_root"] == root


def test_model_paths_place_the_configured_models_below_the_cache_root(tmp_path):
    paths = model_paths({"cache_root": str(tmp_path), "shell": {}, "tool": {}})
    assert paths == {
        "cache_root": str(tmp_path),
        "shell": str(tmp_path / "shell_command/cat_shell_risk_commander/block.safetensors"),
        "tool": str(tmp_path / "tool_call/husky_tool_call_commander/block.safetensors"),
    }
    explicit = str(tmp_path / "cat.safetensors")
    assert model_paths({"shell": {"block_path": explicit}})["shell"] == explicit
    # Orca's block only while routing is on.
    assert "routing" not in model_paths({"cache_root": str(tmp_path), "routing": {"enabled": False}})
    assert model_paths({"cache_root": str(tmp_path), "routing": {"enabled": True}})["routing"] == str(
        tmp_path / "routing/orca_sonar_commander/block.safetensors")


def test_asset_readiness_checks_without_downloading(tmp_path):
    assert asset_readiness() == {"ready": True, "error": None}
    # `download: missing` does not make the check download.
    for download in ("never", "missing"):
        readiness = asset_readiness(
            {"cache_root": str(tmp_path), "download": download, "shell": {}}
        )
        assert readiness["ready"] is False
        assert "holds no Cat block" in readiness["error"]
    assert list(tmp_path.iterdir()) == []
    with pytest.raises(ValueError, match="download timeout"):
        asset_readiness({"download_timeout_ms": 0, "shell": {}})


def test_prepare_assets_verifies_without_building_a_scanner(tmp_path):
    prepare_assets()
    block = tmp_path / "cat.safetensors"
    with pytest.raises(RuntimeError, match="holds no Cat block"):
        prepare_assets({"shell": {"block_path": str(block)}})
    block.write_bytes(b"not the release")
    with pytest.raises(RuntimeError, match="is not the pinned block"):
        prepare_assets({"shell": {"block_path": str(block)}})
