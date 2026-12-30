from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("_ark_generate_docs_assets", ROOT / "scripts" / "generate_docs.py")
GENERATE_DOCS = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = GENERATE_DOCS
SPEC.loader.exec_module(GENERATE_DOCS)


def _levels(assets, category):
    return {asset.level for asset in assets if asset.category == category}


def test_wolf_and_every_dedicated_l3_bundle_are_assets():
    assets = GENERATE_DOCS.parse_assets()
    wolf = [asset for asset in assets if asset.destination_path.startswith("wolf/")]
    assert {asset.source_path for asset in wolf} == {
        "onnx/int8_int4_embeddings/model.onnx",
        "config.json",
        "tokenizer.json",
        "tokenizer_config.json",
        "POOLING.json",
    }
    assert {(asset.category, asset.level) for asset in wolf} == {("Injection", "L3")}
    for category in ("SensitiveDocument", "Routing", "UnsafeAction"):
        assert "L3" in _levels(assets, category), category


def test_ntdb_package_files_are_the_runtime_files_of_the_manifest():
    manifest = {
        "tokenizer_dir": "tokenizer/",
        "minilm": {"embedding_matrix_file": "embedding_matrix.f16"},
        "joint_v3": {
            "neural_stack": {"onnx": "./neural/stack.onnx", "checkpoint": "neural/stack.pt"},
            "heads": [{"frozen_lightgbm": "heads/a/lightgbm_model.txt"}],
            "promoter": {
                "models": {
                    "gate": {
                        "joblib": "models/gate.joblib",
                        "lightgbm_model": "models/gate.txt",
                        "metadata": "models/gate.metadata.json",
                    }
                }
            },
        },
    }
    assert GENERATE_DOCS.ntdb_package_files(manifest) == [
        "heads/a/lightgbm_model.txt",
        "minilm/embedding_matrix.f16",
        "models/gate.metadata.json",
        "models/gate.txt",
        "neural/stack.onnx",
        "tokenizer/tokenizer.json",
    ]


def test_the_committed_snapshot_sizes_every_l2_package_and_wolf():
    snapshot = GENERATE_DOCS.load_snapshot()
    assets = GENERATE_DOCS.parse_assets() + GENERATE_DOCS.ntdb_package_assets(snapshot)
    unsized = [asset for asset in assets if GENERATE_DOCS.asset_size(asset, snapshot) is None]
    assert not unsized
    for category in ("Injection", "SensitiveDocument", "Routing", "UnsafeAction"):
        package = [asset for asset in assets if asset.category == category and asset.level == "L2"]
        assert len(package) > 1, category
    assert not any(asset.destination_path.startswith("injection/l2_ntdb/injection_lion") for asset in assets)


def test_bundles_count_only_the_default_precision_graph():
    assets = GENERATE_DOCS.parse_assets()
    fp16 = [asset for asset in assets if asset.source_path.endswith("model_fp16.onnx")]
    assert not fp16
    graphs = {
        asset.category: asset.source_path
        for asset in assets
        if asset.level == "L3"
        and asset.source_path.endswith(".onnx")
        and asset.category not in {"Injection", "DynamicPii"}
    }
    # mGLiNERx has only FP16 graphs: the shared one and both graphs of each of its ten experts.
    mglinerx = [asset.source_path for asset in assets
                if asset.category == "DynamicPii" and asset.source_path.endswith(".onnx")]
    assert mglinerx[0] == "onnx/fp16/model.onnx"
    assert len(mglinerx) == 21
    assert graphs == {
        "SensitiveDocument": "onnx/int8_int4_embeddings/model.onnx",
        "Routing": "onnx/int8_int4_embeddings/model.onnx",
        "UnsafeAction": "onnx/int8_int4_embeddings/model.onnx",
    }
