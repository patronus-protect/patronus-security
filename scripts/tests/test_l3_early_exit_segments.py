"""Tests for cutting an L3 encoder ONNX into early-exit segments (scripts/l3_early_exit)."""
import importlib.util
import json
import sys
from pathlib import Path

import numpy as np
import pytest

onnx = pytest.importorskip("onnx")
pytest.importorskip("onnxruntime")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "l3_early_exit"))


def load(name):
    spec = importlib.util.spec_from_file_location(f"l3_early_exit_{name}", ROOT / "scripts" / "l3_early_exit" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


segment_onnx = load("segment_onnx")
tiny_encoder = load("tiny_encoder")


@pytest.fixture()
def tiny(tmp_path):
    tiny_encoder.write(tmp_path)
    return tmp_path


def feeds():
    rng = np.random.default_rng(1)
    ids = rng.integers(1, tiny_encoder.VOCAB, size=(3, 7), dtype=np.int64)
    mask = np.ones_like(ids)
    mask[2, 4:] = 0
    ids[2, 4:] = 0
    return {"input_ids": ids, "attention_mask": mask}


def test_segments_follow_the_manifest_exit_layers(tiny):
    description = json.loads((tiny / "segments" / "segments.json").read_text())
    assert description["exit_layers"] == [2, 4]
    assert description["layer_count"] == 6
    assert description["hidden_size"] == 8
    assert [spec["end_layer"] for spec in description["segments"]] == [2, 4, 6]
    assert description["segments"][0]["hidden_input"] is None
    assert description["segments"][1]["hidden_input"] == "/model/layers.1/Add_1_output_0"
    assert description["segments"][-1]["output"] == "logits"


def test_later_segments_take_the_prefix_tensors_instead_of_recomputing_them(tiny):
    description = json.loads((tiny / "segments" / "segments.json").read_text())
    first, second, last = description["segments"]
    assert first["side_outputs"] == [
        {"name": "mask3", "batched": True},
        {"name": "mask_count", "batched": True},
        {"name": "pos_bias", "batched": False},
    ]
    assert second["side_inputs"] == ["mask3", "mask_count", "pos_bias"]
    assert second["graph_inputs"] == []
    model = onnx.load(str(tiny / "segments" / "segment_1.onnx"))
    assert not any(node.op_type in {"Range", "Shape", "Cast"} for node in model.graph.node)


def test_later_segments_do_not_carry_the_embedding_matrix(tiny):
    for name in ("segment_1.onnx", "segment_2.onnx"):
        model = onnx.load(str(tiny / "segments" / name))
        assert "tok_embeddings.weight" not in {tensor.name for tensor in model.graph.initializer}
        assert not any(node.op_type == "Gather" and "tok_embeddings" in node.name for node in model.graph.node)


def test_segmented_run_equals_the_monolithic_model(tiny):
    worst = segment_onnx.check(tiny / "model.onnx", tiny / "segments", feeds(), 1e-6)
    assert worst <= 1e-6


def test_exit_layers_come_from_the_manifest_and_are_validated():
    assert segment_onnx.exit_layers({"early_exit": {"exit_layers": [4, 7, 10, 13]}}, 22) == [4, 7, 10, 13]
    for bad in ({}, {"early_exit": {"exit_layers": []}}, {"early_exit": {"exit_layers": [7, 4]}},
                {"early_exit": {"exit_layers": [0, 4]}}, {"early_exit": {"exit_layers": [4, 22]}}):
        with pytest.raises(ValueError):
            segment_onnx.exit_layers(bad, 22)


@pytest.mark.parametrize("name, shape", [("l3_early_exit", {}), ("l3_early_exit_wide", tiny_encoder.WIDE),
                                         ("l3_early_exit_wolf", tiny_encoder.WOLF)])
def test_checked_in_rust_fixtures_match_the_builder(tmp_path, name, shape):
    tiny_encoder.write(tmp_path, **shape)
    fixture = ROOT / "rust" / "tests" / "fixtures" / name
    assert (fixture / "segments" / "segments.json").read_text() == (tmp_path / "segments" / "segments.json").read_text()
    for path in ("model.onnx", "segments/embedding_mean.onnx"):
        assert (fixture / path).read_bytes() == (tmp_path / path).read_bytes(), path


def test_the_wide_model_segments_at_its_own_exits(tmp_path):
    tiny_encoder.write(tmp_path, **tiny_encoder.WIDE)
    description = json.loads((tmp_path / "segments" / "segments.json").read_text())
    assert description["hidden_size"] == 12
    assert description["layer_count"] == 9
    assert [spec["end_layer"] for spec in description["segments"]] == [3, 5, 7, 9]
    assert segment_onnx.check(tmp_path / "model.onnx", tmp_path / "segments", feeds(), 1e-6) <= 1e-6


def test_embedding_mean_is_the_masked_mean_of_the_token_embeddings(tiny):
    from onnx import numpy_helper

    description = json.loads((tiny / "segments" / "segments.json").read_text())
    assert description["embedding_mean"] == "embedding_mean.onnx"
    ours = segment_onnx.embedding_mean(tiny / "segments", description, feeds())
    model = onnx.load(str(tiny / "model.onnx"))
    table = numpy_helper.to_array(next(t for t in model.graph.initializer if t.name == "tok_embeddings.weight"))
    ids = feeds()["input_ids"]
    np.testing.assert_allclose(ours[0], table[ids[0]].mean(axis=0), atol=1e-6)
    # Row 2 keeps its first four tokens.
    np.testing.assert_allclose(ours[2], table[ids[2, :4]].mean(axis=0), atol=1e-6)


def test_device_pool_graph_is_the_masked_mean(tiny):
    import onnxruntime as ort

    rng = np.random.default_rng(3)
    hidden = rng.standard_normal((3, 5, 8)).astype(np.float32)
    mask = np.array([[1, 1, 1, 1, 1], [1, 1, 0, 0, 0], [0, 0, 0, 0, 0]], dtype=np.int64)
    session = ort.InferenceSession(str(tiny / "segments" / "pool.onnx"), providers=["CPUExecutionProvider"])
    (pooled,) = session.run(["pooled"], {"hidden": hidden, "attention_mask": mask})
    np.testing.assert_allclose(pooled[0], hidden[0].mean(axis=0), atol=1e-6)
    np.testing.assert_allclose(pooled[1], hidden[1, :2].mean(axis=0), atol=1e-6)
    np.testing.assert_array_equal(pooled[2], np.zeros(8, np.float32))


def test_device_compact_graph_keeps_the_listed_rows_of_every_batched_tensor(tiny):
    import onnxruntime as ort

    description = json.loads((tiny / "segments" / "segments.json").read_text())
    device = description["device_graphs"]
    assert device["compacted"] == ["input_ids", "attention_mask", "mask3", "mask_count"]
    session = ort.InferenceSession(str(tiny / "segments" / device["compact"]), providers=["CPUExecutionProvider"])
    first = ort.InferenceSession(str(tiny / "segments" / "segment_0.onnx"), providers=["CPUExecutionProvider"])
    values = dict(zip([output.name for output in first.get_outputs()], first.run(None, feeds()), strict=True))
    inputs = {"hidden": values[description["segments"][0]["output"]], **feeds(),
              **{name: values[name] for name in device["compacted"][2:]}}
    keep = np.array([2, 0], dtype=np.int64)
    outputs = session.run([f"{name}.kept" for name in inputs], {"keep": keep, **inputs})
    for (name, value), kept in zip(inputs.items(), outputs, strict=True):
        np.testing.assert_array_equal(kept, value[keep], err_msg=name)
