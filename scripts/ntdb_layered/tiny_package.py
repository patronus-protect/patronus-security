#!/usr/bin/env python3
"""Build a small layered-exit package (`layered_exit_v1`) for a tiny test encoder, for the engine tests.

    python scripts/ntdb_layered/tiny_package.py ENCODER_DIR

`ENCODER_DIR` holds a tiny encoder from `scripts/l3_early_exit/tiny_encoder.py` (`model.onnx`, `segments/`).
Writes `ENCODER_DIR/package/`: per exit (layer 0 and every exit layer of the encoder) one random head per label,
a probe (not at layer 0) and a promoter, and a manifest that names the encoder's segments. The promoter reads the
mean of its features, so it takes any feature width. The operating points force the route through the engine:
`continue` lets every chunk go on (no exit), `exit_at_<layer>` makes every chunk leave at that exit.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

LABELS = ["benign", "attack"]
HEAD_HIDDEN = 4
OPSET = 17
IR_VERSION = 8
# Promoter scores lie in (-0.5, 1): these thresholds always continue or always exit.
CONTINUE, EXIT = -10.0, 10.0


def model(nodes, inputs, outputs, weights, name: str) -> onnx.ModelProto:
    graph = helper.make_graph(nodes, name, inputs, outputs, [numpy_helper.from_array(w, n) for n, w in weights.items()])
    built = helper.make_model(graph, opset_imports=[helper.make_opsetid("", OPSET)], producer_name="ark-tiny-package")
    built.ir_version = IR_VERSION
    onnx.checker.check_model(built)
    return built


def head(rng, width: int) -> onnx.ModelProto:
    """`raw` [rows, width] to `hidden` [rows, HEAD_HIDDEN] and `logits` [rows, 2] (rest, label)."""
    weights = {"w1": (rng.standard_normal((width, HEAD_HIDDEN)) * 0.5).astype(np.float32),
               "w2": (rng.standard_normal((HEAD_HIDDEN, 2)) * 0.5).astype(np.float32)}
    nodes = [helper.make_node("MatMul", ["raw", "w1"], ["pre"]),
             helper.make_node("Tanh", ["pre"], ["hidden"]),
             helper.make_node("MatMul", ["hidden", "w2"], ["logits"])]
    return model(nodes, [helper.make_tensor_value_info("raw", TensorProto.FLOAT, ["rows", width])],
                 [helper.make_tensor_value_info("hidden", TensorProto.FLOAT, ["rows", HEAD_HIDDEN]),
                  helper.make_tensor_value_info("logits", TensorProto.FLOAT, ["rows", 2])], weights, "head")


def probe(rng, width: int) -> onnx.ModelProto:
    """`raw` [rows, width] to class `probabilities` [rows, labels]."""
    weights = {"w": (rng.standard_normal((width, len(LABELS))) * 0.5).astype(np.float32)}
    nodes = [helper.make_node("MatMul", ["raw", "w"], ["scores"]),
             helper.make_node("Softmax", ["scores"], ["probabilities"], axis=-1)]
    return model(nodes, [helper.make_tensor_value_info("raw", TensorProto.FLOAT, ["rows", width])],
                 [helper.make_tensor_value_info("probabilities", TensorProto.FLOAT, ["rows", len(LABELS)])],
                 weights, "probe")


def promoter(rng) -> onnx.ModelProto:
    """`features` [rows, any width] to `logits` [rows, 2] (benefit, harm), from the mean feature."""
    weights = {"w": rng.standard_normal((1, 2)).astype(np.float32)}
    nodes = [helper.make_node("ReduceMean", ["features"], ["mean"], axes=[1], keepdims=1),
             helper.make_node("MatMul", ["mean", "w"], ["logits"])]
    return model(nodes, [helper.make_tensor_value_info("features", TensorProto.FLOAT, ["rows", "width"])],
                 [helper.make_tensor_value_info("logits", TensorProto.FLOAT, ["rows", 2])], weights, "promoter")


def write(encoder_dir: Path) -> Path:
    description = json.loads((encoder_dir / "segments" / "segments.json").read_text(encoding="utf-8"))
    width, exits = description["hidden_size"], [0, *description["exit_layers"]]
    out = encoder_dir / "package"
    rng = np.random.default_rng(7)
    points = {"continue": {layer: CONTINUE for layer in exits},
              **{f"exit_at_{target}": {layer: CONTINUE if layer < target else EXIT for layer in exits}
                 for target in exits}}
    manifest_exits = []
    for index, layer in enumerate(exits):
        folder = out / f"exit_{layer:02d}"
        folder.mkdir(parents=True, exist_ok=True)
        entry = {"layer": layer, "heads": []}
        for label in LABELS:
            onnx.save_model(head(rng, width), str(folder / f"head_{label}.onnx"))
            entry["heads"].append(f"{folder.name}/head_{label}.onnx")
        if index:
            onnx.save_model(probe(rng, width), str(folder / "probe.onnx"))
            entry["probe"] = f"{folder.name}/probe.onnx"
        onnx.save_model(promoter(rng), str(folder / "promoter.onnx"))
        entry["promoter"] = f"{folder.name}/promoter.onnx"
        entry["thresholds"] = {point: thresholds[layer] for point, thresholds in points.items()}
        manifest_exits.append(entry)
    files = ["segments.json", *(spec["file"] for spec in description["segments"]), description["embedding_mean"]]
    manifest = {
        "format": "ntdb_model_package", "version": 5, "runtime_contract": "layered_exit_v1",
        "name": f"tiny-layered-{encoder_dir.name}",
        "task": {"type": "binary", "labels": LABELS, "no_risk_class": LABELS[0]},
        "l3_model": {"id": encoder_dir.name, "layers": description["layer_count"],
                     "segments": [f"../segments/{name}" for name in files]},
        "exits": manifest_exits,
        "document": {"thresholds": {point: 0.5 for point in points}},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out


if __name__ == "__main__":
    write(Path(sys.argv[1]))
