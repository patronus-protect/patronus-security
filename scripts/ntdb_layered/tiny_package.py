#!/usr/bin/env python3
"""Build a small layered-exit package (`layered_exit_v2`) for a tiny test encoder, for the engine tests.

    python scripts/ntdb_layered/tiny_package.py ENCODER_DIR [--layers 6 --hidden 8 --exit-layers 2,4]

`ENCODER_DIR` holds a tiny encoder from `scripts/l3_early_exit/tiny_encoder.py` (`model.onnx`) of that shape.
Writes `ENCODER_DIR/package/`: per exit (layer 0 and every exit layer) one random exit graph, a probe (not at
layer 0) and a promoter, and a manifest that names the encoder by id and layer count. Like the released exit graphs
(exported from PyTorch at opset 17), the exit graph reduces with `ReduceMax` and its `axes` attribute and gives its
`hidden` from an `If`, so the engine graph on Triton inlines both forms. The promoter reads the
mean of its features, so it takes any feature width. The operating points force the route through the engine:
`continue` lets every chunk go on (no exit), `exit_at_<layer>` makes every chunk leave at that exit.
"""
from __future__ import annotations

import json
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


def exit_graph(rng, width: int) -> onnx.ModelProto:
    """`token_states` [rows, positions, width] and `attention_mask` [rows, positions] to `z` [rows] (the larger of
    two scores of the masked mean), `hidden` [rows, HEAD_HIDDEN] and `bag` [rows, 7]."""
    weights = {"w1": (rng.standard_normal((width, HEAD_HIDDEN)) * 0.5).astype(np.float32),
               "w2": (rng.standard_normal((HEAD_HIDDEN, 2)) * 0.5).astype(np.float32),
               "w_bag": (rng.standard_normal((HEAD_HIDDEN, 7)) * 0.5).astype(np.float32),
               "axis_positions": np.array([1], np.int64), "axis_last": np.array([2], np.int64),
               "one": np.array(1.0, np.float32), "zero": np.array(0, np.int64)}
    nodes = [helper.make_node("Cast", ["attention_mask"], ["mask"], to=TensorProto.FLOAT),
             helper.make_node("Unsqueeze", ["mask", "axis_last"], ["mask3"]),
             helper.make_node("Mul", ["token_states", "mask3"], ["masked"]),
             helper.make_node("ReduceSum", ["masked", "axis_positions"], ["sum"], keepdims=0),
             helper.make_node("ReduceSum", ["mask3", "axis_positions"], ["count"], keepdims=0),
             helper.make_node("Max", ["count", "one"], ["divisor"]),
             helper.make_node("Div", ["sum", "divisor"], ["mean"]),
             helper.make_node("MatMul", ["mean", "w1"], ["pre"]),
             helper.make_node("Tanh", ["pre"], ["deciding"]),
             helper.make_node("MatMul", ["deciding", "w2"], ["scores"]),
             helper.make_node("ReduceMax", ["scores"], ["z"], axes=[1], keepdims=0),
             helper.make_node("Size", ["z"], ["rows"]),
             helper.make_node("Greater", ["rows", "zero"], ["any"]),
             helper.make_node("If", ["any"], ["hidden"],
                              then_branch=helper.make_graph(
                                  [helper.make_node("Identity", ["deciding"], ["kept"])], "rows", [],
                                  [helper.make_tensor_value_info("kept", TensorProto.FLOAT, None)]),
                              else_branch=helper.make_graph(
                                  [helper.make_node("Neg", ["deciding"], ["none"])], "no_rows", [],
                                  [helper.make_tensor_value_info("none", TensorProto.FLOAT, None)])),
             helper.make_node("MatMul", ["hidden", "w_bag"], ["bag"])]
    return model(nodes, [helper.make_tensor_value_info("token_states", TensorProto.FLOAT, ["rows", "positions", width]),
                         helper.make_tensor_value_info("attention_mask", TensorProto.INT64, ["rows", "positions"])],
                 [helper.make_tensor_value_info("z", TensorProto.FLOAT, ["rows"]),
                  helper.make_tensor_value_info("hidden", TensorProto.FLOAT, ["rows", HEAD_HIDDEN]),
                  helper.make_tensor_value_info("bag", TensorProto.FLOAT, ["rows", 7])], weights, "exit")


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


def write(encoder_dir: Path, layers: int = 6, hidden: int = 8, exit_layers: list[int] = (2, 4), **_encoder) -> Path:
    width, exits = hidden, [0, *exit_layers]
    out = encoder_dir / "package"
    rng = np.random.default_rng(7)
    points = {"continue": {layer: CONTINUE for layer in exits},
              **{f"exit_at_{target}": {layer: CONTINUE if layer < target else EXIT for layer in exits}
                 for target in exits}}
    manifest_exits = []
    for index, layer in enumerate(exits):
        folder = out / f"exit_{layer:02d}"
        folder.mkdir(parents=True, exist_ok=True)
        onnx.save_model(exit_graph(rng, width), str(folder / "exit.onnx"))
        entry = {"layer": layer, "exit": f"{folder.name}/exit.onnx"}
        if index:
            onnx.save_model(probe(rng, width), str(folder / "probe.onnx"))
            entry["probe"] = f"{folder.name}/probe.onnx"
        onnx.save_model(promoter(rng), str(folder / "promoter.onnx"))
        entry["promoter"] = f"{folder.name}/promoter.onnx"
        entry["thresholds"] = {point: thresholds[layer] for point, thresholds in points.items()}
        manifest_exits.append(entry)
    manifest = {
        "format": "ntdb_model_package", "version": 7, "runtime_contract": "layered_exit_v2",
        "name": f"tiny-layered-{encoder_dir.name}",
        "task": {"type": "binary", "labels": LABELS, "no_risk_class": LABELS[0]},
        "l3_model": {"id": encoder_dir.name, "layers": layers},
        "exit_graph": {"block": 64, "inputs": ["token_states", "attention_mask"], "outputs": ["z", "hidden", "bag"],
                       "promoter_hidden": "hidden, for every label",
                       "promoter_logits": {LABELS[0]: "[0, -z]", LABELS[1]: "[0, z]"},
                       "promoter_state": "masked mean of the token states"},
        "exits": manifest_exits,
        "document": {"thresholds": {point: 0.5 for point in points}},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("encoder_dir", type=Path)
    parser.add_argument("--layers", type=int, default=6)
    parser.add_argument("--hidden", type=int, default=8)
    parser.add_argument("--exit-layers", default="2,4")
    args = parser.parse_args()
    write(args.encoder_dir, args.layers, args.hidden, [int(layer) for layer in args.exit_layers.split(",")])
