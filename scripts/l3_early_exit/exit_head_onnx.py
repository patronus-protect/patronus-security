#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compile the NTDB L2 head of a package into one ONNX graph, so the early exits decide on the device.

The exit head of the early-exit encoder is the package's L2 head fed with a pooled hidden state: three LightGBM
heads over the 384-wide representation, the neural stack (`neural/joint_v3_neural_stack.onnx`) and the LightGBM
promoter gates over its promoter features. `exit_head.onnx` holds all of it in standard ONNX operators, which the
GPU execution providers run (the `ai.onnx.ml` tree operators are CPU-only in ONNX Runtime): each forest is a
`Gather` of the split features, one `LessOrEqual` against the thresholds and a batched `MatMul` against the
tree path matrices that picks the leaf (the GEMM form of a decision tree). Inputs are `pooled` [rows, 384] and
the scalar `threshold`; outputs are the promote score `score` [rows] and `decided` [rows] (`score < threshold`),
the only value the encoder copies back to the host.

    python3 scripts/l3_early_exit/exit_head_onnx.py PACKAGE_DIR SEGMENTS_DIR [--operating-point best_promote]

writes `SEGMENTS_DIR/exit_head.onnx` and records it, with the package's own promote threshold, under
`device_graphs.exit_head` in `segments.json`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import onnx
import onnx.compose
import onnx.helper
from onnx import numpy_helper

POOLED = "pooled"
THRESHOLD = "threshold"
SCORE = "score"
DECIDED = "decided"
# The neural stack's opset; the rest of the head uses the same.
OPSET = 18
IR_VERSION = 8
NEURAL_PREFIX = "neural/"


def parse_lightgbm(path: Path) -> dict:
    """Trees of a LightGBM text model: per tree split features, thresholds, children and leaf values."""
    text = path.read_text()
    header, _, body = text.partition("\nTree=")
    values = dict(line.split("=", 1) for line in header.splitlines() if "=" in line)
    trees = []
    for block in ("Tree=" + body).split("\nTree="):
        fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if "num_leaves" not in fields:
            continue
        if fields.get("num_cat", "0") != "0" or fields.get("is_linear", "0") != "0":
            raise SystemExit(f"{path}: categorical or linear trees are not supported")
        leaves = int(fields["num_leaves"])
        split = lambda key, kind: [kind(value) for value in fields[key].split()] if leaves > 1 else []  # noqa: E731
        trees.append({
            "leaf_value": [float(value) for value in fields["leaf_value"].split()],
            "split_feature": split("split_feature", int),
            "threshold": split("threshold", float),
            "left_child": split("left_child", int),
            "right_child": split("right_child", int),
        })
    return {"num_class": int(values["num_class"]), "trees": trees}


def f32_at_most(value: float) -> np.float32:
    """The largest f32 not above `value`: for an f32 feature `x`, `x <= value` (in f64, as the Rust runtime
    compares) holds exactly when `x <= f32_at_most(value)`."""
    rounded = np.float32(value)
    if float(rounded) > value:
        rounded = np.nextafter(rounded, np.float32(-np.inf))
    return rounded


def forest_tensors(model: dict) -> dict[str, np.ndarray]:
    """The GEMM form of a forest of `T` trees padded to `I` internal nodes and `L` leaves: split features and
    thresholds [T*I], path matrix [T, I, L] (+1 left ancestor, -1 right ancestor), left-ancestor counts [T, 1, L]
    (a leaf is reached when the path product equals it; padded leaves never), leaf values [T, 1, L] and the
    class of every tree [T, K]."""
    trees = model["trees"]
    internal = max(1, max(len(tree["split_feature"]) for tree in trees))
    leaves = max(len(tree["leaf_value"]) for tree in trees)
    count = len(trees)
    features = np.zeros((count, internal), dtype=np.int64)
    thresholds = np.full((count, internal), np.inf, dtype=np.float32)
    paths = np.zeros((count, internal, leaves), dtype=np.float32)
    targets = np.full((count, 1, leaves), -1.0e9, dtype=np.float32)
    leaf_values = np.zeros((count, 1, leaves), dtype=np.float32)
    classes = np.zeros((count, model["num_class"]), dtype=np.float32)
    for index, tree in enumerate(trees):
        classes[index, index % model["num_class"]] = 1.0
        leaf_values[index, 0, : len(tree["leaf_value"])] = tree["leaf_value"]
        if not tree["split_feature"]:
            targets[index, 0, 0] = 0.0
            continue
        features[index, : len(tree["split_feature"])] = tree["split_feature"]
        thresholds[index, : len(tree["threshold"])] = [f32_at_most(value) for value in tree["threshold"]]
        # Walk the tree: every leaf's ancestors with the side the path takes.
        stack = [(0, [])]
        while stack:
            node, path = stack.pop()
            for child, side in ((tree["left_child"][node], 1.0), (tree["right_child"][node], -1.0)):
                step = [*path, (node, side)]
                if child >= 0:
                    stack.append((child, step))
                    continue
                leaf = -1 - child
                for ancestor, direction in step:
                    paths[index, ancestor, leaf] = direction
                targets[index, 0, leaf] = sum(1.0 for _, direction in step if direction > 0)
    return {
        "features": features.reshape(-1),
        "thresholds": thresholds.reshape(-1),
        "paths": paths,
        "targets": targets,
        "leaf_values": leaf_values,
        "classes": classes,
        "shape": np.array([0, count, internal], dtype=np.int64),
    }


def forest_nodes(name: str, model: dict, features_input: str, output: str) -> tuple[list, list]:
    """Nodes and initializers that map `features_input` [rows, F] to the forest's probabilities `output`:
    [rows, K] softmax for a multiclass forest, [rows] sigmoid for a binary one."""
    helper = onnx.helper
    tensors = forest_tensors(model)
    initializers = [numpy_helper.from_array(value, f"{name}/{key}") for key, value in tensors.items()]
    p = lambda value: f"{name}/{value}"  # noqa: E731
    nodes = [
        helper.make_node("Gather", [features_input, p("features")], [p("split_values")], axis=1),
        helper.make_node("LessOrEqual", [p("split_values"), p("thresholds")], [p("left")]),
        helper.make_node("Cast", [p("left")], [p("left_f")], to=onnx.TensorProto.FLOAT),
        # [rows, T*I] -> [rows, T, I] -> [T, rows, I]
        helper.make_node("Reshape", [p("left_f"), p("shape")], [p("left_rows")]),
        helper.make_node("Transpose", [p("left_rows")], [p("left_trees")], perm=[1, 0, 2]),
        helper.make_node("MatMul", [p("left_trees"), p("paths")], [p("path_sums")]),
        helper.make_node("Equal", [p("path_sums"), p("targets")], [p("reached")]),
        helper.make_node("Cast", [p("reached")], [p("reached_f")], to=onnx.TensorProto.FLOAT),
        helper.make_node("Mul", [p("reached_f"), p("leaf_values")], [p("leaf_scores")]),
        helper.make_node("ReduceSum", [p("leaf_scores"), p("last_axis")], [p("tree_scores")], keepdims=0),
        # [T, rows] -> [rows, T] x [T, K] -> raw scores [rows, K]
        helper.make_node("Transpose", [p("tree_scores")], [p("tree_scores_rows")], perm=[1, 0]),
        helper.make_node("MatMul", [p("tree_scores_rows"), p("classes")], [p("raw")]),
    ]
    initializers.append(numpy_helper.from_array(np.array([2], dtype=np.int64), p("last_axis")))
    if model["num_class"] == 1:
        nodes += [
            helper.make_node("Squeeze", [p("raw"), p("class_axis")], [p("raw_rows")]),
            helper.make_node("Sigmoid", [p("raw_rows")], [output]),
        ]
        initializers.append(numpy_helper.from_array(np.array([1], dtype=np.int64), p("class_axis")))
    else:
        nodes.append(helper.make_node("Softmax", [p("raw")], [output], axis=1))
    return nodes, initializers


def decision_nodes(score: str) -> list:
    """`decided` = `score < threshold`."""
    return [onnx.helper.make_node("Less", [score, THRESHOLD], [DECIDED])]


def head_model(nodes: list, initializers: list, width: int, functions=()) -> onnx.ModelProto:
    helper = onnx.helper
    graph = helper.make_graph(
        nodes,
        "ntdb_exit_head",
        [
            helper.make_tensor_value_info(POOLED, onnx.TensorProto.FLOAT, ["rows", width]),
            helper.make_tensor_value_info(THRESHOLD, onnx.TensorProto.FLOAT, []),
        ],
        [
            helper.make_tensor_value_info(SCORE, onnx.TensorProto.FLOAT, ["rows"]),
            helper.make_tensor_value_info(DECIDED, onnx.TensorProto.BOOL, ["rows"]),
        ],
        initializer=initializers,
    )
    return helper.make_model(
        graph, opset_imports=[helper.make_opsetid("", OPSET)], ir_version=IR_VERSION, functions=list(functions)
    )


def gate_models(promoter: dict, gate: str) -> list[str]:
    if gate == "direct_actionable":
        return ["direct_actionable_gate"]
    if gate == "factorized_actionable":
        return ["disagreement_gate", "pre_l3_benefit_gate"]
    raise SystemExit(f"unsupported actionable promoter gate: {gate}")


def exit_head(package: Path, operating_point: str) -> tuple[onnx.ModelProto, float]:
    """The exit head of `package` at the promoter `operating_point` and that point's promote threshold."""
    helper = onnx.helper
    manifest = json.loads((package / "manifest.json").read_text())
    joint = manifest["joint_v3"]
    stack = joint["neural_stack"]
    width = manifest["minilm"]["embedding_dim"]
    point = joint["promoter"]["operating_points"][operating_point]
    nodes = [
        helper.make_node("Unsqueeze", [POOLED, "chunk_axis"], [f"{NEURAL_PREFIX}{stack['input_names'][0]}"]),
        helper.make_node("Shape", [POOLED], ["pooled_shape"], end=1),
        helper.make_node("Concat", ["pooled_shape", "one_chunk"], ["mask_shape"], axis=0),
        helper.make_node("Expand", ["true", "mask_shape"], [f"{NEURAL_PREFIX}{stack['input_names'][1]}"]),
    ]
    initializers = [
        numpy_helper.from_array(np.array([1], dtype=np.int64), "chunk_axis"),
        numpy_helper.from_array(np.array([1], dtype=np.int64), "one_chunk"),
        numpy_helper.from_array(np.array(True), "true"),
    ]
    heads = {head["id"]: head for head in joint["heads"]}
    for index, head_id in enumerate(stack["head_order"]):
        forest = parse_lightgbm(package / heads[head_id]["frozen_lightgbm"])
        head_nodes, head_initializers = forest_nodes(f"head/{head_id}", forest, POOLED, f"head/{head_id}/probabilities")
        input_name = stack["input_names"][index + 2] if index + 2 < len(stack["input_names"]) else f"{head_id}_lgb_probabilities"
        nodes += head_nodes
        nodes.append(helper.make_node("Unsqueeze", [f"head/{head_id}/probabilities", "chunk_axis"], [f"{NEURAL_PREFIX}{input_name}"]))
        initializers += head_initializers
    neural = onnx.compose.add_prefix(onnx.load(str(package / stack["onnx"])), NEURAL_PREFIX)
    if any(opset.domain in ("", "ai.onnx") and opset.version != OPSET for opset in neural.opset_import):
        raise SystemExit(f"neural stack opset {list(neural.opset_import)} is not {OPSET}")
    nodes += list(neural.graph.node)
    initializers += list(neural.graph.initializer)
    features = f"{NEURAL_PREFIX}promoter_features"
    gates = gate_models(joint["promoter"], point["gate"])
    for gate in gates:
        forest = parse_lightgbm(package / joint["promoter"]["models"][gate]["lightgbm_model"])
        gate_nodes, gate_initializers = forest_nodes(f"gate/{gate}", forest, features, f"gate/{gate}/probability")
        nodes += gate_nodes
        initializers += gate_initializers
    if len(gates) == 1:
        nodes.append(helper.make_node("Identity", [f"gate/{gates[0]}/probability"], [SCORE]))
    else:
        nodes.append(helper.make_node("Mul", [f"gate/{gate}/probability" for gate in gates], [SCORE]))
    nodes += decision_nodes(SCORE)
    threshold = point.get("promote_threshold", point.get("promoter_threshold"))
    return head_model(nodes, initializers, width, neural.functions), float(threshold)


def write(segments_dir: Path, model: onnx.ModelProto, threshold: float, file: str = "exit_head.onnx") -> None:
    """Saves the head next to the segments and records it in `segments.json`."""
    onnx.checker.check_model(model)
    onnx.save_model(model, str(segments_dir / file))
    manifest_path = segments_dir / "segments.json"
    manifest = json.loads(manifest_path.read_text())
    if "device_graphs" not in manifest:
        raise SystemExit("segments.json lists no device graphs; re-run segment_onnx.py first")
    manifest["device_graphs"]["exit_head"] = {"file": file, "threshold": threshold}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("package", type=Path, help="NTDB package directory (manifest.json)")
    parser.add_argument("segments", type=Path, help="directory with segments.json from segment_onnx.py")
    parser.add_argument("--operating-point", default="best_promote", help="promoter operating point")
    args = parser.parse_args()
    model, threshold = exit_head(args.package, args.operating_point)
    write(args.segments, model, threshold)
    print(json.dumps({"exit_head": str(args.segments / "exit_head.onnx"), "threshold": threshold}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
