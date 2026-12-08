"""Tests for compiling the NTDB L2 head into the device exit head of the early-exit encoder
(scripts/l3_early_exit/exit_head_onnx.py)."""
import importlib.util
import json
import os
from pathlib import Path

import numpy as np
import pytest

onnx = pytest.importorskip("onnx")
ort = pytest.importorskip("onnxruntime")

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("l3_exit_head_onnx", ROOT / "scripts" / "l3_early_exit" / "exit_head_onnx.py")
exit_head_onnx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exit_head_onnx)

PACKAGE = Path(os.environ.get("ARK_NTDB_PACKAGE", Path.home() / ".cache/patronus_ark/injection/l2_ntdb/injection_current"))


def random_tree(rng, features, leaves):
    """A random LightGBM text tree block with `leaves` leaves (one leaf: no splits)."""
    if leaves == 1:
        return f"num_leaves=1\nnum_cat=0\nleaf_value={rng.normal():.17g}\nis_linear=0\n"
    # Grow by splitting a random leaf; children < 0 are leaves (-1 - index).
    left, right, split, threshold = [-1], [-2], [int(rng.integers(features))], [float(rng.normal())]
    while len(split) + 1 < leaves:
        slots = [(node, side) for node in range(len(split)) for side in ("l", "r")
                 if (left if side == "l" else right)[node] < 0]
        node, side = slots[int(rng.integers(len(slots)))]
        children = left if side == "l" else right
        old_leaf = -1 - children[node]
        children[node] = len(split)
        left.append(-1 - old_leaf)
        right.append(-1 - (len(split) + 1))
        split.append(int(rng.integers(features)))
        threshold.append(float(rng.normal()))
    fmt = lambda values: " ".join(f"{value:.17g}" if isinstance(value, float) else str(value) for value in values)  # noqa: E731
    return (f"num_leaves={leaves}\nnum_cat=0\nsplit_feature={fmt(split)}\nthreshold={fmt(threshold)}\n"
            f"decision_type={fmt([2] * len(split))}\nleft_child={fmt(left)}\nright_child={fmt(right)}\n"
            f"leaf_value={fmt([float(value) for value in rng.normal(size=leaves)])}\nis_linear=0\n")


def write_model(path, rng, num_class, trees, features):
    blocks = [f"Tree={index}\n" + random_tree(rng, features, int(rng.integers(1, 9))) for index in range(trees)]
    path.write_text(f"tree\nversion=v4\nnum_class={num_class}\nmax_feature_idx={features - 1}\n\n" + "\n\n".join(blocks) + "\n\nend of trees\n")


def reference(model, x):
    """The Rust runtime's traversal: `feature (f64) <= threshold (f64)` goes left; softmax or sigmoid."""
    raw = np.zeros((len(x), model["num_class"]))
    for index, tree in enumerate(model["trees"]):
        for row, values in enumerate(x.astype(np.float64)):
            node, leaf = 0, 0
            while tree["split_feature"]:
                child = tree["left_child"][node] if values[tree["split_feature"][node]] <= tree["threshold"][node] else tree["right_child"][node]
                if child < 0:
                    leaf = -1 - child
                    break
                node = child
            raw[row, index % model["num_class"]] += tree["leaf_value"][leaf]
    if model["num_class"] == 1:
        return 1.0 / (1.0 + np.exp(-raw[:, 0]))
    exp = np.exp(raw - raw.max(axis=1, keepdims=True))
    return exp / exp.sum(axis=1, keepdims=True)


def run_forest(model, x):
    helper = onnx.helper
    nodes, initializers = exit_head_onnx.forest_nodes("forest", model, "x", "y")
    shape = ["rows"] if model["num_class"] == 1 else ["rows", model["num_class"]]
    graph = helper.make_graph(nodes, "forest", [helper.make_tensor_value_info("x", onnx.TensorProto.FLOAT, ["rows", x.shape[1]])],
                              [helper.make_tensor_value_info("y", onnx.TensorProto.FLOAT, shape)], initializer=initializers)
    proto = helper.make_model(graph, opset_imports=[helper.make_opsetid("", exit_head_onnx.OPSET)], ir_version=exit_head_onnx.IR_VERSION)
    onnx.checker.check_model(proto)
    session = ort.InferenceSession(proto.SerializeToString(), providers=["CPUExecutionProvider"])
    return session.run(["y"], {"x": x})[0]


@pytest.mark.parametrize("num_class", [1, 2])
def test_the_gemm_forest_equals_the_tree_traversal(tmp_path, num_class):
    rng = np.random.default_rng(num_class)
    write_model(tmp_path / "model.txt", rng, num_class, trees=24, features=6)
    model = exit_head_onnx.parse_lightgbm(tmp_path / "model.txt")
    assert len(model["trees"]) == 24
    x = rng.normal(size=(17, 6)).astype(np.float32)
    # Rows exactly on a threshold go left, as in the runtime.
    x[0, model["trees"][1]["split_feature"][0] if model["trees"][1]["split_feature"] else 0] = np.float32(0.0)
    np.testing.assert_allclose(run_forest(model, x), reference(model, x), atol=1e-6)


def test_thresholds_round_down_to_f32_so_the_comparison_stays_exact():
    for value in [0.1, -0.1, 0.0202723378315568, 1.0, -3.3e-8]:
        rounded = exit_head_onnx.f32_at_most(value)
        assert float(rounded) <= value
        assert float(np.nextafter(rounded, np.float32(np.inf))) > value


def test_the_decision_is_the_score_below_the_threshold():
    helper = onnx.helper
    score = helper.make_node("ReduceMean", ["pooled", "axis"], [exit_head_onnx.SCORE], keepdims=0)
    model = exit_head_onnx.head_model([score, *exit_head_onnx.decision_nodes(exit_head_onnx.SCORE)],
                                      [helper.make_tensor("axis", onnx.TensorProto.INT64, [1], [1])], 3)
    session = ort.InferenceSession(model.SerializeToString(), providers=["CPUExecutionProvider"])
    pooled = np.array([[0, 0, 0], [1, 1, 1], [-1, -1, -1]], dtype=np.float32)
    scores, decided = session.run(["score", "decided"], {"pooled": pooled, "threshold": np.array(0.0, np.float32)})
    np.testing.assert_array_equal(scores, [0, 1, -1])
    np.testing.assert_array_equal(decided, [False, False, True])


def test_write_records_the_head_in_the_segments_manifest(tmp_path):
    (tmp_path / "segments.json").write_text(json.dumps({"device_graphs": {"pool": "pool.onnx"}}))
    helper = onnx.helper
    model = exit_head_onnx.head_model([helper.make_node("ReduceMean", ["pooled", "axis"], ["score"], keepdims=0),
                                       *exit_head_onnx.decision_nodes("score")],
                                      [helper.make_tensor("axis", onnx.TensorProto.INT64, [1], [1])], 3)
    exit_head_onnx.write(tmp_path, model, 0.25)
    manifest = json.loads((tmp_path / "segments.json").read_text())
    assert manifest["device_graphs"] == {"pool": "pool.onnx", "exit_head": {"file": "exit_head.onnx", "threshold": 0.25}}
    assert (tmp_path / "exit_head.onnx").exists()
    (tmp_path / "segments.json").write_text("{}")
    with pytest.raises(SystemExit):
        exit_head_onnx.write(tmp_path, model, 0.25)


@pytest.mark.skipif(not (PACKAGE / "manifest.json").exists(), reason="no NTDB package (ARK_NTDB_PACKAGE)")
def test_the_compiled_package_head_equals_trees_neural_stack_and_promoter():
    """The whole head of a real package against its parts: LightGBM heads by traversal, the neural stack on
    ONNX Runtime and the promoter gates by traversal."""
    model, threshold = exit_head_onnx.exit_head(PACKAGE, "best_promote")
    manifest = json.loads((PACKAGE / "manifest.json").read_text())
    joint = manifest["joint_v3"]
    point = joint["promoter"]["operating_points"]["best_promote"]
    assert threshold == pytest.approx(point.get("promote_threshold", point.get("promoter_threshold")))
    rng = np.random.default_rng(7)
    pooled = (rng.normal(size=(12, 384)) * 0.05).astype(np.float32)
    session = ort.InferenceSession(model.SerializeToString(), providers=["CPUExecutionProvider"])
    scores, decided = session.run(["score", "decided"], {"pooled": pooled, "threshold": np.array(threshold, np.float32)})

    stack = joint["neural_stack"]
    heads = {head["id"]: head for head in joint["heads"]}
    feeds = {stack["input_names"][0]: pooled[:, None, :], stack["input_names"][1]: np.ones((12, 1), dtype=bool)}
    for index, head_id in enumerate(stack["head_order"]):
        forest = exit_head_onnx.parse_lightgbm(PACKAGE / heads[head_id]["frozen_lightgbm"])
        feeds[stack["input_names"][index + 2]] = reference(forest, pooled).astype(np.float32)[:, None, :]
    neural = ort.InferenceSession(str(PACKAGE / stack["onnx"]), providers=["CPUExecutionProvider"])
    (features,) = neural.run(["promoter_features"], feeds)
    expected = np.ones(12)
    for gate in exit_head_onnx.gate_models(joint["promoter"], point["gate"]):
        expected *= reference(exit_head_onnx.parse_lightgbm(PACKAGE / joint["promoter"]["models"][gate]["lightgbm_model"]), features)
    np.testing.assert_allclose(scores, expected, rtol=1e-4, atol=1e-6)
    np.testing.assert_array_equal(decided, scores < np.float32(threshold))
