#!/usr/bin/env python3
"""Build a tiny ONNX encoder with the node layout of a ModernBERT export, for the segmenting tests.

    python scripts/l3_early_exit/tiny_encoder.py OUT_DIR

Writes `OUT_DIR/model.onnx` (6 layers, hidden size 8), `OUT_DIR/manifest.json` (exits after layers 2 and 4)
and the segments cut by `segment_onnx.py` under `OUT_DIR/segments/`, with a device exit head that decides a
row when the mean of its pooled state is below the threshold (compiled at threshold 0). Like the real export, the layers read
the sequence length from `Shape(embeddings)` and mix every token with the masked mean of the sequence, so a
segment only matches the monolithic model when the mask and the hidden state are passed on correctly.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

LAYERS = 6
HIDDEN = 8
VOCAB = 64
EXIT_LAYERS = [2, 4]


def build() -> onnx.ModelProto:
    rng = np.random.default_rng(4)
    nodes: list[onnx.NodeProto] = []
    inits: list[onnx.TensorProto] = []

    def const(name: str, value) -> str:
        nodes.append(helper.make_node("Constant", [], [name], name=name, value=numpy_helper.from_array(np.array(value))))
        return name

    def weight(name: str, shape) -> str:
        inits.append(numpy_helper.from_array((rng.standard_normal(shape) * 0.3).astype(np.float32), name))
        return name

    weight("tok_embeddings.weight", (VOCAB, HIDDEN))
    nodes.append(helper.make_node("Gather", ["tok_embeddings.weight", "input_ids"], ["emb"],
                                  name="/model/embeddings/tok_embeddings/Gather"))
    inits.append(numpy_helper.from_array(np.ones(HIDDEN, np.float32), "norm.weight"))
    nodes.append(helper.make_node("LayerNormalization", ["emb", "norm.weight"], ["hidden_emb"], axis=-1,
                                  name="/model/embeddings/norm/LayerNormalization"))
    # Sequence length from the embedding output, as the exporter does it.
    nodes.append(helper.make_node("Shape", ["hidden_emb"], ["shape"], name="/model/Shape_1"))
    nodes.append(helper.make_node("Gather", ["shape", const("/model/Constant_1", np.int64(1))], ["seq"], axis=0,
                                  name="/model/Gather_1"))
    nodes.append(helper.make_node("Cast", ["seq"], ["seq_f"], to=TensorProto.FLOAT, name="/model/Cast_seq"))
    nodes.append(helper.make_node("Range", [const("/model/Constant_0f", np.float32(0)), "seq_f",
                                            const("/model/Constant_1f", np.float32(1))], ["positions"],
                                  name="/model/Range"))
    nodes.append(helper.make_node("Unsqueeze", ["positions", const("/model/Constant_axis", np.array([1], np.int64))],
                                  ["positions_col"], name="/model/Unsqueeze_pos"))
    nodes.append(helper.make_node("Mul", ["positions_col", weight("position.weight", (1, HIDDEN))], ["pos_bias"],
                                  name="/model/Mul_pos"))
    nodes.append(helper.make_node("Cast", ["attention_mask"], ["mask_f"], to=TensorProto.FLOAT, name="/model/Cast_mask"))
    nodes.append(helper.make_node("Unsqueeze", ["mask_f", const("/model/Constant_axis2", np.array([2], np.int64))],
                                  ["mask3"], name="/model/Unsqueeze_mask"))
    axis1 = const("/model/Constant_axis1", np.array([1], np.int64))
    nodes.append(helper.make_node("ReduceSum", ["mask3", axis1], ["mask_count"], keepdims=1, name="/model/ReduceSum_mask"))

    state = "hidden_emb"
    for layer in range(LAYERS):
        p = f"/model/layers.{layer}"
        nodes += [
            helper.make_node("MatMul", [state, weight(f"layers.{layer}.w", (HIDDEN, HIDDEN))], [f"{p}/mm"], name=f"{p}/Wi/MatMul"),
            helper.make_node("Tanh", [f"{p}/mm"], [f"{p}/act"], name=f"{p}/act/Tanh"),
            helper.make_node("Mul", [state, "mask3"], [f"{p}/masked"], name=f"{p}/Mul"),
            helper.make_node("ReduceSum", [f"{p}/masked", axis1], [f"{p}/sum"], keepdims=1, name=f"{p}/ReduceSum"),
            helper.make_node("Div", [f"{p}/sum", "mask_count"], [f"{p}/mean"], name=f"{p}/Div"),
            helper.make_node("Add", [f"{p}/act", f"{p}/mean"], [f"{p}/mix"], name=f"{p}/Add_mix"),
            helper.make_node("Add", [state, "pos_bias"], [f"{p}/res"], name=f"{p}/Add"),
            helper.make_node("Add", [f"{p}/res", f"{p}/mix"], [f"{p}/Add_1_output_0"], name=f"{p}/Add_1"),
        ]
        state = f"{p}/Add_1_output_0"
    nodes += [
        helper.make_node("Mul", [state, "mask3"], ["final_masked"], name="/model/Mul"),
        helper.make_node("ReduceSum", ["final_masked", axis1], ["final_sum"], keepdims=0, name="/model/ReduceSum"),
        helper.make_node("Squeeze", ["mask_count", axis1], ["count2"], name="/model/Squeeze"),
        helper.make_node("Div", ["final_sum", "count2"], ["pooled"], name="/model/Div"),
        helper.make_node("Gemm", ["pooled", weight("classifier.weight", (2, HIDDEN)), weight("classifier.bias", (2,))],
                         ["logits"], transB=1, name="/model/classifier/Gemm"),
    ]
    graph = helper.make_graph(
        nodes, "tiny_encoder",
        [helper.make_tensor_value_info("input_ids", TensorProto.INT64, ["batch", "sequence"]),
         helper.make_tensor_value_info("attention_mask", TensorProto.INT64, ["batch", "sequence"])],
        [helper.make_tensor_value_info("logits", TensorProto.FLOAT, ["batch", 2])],
        inits,
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)], producer_name="ark-tiny-encoder")
    model.ir_version = 8
    onnx.checker.check_model(model)
    return model


def exit_head() -> onnx.ModelProto:
    """The fixture's exit head in the interface of `exit_head_onnx.py`: the score is the row mean of `pooled`."""
    from exit_head_onnx import SCORE, decision_nodes, head_model

    mean = helper.make_node("ReduceMean", ["pooled", "width_axis"], [SCORE], keepdims=0)
    axis = helper.make_tensor("width_axis", TensorProto.INT64, [1], [1])
    return head_model([mean, *decision_nodes(SCORE)], [axis], HIDDEN)


def write(out_dir: Path) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from exit_head_onnx import write as write_exit_head
    from segment_onnx import segment

    out_dir.mkdir(parents=True, exist_ok=True)
    onnx.save_model(build(), str(out_dir / "model.onnx"))
    manifest = {"early_exit": {"exit_layers": EXIT_LAYERS}}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    segment(out_dir / "model.onnx", manifest, out_dir / "segments")
    write_exit_head(out_dir / "segments", exit_head(), 0.0)


if __name__ == "__main__":
    write(Path(sys.argv[1]))
