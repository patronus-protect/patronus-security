#!/usr/bin/env python3
"""Build a tiny ONNX encoder with the node layout of a ModernBERT export, for the segmenting tests.

    python scripts/l3_early_exit/tiny_encoder.py OUT_DIR [--layers 6 --hidden 8 --exit-layers 2,4 --vocab 64]

Writes `OUT_DIR/model.onnx` (by default 6 layers, hidden size 8), `OUT_DIR/manifest.json` (by default exits
after layers 2 and 4) and the segments cut by `segment_onnx.py` under `OUT_DIR/segments/`. The Rust tests run
two of them, `l3_early_exit` (the defaults) and `l3_early_exit_wide` (`WIDE`), so nothing in the engine leans
on one model's width or layer count; a third, `l3_early_exit_wolf` (`WOLF`), covers the ids of the test tokenizer
so the L3 worker runs it in Wolf's place. Like the real export, the layers read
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
# The second test model: other width, layer count and exits.
WIDE = {"layers": 9, "hidden": 12, "exit_layers": [3, 5, 7]}
# A model in Wolf's place: its vocabulary covers the ids of Core's test tokenizer (`tokenizer.mmbpe`).
WOLF = {"layers": 4, "hidden": 8, "exit_layers": [2], "vocab": 2048}


def build(layers: int = LAYERS, hidden: int = HIDDEN, vocab: int = VOCAB) -> onnx.ModelProto:
    rng = np.random.default_rng(4)
    nodes: list[onnx.NodeProto] = []
    inits: list[onnx.TensorProto] = []

    def const(name: str, value) -> str:
        nodes.append(helper.make_node("Constant", [], [name], name=name, value=numpy_helper.from_array(np.array(value))))
        return name

    def weight(name: str, shape) -> str:
        inits.append(numpy_helper.from_array((rng.standard_normal(shape) * 0.3).astype(np.float32), name))
        return name

    weight("tok_embeddings.weight", (vocab, hidden))
    nodes.append(helper.make_node("Gather", ["tok_embeddings.weight", "input_ids"], ["emb"],
                                  name="/model/embeddings/tok_embeddings/Gather"))
    inits.append(numpy_helper.from_array(np.ones(hidden, np.float32), "norm.weight"))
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
    nodes.append(helper.make_node("Mul", ["positions_col", weight("position.weight", (1, hidden))], ["pos_bias"],
                                  name="/model/Mul_pos"))
    nodes.append(helper.make_node("Cast", ["attention_mask"], ["mask_f"], to=TensorProto.FLOAT, name="/model/Cast_mask"))
    nodes.append(helper.make_node("Unsqueeze", ["mask_f", const("/model/Constant_axis2", np.array([2], np.int64))],
                                  ["mask3"], name="/model/Unsqueeze_mask"))
    axis1 = const("/model/Constant_axis1", np.array([1], np.int64))
    nodes.append(helper.make_node("ReduceSum", ["mask3", axis1], ["mask_count"], keepdims=1, name="/model/ReduceSum_mask"))

    state = "hidden_emb"
    for layer in range(layers):
        p = f"/model/layers.{layer}"
        nodes += [
            helper.make_node("MatMul", [state, weight(f"layers.{layer}.w", (hidden, hidden))], [f"{p}/mm"], name=f"{p}/Wi/MatMul"),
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
        helper.make_node("Gemm", ["pooled", weight("classifier.weight", (2, hidden)), weight("classifier.bias", (2,))],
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


def write(out_dir: Path, layers: int = LAYERS, hidden: int = HIDDEN, exit_layers: list[int] = EXIT_LAYERS,
          vocab: int = VOCAB) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from segment_onnx import segment

    out_dir.mkdir(parents=True, exist_ok=True)
    onnx.save_model(build(layers, hidden, vocab), str(out_dir / "model.onnx"))
    manifest = {"early_exit": {"exit_layers": exit_layers}}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    segment(out_dir / "model.onnx", manifest, out_dir / "segments")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("--layers", type=int, default=LAYERS)
    parser.add_argument("--hidden", type=int, default=HIDDEN)
    parser.add_argument("--exit-layers", default=",".join(map(str, EXIT_LAYERS)))
    parser.add_argument("--vocab", type=int, default=VOCAB)
    args = parser.parse_args()
    write(args.out_dir, args.layers, args.hidden, [int(layer) for layer in args.exit_layers.split(",")], args.vocab)
