#!/usr/bin/env python3
"""Cut an L3 encoder ONNX (ModernBERT / mmBERT export) into segment graphs at its exit layers.

    python scripts/l3_early_exit/segment_onnx.py MODEL.onnx MANIFEST.json OUT_DIR [--check]

`MANIFEST.json` is the model's manifest; its `early_exit.exit_layers` lists the 1-based encoder layers
after which a text may leave (for example `[4, 7, 10, 13]`). Segment 0 runs the embeddings and the layers
up to the first exit, every further segment continues from the previous hidden state, and the last segment
ends in the model's logits. Segment 0 also returns the tensors the later layers share with the prefix (attention
masks, rotary tables), so no later segment recomputes the prefix. `OUT_DIR/segments.json` describes the segments for the Rust wrapper
(`patronus_ark::ml::l3_early_exit`). `embedding_mean.onnx` gives the representation of the exit before the
encoder (layer 0): the masked mean of the token embeddings the model looks up for `input_ids`. Two small graphs
keep the exits on an execution provider's device:
`pool.onnx` (masked mean of a hidden state over the tokens the attention mask keeps) and `compact.onnx`
(the rows a list of indices keeps, of the hidden state, the token inputs and every batched prefix tensor). `--check` runs the segments in order on ONNX Runtime and compares
the logits and every segment output with the monolithic model.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import onnx
import onnx.helper
from onnx.utils import Extractor

GRAPH_INPUTS = ("input_ids", "attention_mask")
LAYER_NODE = re.compile(r"/layers\.(\d+)/")


def exit_layers(manifest: dict, layer_count: int) -> list[int]:
    try:
        layers = manifest["early_exit"]["exit_layers"]
    except (KeyError, TypeError) as error:
        raise ValueError("model manifest has no early_exit.exit_layers") from error
    if not layers or layers != sorted(set(layers)) or any(not isinstance(layer, int) for layer in layers):
        raise ValueError(f"exit_layers must be strictly increasing integers: {layers}")
    if layers[0] < 1 or layers[-1] >= layer_count:
        raise ValueError(f"exit_layers must lie in 1..{layer_count - 1}: {layers}")
    return layers


def layer_outputs(graph: onnx.GraphProto) -> list[str]:
    """Output tensor of each encoder layer (0-based index): the last node of the layer in graph order."""
    last: dict[int, str] = {}
    for node in graph.node:
        match = LAYER_NODE.search(node.name)
        if match:
            last[int(match.group(1))] = node.output[0]
    if not last or sorted(last) != list(range(len(last))):
        raise ValueError("graph has no contiguous /layers.N/ node names")
    return [last[index] for index in range(len(last))]


def ancestors(graph: onnx.GraphProto, outputs: list[str], stop: set[str]) -> tuple[set[int], list[str]]:
    """Indices of the nodes that compute `outputs` when the tensors in `stop` are given, and the graph inputs
    they read."""
    producer = {output: index for index, node in enumerate(graph.node) for output in node.output}
    graph_inputs = {value.name for value in graph.input}
    seen: set[str] = set()
    nodes: set[int] = set()
    needed: set[str] = set()
    pending = list(outputs)
    while pending:
        tensor = pending.pop()
        if tensor in seen or tensor in stop:
            continue
        seen.add(tensor)
        if tensor in graph_inputs:
            needed.add(tensor)
            continue
        index = producer.get(tensor)
        if index is not None:
            node = graph.node[index]
            if any(attribute.type == onnx.AttributeProto.GRAPH for attribute in node.attribute):
                raise ValueError(f"subgraph attributes are not supported ({node.name})")
            nodes.add(index)
            pending.extend(name for name in node.input if name)
    return nodes, [name for name in GRAPH_INPUTS if name in needed]


def side_tensors(graph: onnx.GraphProto, prefix: set[int], nodes: set[int]) -> list[str]:
    """Tensors a later segment would recompute from the prefix (attention masks, rotary tables): outputs of
    non-constant prefix nodes that the segment's own nodes read."""
    shared = {index for index in nodes & prefix if graph.node[index].op_type != "Constant"}
    produced = {output for index in shared for output in graph.node[index].output}
    return sorted({
        name
        for index in nodes - shared
        for name in graph.node[index].input
        if name in produced
    })


def batched_side_tensors(segment_path: Path, names: list[str]) -> list[bool]:
    """Whether each side output of segment 0 has the batch as its leading dimension (checked on ORT)."""
    import numpy as np
    import onnxruntime as ort

    session = ort.InferenceSession(str(segment_path), providers=["CPUExecutionProvider"])
    inputs = {value.name for value in session.get_inputs()}
    shapes = []
    for rows in (2, 3):
        feeds = {name: np.ones((rows, 5), np.int64) for name in GRAPH_INPUTS if name in inputs}
        shapes.append([value.shape for value in session.run(names, feeds)])
    return [first[0] == 2 and second[0] == 3 for first, second in zip(*shapes, strict=True)]


def segment(model_path: Path, manifest: dict, out_dir: Path) -> dict:
    model = onnx.load(str(model_path))
    graph = model.graph
    hidden = layer_outputs(graph)
    exits = exit_layers(manifest, len(hidden))
    logits = graph.output[0].name
    width = hidden_size(graph)
    known = {value.name for value in graph.value_info}
    graph.value_info.extend(
        onnx.helper.make_tensor_value_info(hidden[end - 1], onnx.TensorProto.FLOAT, ["batch", "sequence", width])
        for end in exits
        if hidden[end - 1] not in known
    )
    boundaries = [*exits, len(hidden)]
    outputs = [hidden[end - 1] for end in exits] + [logits]
    prefix, _ = ancestors(graph, [outputs[0]], set())
    sides = [
        side_tensors(graph, prefix, ancestors(graph, [output], {previous})[0])
        for previous, output in zip(outputs, outputs[1:])
    ]
    shared = sorted({name for names in sides for name in names})
    inferred = {value.name: value for value in onnx.shape_inference.infer_shapes(model).graph.value_info}
    missing = [name for name in shared if name not in inferred and name not in known]
    if missing:
        raise ValueError(f"no type information for side tensors: {missing}")
    graph.value_info.extend(inferred[name] for name in shared if name not in known)
    extractor = Extractor(model)
    out_dir.mkdir(parents=True, exist_ok=True)
    segments = []
    previous: str | None = None
    for index, (end, output) in enumerate(zip(boundaries, outputs)):
        side_inputs = sides[index - 1] if index else []
        stop = {previous, *side_inputs} if previous else set()
        _, inputs = ancestors(graph, [output], stop)
        sub = extractor.extract_model(
            [*([previous] if previous else []), *side_inputs, *inputs],
            [output, *(shared if index == 0 else [])],
        )
        name = f"segment_{index}.onnx"
        large = sub.ByteSize() > 1_800_000_000
        onnx.save_model(sub, str(out_dir / name), save_as_external_data=large,
                        location=f"{name}.data" if large else None)
        segments.append({
            "file": name,
            "end_layer": end,
            "hidden_input": previous,
            "side_inputs": side_inputs,
            "graph_inputs": inputs,
            "output": output,
        })
        previous = output
    batched = batched_side_tensors(out_dir / segments[0]["file"], shared) if shared else []
    segments[0]["side_outputs"] = [
        {"name": name, "batched": flag} for name, flag in zip(shared, batched, strict=True)
    ]
    types = {value.name: value.type.tensor_type.elem_type for value in [*graph.input, *graph.value_info]}
    batched_names = [*GRAPH_INPUTS, *(name for name, flag in zip(shared, batched, strict=True) if flag)]
    onnx.save_model(pool_graph(), str(out_dir / "pool.onnx"))
    embedding = embedding_mean_graph(graph)
    large = embedding.ByteSize() > 1_800_000_000
    onnx.save_model(embedding, str(out_dir / EMBEDDING_MEAN), save_as_external_data=large,
                    location=f"{EMBEDDING_MEAN}.data" if large else None)
    onnx.save_model(compact_graph({HIDDEN: onnx.TensorProto.FLOAT, **{name: types[name] for name in batched_names}}),
                    str(out_dir / "compact.onnx"))
    description = {
        "layer_count": len(hidden),
        "hidden_size": width,
        "exit_layers": exits,
        "logits": logits,
        "segments": segments,
        "embedding_mean": EMBEDDING_MEAN,
        "device_graphs": {"pool": "pool.onnx", "compact": "compact.onnx", "compacted": batched_names},
    }
    (out_dir / "segments.json").write_text(json.dumps(description, indent=2) + "\n", encoding="utf-8")
    return description


HIDDEN = "hidden"
POOLED = "pooled"
EMBEDDING_MEAN = "embedding_mean.onnx"
KEEP = "keep"
DEVICE_OPSET = 17
# IR version of the opset-17 graphs; newer onnx releases default to IRs older ONNX Runtime builds reject.
DEVICE_IR_VERSION = 8


def pool_nodes() -> tuple[list[onnx.NodeProto], list[onnx.TensorProto]]:
    """Nodes and constants of the masked mean of `hidden` over the tokens `attention_mask` keeps, into `pooled`."""
    helper = onnx.helper
    nodes = [
        helper.make_node("Cast", ["attention_mask"], ["mask"], to=onnx.TensorProto.FLOAT),
        helper.make_node("Unsqueeze", ["mask", "last"], ["mask3"]),
        helper.make_node("Mul", [HIDDEN, "mask3"], ["masked"]),
        helper.make_node("ReduceSum", ["masked", "tokens"], ["sum"], keepdims=0),
        helper.make_node("ReduceSum", ["mask3", "tokens"], ["count"], keepdims=0),
        helper.make_node("Max", ["count", "one"], ["divisor"]),
        helper.make_node("Div", ["sum", "divisor"], [POOLED]),
    ]
    constants = [
        helper.make_tensor("last", onnx.TensorProto.INT64, [1], [2]),
        helper.make_tensor("tokens", onnx.TensorProto.INT64, [1], [1]),
        helper.make_tensor("one", onnx.TensorProto.FLOAT, [], [1.0]),
    ]
    return nodes, constants


def pool_graph() -> onnx.ModelProto:
    """Masked mean over the tokens: `hidden` [rows, sequence, width] and `attention_mask` [rows, sequence] to
    `pooled` [rows, width]; rows without a kept token pool to zeros."""
    helper = onnx.helper
    nodes, constants = pool_nodes()
    graph = helper.make_graph(
        nodes,
        "masked_mean",
        [
            helper.make_tensor_value_info(HIDDEN, onnx.TensorProto.FLOAT, ["rows", "sequence", "width"]),
            helper.make_tensor_value_info("attention_mask", onnx.TensorProto.INT64, ["rows", "sequence"]),
        ],
        [helper.make_tensor_value_info(POOLED, onnx.TensorProto.FLOAT, ["rows", "width"])],
        initializer=constants,
    )
    return helper.make_model(graph, opset_imports=[helper.make_opsetid("", DEVICE_OPSET)], ir_version=DEVICE_IR_VERSION)


def embedding_mean_graph(graph: onnx.GraphProto) -> onnx.ModelProto:
    """The exit before the encoder: `input_ids` and `attention_mask` [rows, sequence] to `pooled` [rows, width],
    the masked mean of the token embeddings the model looks up (in float32, as the heads read them)."""
    helper = onnx.helper
    table = token_embeddings(graph)
    lookup = [helper.make_node("Gather", [table.name, "input_ids"], ["embedded"])]
    if table.data_type == onnx.TensorProto.FLOAT:
        lookup[0].output[0] = HIDDEN
    else:
        lookup.append(helper.make_node("Cast", ["embedded"], [HIDDEN], to=onnx.TensorProto.FLOAT))
    nodes, constants = pool_nodes()
    body = helper.make_graph(
        [*lookup, *nodes],
        "embedding_mean",
        [helper.make_tensor_value_info(name, onnx.TensorProto.INT64, ["rows", "sequence"]) for name in GRAPH_INPUTS],
        [helper.make_tensor_value_info(POOLED, onnx.TensorProto.FLOAT, ["rows", "width"])],
        initializer=[table, *constants],
    )
    return helper.make_model(body, opset_imports=[helper.make_opsetid("", DEVICE_OPSET)], ir_version=DEVICE_IR_VERSION)


def compact_graph(tensors: dict[str, int]) -> onnx.ModelProto:
    """Rows `keep` (int64 indices) of every tensor in `tensors` (name to ONNX element type), each returned as
    `<name>.kept`; the tensors keep their rank and element type."""
    helper = onnx.helper
    graph = helper.make_graph(
        [helper.make_node("Gather", [name, KEEP], [f"{name}.kept"], axis=0) for name in tensors],
        "compact_rows",
        [helper.make_tensor_value_info(KEEP, onnx.TensorProto.INT64, ["kept"]),
         *(helper.make_tensor_value_info(name, kind, None) for name, kind in tensors.items())],
        [helper.make_tensor_value_info(f"{name}.kept", kind, None) for name, kind in tensors.items()],
    )
    return helper.make_model(graph, opset_imports=[helper.make_opsetid("", DEVICE_OPSET)], ir_version=DEVICE_IR_VERSION)


def token_embeddings(graph: onnx.GraphProto) -> onnx.TensorProto:
    """The token embedding matrix: the initializer `input_ids` gathers from."""
    initializers = {tensor.name: tensor for tensor in graph.initializer}
    for node in graph.node:
        if node.op_type == "Gather" and node.input[1] == "input_ids" and node.input[0] in initializers:
            return initializers[node.input[0]]
    raise ValueError("graph has no token embedding lookup on input_ids")


def hidden_size(graph: onnx.GraphProto) -> int:
    """Width of the hidden state: the row width of the token embedding matrix."""
    return int(token_embeddings(graph).dims[-1])


def run_segments(out_dir: Path, feeds: dict) -> tuple[list, object]:
    """Run the segments in order on ONNX Runtime; returns the hidden state after every exit and the logits."""
    import onnxruntime as ort

    description = json.loads((out_dir / "segments.json").read_text(encoding="utf-8"))
    hidden_states = []
    state = None
    side: dict = {}
    for spec in description["segments"]:
        session = ort.InferenceSession(str(out_dir / spec["file"]), providers=["CPUExecutionProvider"])
        inputs = {name: feeds[name] for name in spec["graph_inputs"]}
        inputs.update({name: side[name] for name in spec["side_inputs"]})
        if spec["hidden_input"]:
            inputs[spec["hidden_input"]] = state
        names = [item["name"] for item in spec.get("side_outputs", [])]
        state, *values = session.run([spec["output"], *names], inputs)
        side.update(zip(names, values))
        hidden_states.append(state)
    return hidden_states[:-1], state


def monolithic_outputs(model_path: Path, description: dict, feeds: dict) -> tuple[list, object]:
    """Logits and the exit-layer outputs of the unsegmented model (the layer outputs exposed as graph outputs)."""
    import onnxruntime as ort

    model = onnx.load(str(model_path))
    names = [spec["output"] for spec in description["segments"][:-1]]
    present = {output.name for output in model.graph.output}
    model.graph.output.extend(onnx.ValueInfoProto(name=name) for name in names if name not in present)
    session = ort.InferenceSession(model.SerializeToString(), providers=["CPUExecutionProvider"])
    values = session.run([description["logits"], *names], feeds)
    return values[1:], values[0]


def embedding_mean(out_dir: Path, description: dict, feeds: dict):
    """The exit-0 representation from `embedding_mean.onnx`."""
    import onnxruntime as ort

    session = ort.InferenceSession(str(out_dir / description["embedding_mean"]), providers=["CPUExecutionProvider"])
    return session.run([POOLED], {name: feeds[name] for name in GRAPH_INPUTS})[0]


def reference_embedding_mean(model_path: Path, feeds: dict):
    """The masked mean of the model's token embeddings, computed with numpy."""
    import numpy as np
    from onnx import numpy_helper

    table = numpy_helper.to_array(token_embeddings(onnx.load(str(model_path)).graph)).astype(np.float32)
    mask = feeds["attention_mask"].astype(np.float32)[..., None]
    return (table[feeds["input_ids"]] * mask).sum(axis=1) / np.maximum(mask.sum(axis=1), 1.0)


def check(model_path: Path, out_dir: Path, feeds: dict, tolerance: float) -> float:
    """Largest absolute difference between segmented and monolithic outputs; raises above `tolerance`."""
    import numpy as np

    description = json.loads((out_dir / "segments.json").read_text(encoding="utf-8"))
    segment_hidden, segment_logits = run_segments(out_dir, feeds)
    reference_hidden, reference_logits = monolithic_outputs(model_path, description, feeds)
    worst = float(np.max(np.abs(segment_logits - reference_logits)))
    for ours, theirs in zip(segment_hidden, reference_hidden, strict=True):
        worst = max(worst, float(np.max(np.abs(ours - theirs))))
    worst = max(worst, float(np.max(np.abs(embedding_mean(out_dir, description, feeds)
                                             - reference_embedding_mean(model_path, feeds)))))
    if worst > tolerance:
        raise AssertionError(f"segmented outputs differ from the monolithic model by {worst:.3g} > {tolerance}")
    return worst


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("model", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--tolerance", type=float, default=1e-5)
    args = parser.parse_args()
    description = segment(args.model, json.loads(args.manifest.read_text(encoding="utf-8")), args.out_dir)
    print(json.dumps({"exit_layers": description["exit_layers"], "segments": len(description["segments"])}))
    if args.check:
        import numpy as np

        rng = np.random.default_rng(13)
        ids = rng.integers(5, 1000, size=(3, 40), dtype=np.int64)
        mask = np.ones_like(ids)
        mask[1, 25:] = 0
        ids[1, 25:] = 0
        worst = check(args.model, args.out_dir, {"input_ids": ids, "attention_mask": mask}, args.tolerance)
        print(f"max abs difference to the monolithic model: {worst:.3g}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
