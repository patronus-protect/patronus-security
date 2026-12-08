#!/usr/bin/env python3
"""Cut an L3 encoder ONNX (ModernBERT / mmBERT export) into segment graphs at its exit layers.

    python scripts/l3_early_exit/segment_onnx.py MODEL.onnx MANIFEST.json OUT_DIR [--check]

`MANIFEST.json` is the model's manifest; its `early_exit.exit_layers` lists the 1-based encoder layers
after which a text may leave (for example `[4, 7, 10, 13]`). Segment 0 runs the embeddings and the layers
up to the first exit, every further segment continues from the previous hidden state, and the last segment
ends in the model's logits. `OUT_DIR/segments.json` describes the segments for the Rust wrapper
(`patronus_ark::ml::l3_early_exit`). `--check` runs the segments in order on ONNX Runtime and compares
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


def shapes_from_input_ids(graph: onnx.GraphProto) -> int:
    """Read batch and sequence length from `input_ids` instead of the embedding output.

    The exporter takes `Shape(embeddings)[0 or 1]` for the attention masks; left as is, every segment would
    keep the embedding lookup (and its matrix) only to learn two numbers that `input_ids` carries as well.
    """
    from onnx import numpy_helper

    producer = {output: node for node in graph.node for output in node.output}
    consumers: dict[str, list[onnx.NodeProto]] = {}
    for node in graph.node:
        for name in node.input:
            consumers.setdefault(name, []).append(node)

    def leading_axis(node: onnx.NodeProto) -> bool:
        if node.op_type != "Gather" or any(a.name == "axis" and a.i != 0 for a in node.attribute):
            return False
        index = producer.get(node.input[1])
        if index is None or index.op_type != "Constant":
            return False
        value = numpy_helper.to_array(index.attribute[0].t)
        return value.ndim == 0 and int(value) in (0, 1)

    rewired = 0
    for node in graph.node:
        source = producer.get(node.input[0]) if node.op_type == "Shape" and node.input else None
        if source is None or "/embeddings/" not in source.name or node.attribute:
            continue
        if all(leading_axis(consumer) for consumer in consumers.get(node.output[0], [])):
            node.input[0] = "input_ids"
            rewired += 1
    return rewired


def required_graph_inputs(graph: onnx.GraphProto, outputs: list[str], stop: set[str]) -> list[str]:
    """Graph inputs a subgraph needs when it starts at the tensors in `stop`."""
    producer = {output: node for node in graph.node for output in node.output}
    graph_inputs = {value.name for value in graph.input}
    seen: set[str] = set()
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
        node = producer.get(tensor)
        if node is not None:
            pending.extend(name for name in node.input if name)
            for attribute in node.attribute:
                if attribute.type == onnx.AttributeProto.GRAPH:
                    raise ValueError(f"subgraph attributes are not supported ({node.name})")
    return [name for name in GRAPH_INPUTS if name in needed]


def segment(model_path: Path, manifest: dict, out_dir: Path) -> dict:
    model = onnx.load(str(model_path))
    graph = model.graph
    shapes_from_input_ids(graph)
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
    extractor = Extractor(model)
    out_dir.mkdir(parents=True, exist_ok=True)
    segments = []
    previous: str | None = None
    for index, end in enumerate([*exits, len(hidden)]):
        output = hidden[end - 1] if end in exits else logits
        stop = {previous} if previous else set()
        inputs = required_graph_inputs(graph, [output], stop)
        sub = extractor.extract_model([*([previous] if previous else []), *inputs], [output])
        name = f"segment_{index}.onnx"
        large = sub.ByteSize() > 1_800_000_000
        onnx.save_model(sub, str(out_dir / name), save_as_external_data=large,
                        location=f"{name}.data" if large else None)
        segments.append({
            "file": name,
            "end_layer": end,
            "hidden_input": previous,
            "graph_inputs": inputs,
            "output": output,
        })
        previous = output
    description = {
        "layer_count": len(hidden),
        "hidden_size": width,
        "exit_layers": exits,
        "logits": logits,
        "segments": segments,
    }
    (out_dir / "segments.json").write_text(json.dumps(description, indent=2) + "\n", encoding="utf-8")
    return description


def hidden_size(graph: onnx.GraphProto) -> int:
    """Width of the hidden state: the row width of the token embedding matrix gathered by `input_ids`."""
    initializers = {tensor.name: tensor for tensor in graph.initializer}
    for node in graph.node:
        if node.op_type == "Gather" and node.input[1] == "input_ids" and node.input[0] in initializers:
            return int(initializers[node.input[0]].dims[-1])
    raise ValueError("graph has no token embedding lookup on input_ids")


def run_segments(out_dir: Path, feeds: dict) -> tuple[list, object]:
    """Run the segments in order on ONNX Runtime; returns the hidden state after every exit and the logits."""
    import onnxruntime as ort

    description = json.loads((out_dir / "segments.json").read_text(encoding="utf-8"))
    hidden_states = []
    state = None
    for spec in description["segments"]:
        session = ort.InferenceSession(str(out_dir / spec["file"]), providers=["CPUExecutionProvider"])
        inputs = {name: feeds[name] for name in spec["graph_inputs"]}
        if spec["hidden_input"]:
            inputs[spec["hidden_input"]] = state
        (state,) = session.run([spec["output"]], inputs)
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


def check(model_path: Path, out_dir: Path, feeds: dict, tolerance: float) -> float:
    """Largest absolute difference between segmented and monolithic outputs; raises above `tolerance`."""
    import numpy as np

    description = json.loads((out_dir / "segments.json").read_text(encoding="utf-8"))
    segment_hidden, segment_logits = run_segments(out_dir, feeds)
    reference_hidden, reference_logits = monolithic_outputs(model_path, description, feeds)
    worst = float(np.max(np.abs(segment_logits - reference_logits)))
    for ours, theirs in zip(segment_hidden, reference_hidden, strict=True):
        worst = max(worst, float(np.max(np.abs(ours - theirs))))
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
