"""Ark Core L1, then a licensed chain for what L1 does not decide.

    Ark L1 (wolf) -> Smart Scan -> Runtime Engine
    Ark L1 (wolf) -> Smart Scan -> Adaptive Inference (best_latency_in_f1)

Ark Core's L1 at the `wolf` cuts decides what it can: a text it detects is blocked, a text it clears is
allowed. A text it promotes goes whole to the licensed Smart Scan and from there to the end piece, which is the
configuration `end` (E3p, E8) run as it is. ark-api cannot run Smart Scan, so this chain runs in the harness's
Python service. L1 is Ark Core's scanner with its Wolf swapped for a graph that answers at once (same tokenizer
and files, so L1 cuts the chunks as it does in front of Wolf): the promotion is the real one of O5 on the same
text, and L1's time does not include a Wolf pass the chain does not make.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from .. import configs
from ..contract import CheckRequest, Verdict
from .ark_core import scanner_config, verdict_from_report
from .base import Pipeline, Timer
from .wolf_onnx import ONNX_FILES


def stub_wolf_model(precision: str):
    """An ONNX graph with Wolf's inputs and output whose logits are 0 for every text, at no cost."""
    from onnx import TensorProto, helper

    dtype = TensorProto.FLOAT16 if precision == "fp16" else TensorProto.FLOAT
    shape = ["batch", "sequence"]
    nodes = [helper.make_node("Cast", ["attention_mask"], ["mask"], to=dtype),
             helper.make_node("ReduceMax", ["mask", "axis"], ["longest"], keepdims=0),
             helper.make_node("Mul", ["longest", "zero"], ["logit"]),
             helper.make_node("Unsqueeze", ["logit", "axis"], ["column"]),
             helper.make_node("Concat", ["column", "column"], ["logits"], axis=1)]
    graph = helper.make_graph(
        nodes, "stub-wolf",
        [helper.make_tensor_value_info(n, TensorProto.INT64, shape) for n in ("input_ids", "attention_mask")],
        [helper.make_tensor_value_info("logits", dtype, ["batch", 2])],
        [helper.make_tensor("axis", TensorProto.INT64, [1], [1]), helper.make_tensor("zero", dtype, [], [0.0])])
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 18)])
    model.ir_version = 9
    return model


def stub_wolf_root(spec: dict[str, Any]) -> Path:
    """A cache root holding Wolf's prepared files (read from the real cache root, which Ark Core fills on
    first use) with the model swapped for `stub_wolf_model`."""
    import onnx

    root, model = Path(spec["cache_root"]), spec["wolf_model"]
    name, precision = f"wolf/wolf-defender-{model}", spec.get("precision", "fp16")
    real = root / name
    if not real.is_dir():  # Ark Core downloads and prepares Wolf the first time a scanner loads it
        from patronus_ark_core import Scanner
        Scanner(scanner_config(spec))
    stub = root / f"stub-{precision}" / name
    (stub / Path(ONNX_FILES[precision]).parent).mkdir(parents=True, exist_ok=True)
    for f in real.iterdir():
        if f.is_file() and not (stub / f.name).exists():
            (stub / f.name).symlink_to(f)
    path = stub / ONNX_FILES[precision]
    if not path.exists():
        onnx.save(stub_wolf_model(precision), str(path))
    return root / f"stub-{precision}"


_PREPARE = threading.Lock()   # the workers of the service load at the same time; the first one downloads and prepares Wolf's files


class L1Stage:
    """Ark Core's cascade for `injection` with the stubbed Wolf: its real L1 promotion."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec

    def load(self) -> None:
        from patronus_ark_core import Scanner

        with _PREPARE:
            root = stub_wolf_root(self.spec)
            self.scanner = Scanner(scanner_config({**self.spec, "cache_root": str(root), "download": "never"}))

    def measure(self, text: str) -> dict[str, Any]:
        """Whether L1 promotes the text to Wolf and, if not, what it decided."""
        report = self.scanner.scan(text)
        verdict = verdict_from_report(report, "", "", Timer())
        promotes = any(s["name"] == "wolf" for s in verdict.stages)
        decision = next(d for d in report["decision"] if d["module"] == "injection")
        return {"promotes": promotes, "outcome": "promoted" if promotes else ("detected" if verdict.blocked else "clear"),
                "decided_by": decision["decided_by"]}


class L1Chain(Pipeline):
    """spec keys: l1 (the Ark Core configuration whose L1 runs first), end (the configuration a promoted text
    goes to), cache_root, precision, device, intra_op_threads."""

    def load(self) -> None:
        threads = {k: self.spec[k] for k in ("intra_op_threads",) if k in self.spec}
        cache_root = os.path.join(os.environ.get("HF_HOME", os.path.expanduser("~/.cache")), "ark-core")
        self.l1 = L1Stage({**configs.spec(self.spec["l1"], precision="fp32", **threads), "cache_root": cache_root})
        self.l1.load()
        self.end = configs.build(self.spec["end"], **{k: self.spec[k] for k in ("precision", "device", *threads) if k in self.spec})
        self.end.load()

    def check(self, request: CheckRequest) -> Verdict:
        timer = Timer()
        with timer.stage("l1"):
            l1 = self.l1.measure(request.text)
        stage = {"name": "l1", "ran": True, "decided": not l1["promotes"], "decided_by": l1["decided_by"]}
        if not l1["promotes"]:
            blocked = l1["outcome"] == "detected"
            return Verdict(action="block" if blocked else "allow", score=1.0 if blocked else 0.0, pipeline=self.id,
                           stages=[stage], timings_ms=timer.ms, request_id=request.request_id)
        verdict = self.end.check(request)
        verdict.pipeline = self.id
        verdict.stages = [stage, *verdict.stages]
        verdict.timings_ms = {**timer.ms, **verdict.timings_ms}
        return verdict

    def metadata(self) -> dict[str, Any]:
        return {**super().metadata(), "end": self.end.metadata()}
