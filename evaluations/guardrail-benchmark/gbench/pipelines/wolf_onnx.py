"""O1/O2: Wolf Defender Edge or Small on standard ONNX Runtime, as on the model card."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import numpy as np

from ..contract import CheckRequest, Verdict
from .base import (THRESHOLD, TOKENIZER_FILES, WINDOW_CONTENT_TOKENS, Pipeline, Timer,
                   divide_before_sum, smoothmax_attack_probability, special_token_ids, windows)

ONNX_FILES = {
    "fp32": "onnx/onnx_fp32/model.onnx",
    "fp16": "onnx/onnx_fp16/model_fp16.onnx",
}
# On NVIDIA the fp32 export runs on the TensorRT EP, which casts to fp16 itself when asked. Every
# fp16 run uses the export with its mean pooling rewritten (`divide_before_sum`); fp32 runs the
# published file unchanged.
TRT_MIN_LEN, TRT_OPT_LEN, TRT_MAX_LEN = 2, 512, WINDOW_CONTENT_TOKENS + 2  # window + CLS + SEP


def onnx_file(spec: dict[str, Any]) -> str:
    cuda = spec.get("device") == "cuda"
    return ONNX_FILES["fp32" if cuda else spec.get("precision", "fp32")]


def tensorrt_provider(spec: dict[str, Any], input_names: set[str], hf_home: str) -> tuple[str, dict[str, str]]:
    """TensorRT EP options: engine and timing cache under HF_HOME, one [1, L] dynamic-shape profile."""
    precision = spec.get("precision", "fp32")
    name = f"{spec['repo'].replace('/', '--')}-{spec['revision']}-{precision}"
    cache = str(Path(hf_home) / "trt-cache" / name)
    names = [n for n in ("input_ids", "attention_mask") if n in input_names]

    def profile(length: int) -> str:
        return ",".join(f"{n}:1x{length}" for n in names)

    return "TensorrtExecutionProvider", {
        "trt_fp16_enable": str(precision == "fp16"),
        "trt_engine_cache_enable": "True", "trt_engine_cache_path": cache,
        "trt_timing_cache_enable": "True", "trt_timing_cache_path": cache,
        "trt_profile_min_shapes": profile(TRT_MIN_LEN),
        "trt_profile_opt_shapes": profile(TRT_OPT_LEN),
        "trt_profile_max_shapes": profile(TRT_MAX_LEN),
    }


def pooling_fixed(directory: Path, model_file: str, hf_home: str) -> Path:
    """The export with `divide_before_sum` applied, written once under HF_HOME."""
    import onnx

    out = Path(hf_home) / "patched" / directory.name / model_file.replace("/", "--")
    if not out.exists():
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(f".{os.getpid()}.tmp")
        onnx.save(divide_before_sum(onnx.load(str(directory / model_file))), str(tmp))
        tmp.replace(out)
    return out


class WolfOnnx(Pipeline):
    """spec keys: repo, revision, precision (fp32|fp16), device (cpu|cuda), intra_op_threads.

    device cuda runs the fp32 export on TensorRT (precision fp16 = TensorRT's fp16 mode)."""

    def load(self) -> None:
        import onnxruntime as ort
        from huggingface_hub import snapshot_download
        from tokenizers import Tokenizer

        cuda = self.spec.get("device") == "cuda"
        model_file = onnx_file(self.spec)
        directory = Path(snapshot_download(
            self.spec["repo"], revision=self.spec["revision"],
            allow_patterns=[*TOKENIZER_FILES, f"{Path(model_file).parent}/*"]))
        self.tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self.cls_id, self.sep_id = special_token_ids(directory, self.tokenizer)

        hf_home = os.environ.get("HF_HOME") or str(Path.home() / ".cache" / "huggingface")
        model_path = (pooling_fixed(directory, model_file, hf_home) if self.spec.get("precision") == "fp16"
                      else directory / model_file)
        options = ort.SessionOptions()
        threads = int(self.spec.get("intra_op_threads", 0))
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        options.add_session_config_entry("session.intra_op.allow_spinning", "0")
        providers: list[Any] = ["CPUExecutionProvider"]
        if cuda:
            names = {i.name for i in ort.InferenceSession(
                str(model_path), providers=["CPUExecutionProvider"]).get_inputs()}
            trt = tensorrt_provider(self.spec, names, hf_home)
            Path(trt[1]["trt_engine_cache_path"]).mkdir(parents=True, exist_ok=True)  # the EP does not
            providers = [trt, "CUDAExecutionProvider", *providers]
        self.session = ort.InferenceSession(str(model_path), options, providers=providers)
        if cuda and self.session.get_providers()[0] != "TensorrtExecutionProvider":
            raise RuntimeError(f"TensorRT requested but ONNX Runtime runs {self.session.get_providers()}")
        self.input_names = {i.name for i in self.session.get_inputs()}

    def window_logits(self, ids: list[int], timer: Timer) -> tuple[np.ndarray, int]:
        parts = windows(ids)
        logits = []
        with timer.stage("inference"):
            for part in parts:
                x = np.array([[self.cls_id, *part, self.sep_id]], dtype=np.int64)
                feed = {"input_ids": x, "attention_mask": np.ones_like(x)}
                feed = {k: v for k, v in feed.items() if k in self.input_names}
                logits.append(self.session.run(["logits"], feed)[0][0].astype(np.float32))
        return np.stack(logits), len(parts)

    def check(self, request: CheckRequest) -> Verdict:
        timer = Timer()
        with timer.stage("tokenize"):
            ids = self.tokenizer.encode(request.text, add_special_tokens=False).ids
        logits, n = self.window_logits(ids, timer)
        with timer.stage("pool"):
            score = smoothmax_attack_probability(logits)
        blocked = score > THRESHOLD
        return Verdict(
            action="block" if blocked else "allow", score=score, pipeline=self.id,
            stages=[{"name": "wolf", "ran": True, "decided": True, "windows": n, "tokens": len(ids)}],
            timings_ms=timer.ms, windows=n, tokens=len(ids), request_id=request.request_id)

    def metadata(self) -> dict[str, Any]:
        meta = super().metadata()
        meta["onnx_file"] = onnx_file(self.spec)
        meta["pooling"] = "divide_before_sum" if self.spec.get("precision") == "fp16" else "as published"
        if self.spec.get("device") == "cuda":
            meta["runtime"] = "tensorrt"
            meta["tensorrt_fp16"] = self.spec.get("precision") == "fp16"
        meta["providers"] = self.session.get_providers() if hasattr(self, "session") else None
        return meta
