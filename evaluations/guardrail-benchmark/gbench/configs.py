"""Every benchmark configuration, by id. One table, used by every execution path.

Wolf revisions are the ones Ark Core pins (ark-core/src/wolf/models.rs), so the
plain-ONNX run (O2) and Ark's runs read the same weights.
"""
from __future__ import annotations

from typing import Any

WOLF = {
    "edge": {"repo": "patronus-studio/wolf-defender-prompt-injection-edge",
             "revision": "a2fbe150749c769a699e9a8c4654916cfb18e5c2"},
    "small": {"repo": "patronus-studio/wolf-defender-prompt-injection-small",
              "revision": "e3749b44a0f85268347cdfb6818f4ef39e8ff203"},
}

# The NTDB operating point of Adaptive Inference: the benchmark's own (owner 2026-12-17); the runner's default was best_promote.
OPERATING_POINT = "best_latency_in_f1"

PUBLIC: dict[str, dict[str, Any]] = {
    "O1": {"kind": "ark_core", "title": "Wolf Edge", "l1": False, "wolf_model": "edge"},   # Ark Core with L1 off
    "O2": {"kind": "wolf_onnx", "title": "Wolf Small", **WOLF["small"]},
    "O3": {"kind": "ark_core", "title": "Ark L1", "cuts": "calibrated"},
    "O4": {"kind": "ark_core", "title": "Ark L1 (fast) -> Wolf Edge", "cuts": "fast",
           "wolf_model": "edge"},
    "O5": {"kind": "ark_core", "title": "Ark L1 (wolf) -> Wolf Edge", "cuts": "wolf",
           "wolf_model": "edge"},
    "O6": {"kind": "ark_core", "title": "Ark L1 (standard) -> Wolf Edge", "cuts": "calibrated",
           "wolf_model": "edge"},
}

# The licensed extensions ark-api loads (`extensions:` with a signed `licence_file`), pinned to the commits measured.
EXTENSIONS = {
    "smart_scan": {"repo": "patronus-studio/patronus-smart-scan",
                   "revision": "1fddb2f22aac09b53e9f722c51a43ca009e74a92"},
    "adaptive_inference": {"repo": "patronus-studio/patronus-adaptive-inference",   # package v7 (layered_exit_v2)
                           "revision": "1f15bc25a8f41914fe67468ed1a262baa22ae06a"},
    "runtime_engine": {"repo": "patronus-studio/patronus-runtime-engine",
                       "revision": "eddda350ed8b47be6729ae0ffc2a71fd3d56dc22"},
}

# Commercial: Ark with licensed extensions, served only by ark-api (`gbench speed`). Adaptive Inference brings
# Wolf Small's NTDB package, so its configuration runs L2 and Wolf Small.
COMMERCIAL: dict[str, dict[str, Any]] = {
    "E3p": {"kind": "ark", "title": "Smart Scan -> Runtime Engine", "l1": False, "wolf_model": "edge",
            "extensions": ["smart_scan", "runtime_engine"], "devices": ["cpu"], "precisions": ["fp32"]},
    "E9": {"kind": "ark", "title": "Ark L1 (wolf) -> Smart Scan -> Runtime Engine", "cuts": "wolf",
           "wolf_model": "edge", "extensions": ["smart_scan", "runtime_engine"], "devices": ["cpu"], "precisions": ["fp32"]},
    "E10p": {"kind": "ark",
             "title": f"Ark L1 (wolf) -> Smart Scan -> Adaptive Inference ({OPERATING_POINT}) -> Runtime Engine",
             "cuts": "wolf", "wolf_model": "small", "operating_point": OPERATING_POINT,
             "extensions": ["smart_scan", "adaptive_inference", "runtime_engine"], "devices": ["cpu"], "precisions": ["fp32"]},
}

# What `gbench speed` measures through ark-api, in this order (fp32 on the CPU), and the ones that also go through an AI gateway:
# Ark L1 (fast) -> Wolf Edge, Ark L1 (wolf) -> Wolf Edge and Wolf Edge alone.
SPEED = ["O3", "O6", "O4", "O5", "O1", "E3p", "E9", "E10p"]
GATEWAY = ["O4", "O5", "O1"]

# Quality is measured in fp16 (owner 2026-12-16); Ark runs Wolf fp32 on GPUs (UNSUPPORTED).

# Combinations that are not run, and why (shown in the compatibility matrix).
UNSUPPORTED = {
    "Ark fp16@cuda": "Ark and Ark Core load Wolf's published fp16 export, whose mean pooling overflows in fp16 on GPUs "
                     "(windows over ~1,580 tokens); the harness rewrites the pooling for its own Wolf runs, Ark runs fp32 "
                     "on GPUs until the export is fixed.",
    "Wolf Nano (Internal)": "has no ark-api path (it is not an extension), so it is not measured.",
}

ALL = {**PUBLIC, **COMMERCIAL}

# Every report has the same two parts (owner 2026-12-17): the public configurations and the commercial ones.
PARTS = {
    "mit": ("MIT", "Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, "
                   "is Patronus' API server for Ark."),
    "commercial": ("Commercial", "Smart Scan, the Runtime Engine and Adaptive Inference need a commercial licence: "
                                 "ark-api loads them as signed extensions from their licensed Hugging Face repositories."),
}


def part(config_id: str) -> str:
    """The report part of a configuration: 'mit' for the public ones, 'commercial' for the licensed ones."""
    return "mit" if config_id in PUBLIC else "commercial"


def wolf_inside_ark(base: dict[str, Any]) -> bool:
    return base["kind"] in ("ark_core", "ark") and "wolf_model" in base


def runs(config_id: str) -> dict[str, list[str]]:
    """The precisions a configuration runs in, per device (the first one is the default)."""
    base = ALL[config_id]
    out = {}
    for device in base.get("devices", ["cpu", "cuda"]):
        precisions = base.get("precisions", ["fp16", "fp32"])
        if device == "cuda" and wolf_inside_ark(base):
            precisions = [p for p in precisions if p != "fp16"]  # UNSUPPORTED["Ark fp16@cuda"]
        out[device] = precisions
    return out


def resolve(text: str) -> str:
    """A configuration id from its id or its title, ignoring case: 'o2' or 'Wolf Small'."""
    for cid, base in ALL.items():
        if text.lower() in (cid.lower(), base["title"].lower()):
            return cid
    raise KeyError(f"unknown configuration {text!r}; `gbench list` shows the known ones")


def spec(config_id: str, **overrides: Any) -> dict[str, Any]:
    """The run spec of one configuration with run settings (precision, device, threads)."""
    if config_id not in ALL:
        raise KeyError(f"unknown configuration {config_id!r}; known: {sorted(ALL)}")
    base = ALL[config_id]
    device = overrides.get("device", "cpu")
    if device not in runs(config_id):
        raise ValueError(f"{config_id} does not run on {device}")
    precisions = runs(config_id)[device]
    out = {"id": config_id, **base, **overrides}
    out.setdefault("precision", precisions[0])
    out.setdefault("device", "cpu")
    if out["precision"] not in precisions:
        raise ValueError(f"{config_id} runs only in {precisions}, not {out['precision']}")
    return out


def build(config_id: str, **overrides: Any):
    s = spec(config_id, **overrides)
    if s["kind"] == "wolf_onnx":
        from .pipelines.wolf_onnx import WolfOnnx
        return WolfOnnx(s)
    if s["kind"] == "ark_core":
        from .pipelines.ark_core import ArkCore
        return ArkCore(s)
    if s["kind"] == "ark":
        raise ValueError(f"{config_id} runs only in ark-api, with its licensed extensions (`gbench speed`)")
    raise ValueError(f"unknown kind {s['kind']!r}")
