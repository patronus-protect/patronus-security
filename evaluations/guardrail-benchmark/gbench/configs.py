"""Every benchmark configuration, by id. One table, used by every execution path.

Wolf revisions are the ones Ark Core pins (ark-core/src/wolf/models.rs), so the
plain-ONNX runs (O1/O2) and the cascades (O4/O5) read the same weights.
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
    "O1": {"kind": "wolf_onnx", "title": "Wolf Edge", **WOLF["edge"]},
    "O2": {"kind": "wolf_onnx", "title": "Wolf Small", **WOLF["small"]},
    "O3": {"kind": "ark_core", "title": "Ark L1", "cuts": "calibrated"},
    "O4": {"kind": "ark_core", "title": "Ark L1 (fast) -> Wolf Edge", "cuts": "fast",
           "wolf_model": "edge"},
    "O5": {"kind": "ark_core", "title": "Ark L1 (wolf) -> Wolf Edge", "cuts": "wolf",
           "wolf_model": "edge"},
    "O6": {"kind": "ark_core", "title": "Ark L1 (standard) -> Wolf Edge", "cuts": "calibrated",
           "wolf_model": "edge"},
}

# Enterprise: only the entry point name and pass-through options live here.
# What each entry point runs is defined in the licensed repository.
ENTERPRISE: dict[str, dict[str, Any]] = {
    "E1": {"kind": "enterprise", "title": "Runtime Engine", "entry": "execute_prt",
           "options": {"wolf": "edge"}, "devices": ["cpu"], "precisions": ["fp32"]},
    "E1s": {"kind": "enterprise", "title": "Runtime Engine (Wolf Small)", "entry": "execute_prt",
            "options": {"wolf": "small"}, "devices": ["cpu"], "precisions": ["fp32"]},
    "E2": {"kind": "enterprise", "title": "Wolf Nano (Internal)", "entry": "execute_d4",
           "options": {}, "devices": ["cpu", "cuda"]},
    "E2le": {"kind": "enterprise", "title": "Wolf Nano LE (Internal)", "entry": "execute_d4",
             "options": {"engine": "le"}, "devices": ["cpu"], "precisions": ["fp32"]},
    # Wolf Nano's CPU engine, fp32, AVX2 build: faster than the AVX-512 build
    # on the c7i hosts (2026-12-18), with the same scores.
    "E2c": {"kind": "enterprise", "title": "Wolf Nano (Internal), AVX2 build", "entry": "execute_d4",
            "options": {"engine": "cpu", "build": "x86-64-v3"}, "devices": ["cpu"], "precisions": ["fp32"]},
    "E3": {"kind": "enterprise", "title": "Smart Scan -> Wolf Edge", "entry": "execute_smart_scan",
           "options": {"wolf": "edge"}, "devices": ["cpu", "cuda"]},
    "E4": {"kind": "enterprise", "title": "Smart Scan -> Wolf Small", "entry": "execute_smart_scan",
           "options": {"wolf": "small"}, "devices": ["cpu", "cuda"]},
    "E5": {"kind": "enterprise", "title": "Smart Scan -> Wolf Nano (Internal)", "entry": "execute_smart_scan",
           "options": {"model": "d4"}, "devices": ["cpu", "cuda"]},
    "E5le": {"kind": "enterprise", "title": "Smart Scan -> Wolf Nano LE (Internal)", "entry": "execute_smart_scan",
             "options": {"model": "d4", "engine": "le"}, "devices": ["cpu"], "precisions": ["fp32"]},
    "E7": {"kind": "enterprise", "title": f"Adaptive Inference ({OPERATING_POINT})", "entry": "execute_adaptive",
           "options": {"wolf": "small", "operating_point": OPERATING_POINT}, "devices": ["cpu", "cuda"]},
    "E8": {"kind": "enterprise", "title": f"Smart Scan -> Adaptive Inference ({OPERATING_POINT})",
           "entry": "execute_smart_scan", "options": {"model": "adaptive", "operating_point": OPERATING_POINT},
           "devices": ["cpu", "cuda"]},
    "E7p": {"kind": "enterprise", "title": f"Adaptive Inference ({OPERATING_POINT}) -> Runtime Engine",
            "entry": "execute_adaptive", "options": {"wolf": "small", "operating_point": OPERATING_POINT, "runtime": "prt"},
            "devices": ["cpu"], "precisions": ["fp32"]},
    "E8p": {"kind": "enterprise", "title": f"Smart Scan -> Adaptive Inference ({OPERATING_POINT}) -> Runtime Engine",
            "entry": "execute_smart_scan",
            "options": {"model": "adaptive", "operating_point": OPERATING_POINT, "runtime": "prt"},
            "devices": ["cpu"], "precisions": ["fp32"]},
    # The results measured before the operating point changed (the runner's default was best_promote).
    "E7bp": {"kind": "enterprise", "title": "Adaptive Inference (best_promote)", "entry": "execute_adaptive",
             "options": {"wolf": "small", "operating_point": "best_promote"}, "devices": ["cpu", "cuda"]},
    "E8bp": {"kind": "enterprise", "title": "Smart Scan -> Adaptive Inference (best_promote)",
             "entry": "execute_smart_scan", "options": {"model": "adaptive", "operating_point": "best_promote"},
             "devices": ["cpu", "cuda"]},
    "E3p": {"kind": "enterprise", "title": "Smart Scan -> Runtime Engine",
            "entry": "execute_smart_scan", "options": {"wolf": "edge", "runtime": "prt"}, "devices": ["cpu"],
            "precisions": ["fp32"]},
    "E4p": {"kind": "enterprise", "title": "Smart Scan -> Runtime Engine (Wolf Small)",
            "entry": "execute_smart_scan", "options": {"wolf": "small", "runtime": "prt"}, "devices": ["cpu"],
            "precisions": ["fp32"]},
    # Ark Core L1 first (its promotion is O5's), a promoted text goes whole to Smart Scan and its end piece.
    "E9": {"kind": "chain", "title": "Ark L1 (wolf) -> Smart Scan -> Runtime Engine", "l1": "O5", "end": "E3p",
           "devices": ["cpu"], "precisions": ["fp32"]},
    "E10": {"kind": "chain", "title": f"Ark L1 (wolf) -> Smart Scan -> Adaptive Inference ({OPERATING_POINT})",
            "l1": "O5", "end": "E8", "devices": ["cpu"], "precisions": ["fp32"]},
    "E10p": {"kind": "chain",
             "title": f"Ark L1 (wolf) -> Smart Scan -> Adaptive Inference ({OPERATING_POINT}) -> Runtime Engine",
             "l1": "O5", "end": "E8p", "devices": ["cpu"], "precisions": ["fp32"]},
}

# What `gbench speed` measures, in this order (fp32 on the CPU), and the ones that also go through an AI gateway:
# Ark L1 (fast) -> Wolf Edge, Ark L1 (wolf) -> Wolf Edge and Wolf Edge alone.
SPEED = ["O3", "O6", "O4", "O5", "E7", "E7p", "E3p", "E8", "E2c", "E9", "E10", "E10p", "O1"]
GATEWAY = ["O4", "O5", "O1"]

# Quality is measured in fp16 (owner 2026-12-16). The Runtime Engine computes in
# fp32 only, so its configurations run fp32; the fp32-released paths (Smart Scan,
# Adaptive Inference) run both, plus a verdict-agreement check between the two.

# Combinations that are not run, and why (shown in the compatibility matrix).
UNSUPPORTED = {
    "E6": "Wolf Edge + Adaptive Inference: no NTDB package exists for Wolf Edge.",
    "*+prt@cuda": "The Runtime Engine runs on the CPU only.",
    "Ark fp16@cuda": "Ark and Ark Core load Wolf's published fp16 export, whose mean pooling overflows in fp16 on GPUs "
                     "(windows over ~1,580 tokens); the harness rewrites the pooling for its own Wolf runs, Ark runs fp32 "
                     "on GPUs until the export is fixed.",
    "Wolf Nano LE (Internal) int8": "The LE engine's int8 path is not decision-equivalent to the Wolf Nano model (|dp| up to 0.45); fp32 only.",
}

ALL = {**PUBLIC, **ENTERPRISE}

# Every report has the same two parts (owner 2026-12-17): the public configurations and the commercial ones.
PARTS = {
    "mit": ("MIT", "Ark Core, Wolf Edge and Wolf Small are MIT licensed; ark-api, which serves the Ark configurations, "
                   "is Patronus' API server for Ark."),
    "commercial": ("Commercial", "Smart Scan, the Runtime Engine, Adaptive Inference and Wolf Nano (Internal) need a "
                                 "commercial licence; their packages come from the licensed Hugging Face repository."),
}


def part(config_id: str) -> str:
    """The report part of a configuration: 'mit' for the public ones, 'commercial' for the licensed ones."""
    return "mit" if config_id in PUBLIC else "commercial"


def wolf_inside_ark(base: dict[str, Any]) -> bool:
    return ((base["kind"] == "ark_core" and "wolf_model" in base) or base.get("entry") == "execute_adaptive"
            or base.get("options", {}).get("model") == "adaptive")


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
    if s["kind"] == "enterprise":
        from .pipelines.enterprise import Enterprise
        return Enterprise(s)
    if s["kind"] == "chain":
        from .pipelines.chain import L1Chain
        return L1Chain(s)
    raise ValueError(f"unknown kind {s['kind']!r}")
