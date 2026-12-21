"""Every benchmark configuration, by id. ark-api runs all of them (`ark_api.worker_config`), fp32 on the CPU."""
from __future__ import annotations

from typing import Any

# The NTDB operating point of Adaptive Inference: the benchmark's own (owner 2026-12-17); the runner's default was best_promote.
OPERATING_POINT = "best_latency_in_f1"

PUBLIC: dict[str, dict[str, Any]] = {
    "O1": {"title": "Wolf Edge", "l1": False, "wolf_model": "edge"},   # Ark with L1 off
    "O2": {"title": "Wolf Small", "l1": False, "wolf_model": "small"},  # quality only
    "O3": {"title": "Ark L1", "cuts": "calibrated"},
    "O4": {"title": "Ark L1 (fast) -> Wolf Edge", "cuts": "fast", "wolf_model": "edge"},
    "O5": {"title": "Ark L1 (wolf) -> Wolf Edge", "cuts": "wolf", "wolf_model": "edge"},
    "O6": {"title": "Ark L1 (standard) -> Wolf Edge", "cuts": "calibrated", "wolf_model": "edge"},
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

# Commercial: Ark with licensed extensions. Adaptive Inference brings Wolf Small's NTDB package, so its
# configuration runs L2 and Wolf Small.
COMMERCIAL: dict[str, dict[str, Any]] = {
    "E3p": {"title": "Smart Scan -> Runtime Engine", "l1": False, "wolf_model": "edge",
            "extensions": ["smart_scan", "runtime_engine"]},
    "E9": {"title": "Ark L1 (wolf) -> Smart Scan -> Runtime Engine", "cuts": "wolf", "wolf_model": "edge",
           "extensions": ["smart_scan", "runtime_engine"]},
    "E10p": {"title": f"Ark L1 (wolf) -> Smart Scan -> Adaptive Inference ({OPERATING_POINT}) -> Runtime Engine",
             "cuts": "wolf", "wolf_model": "small", "operating_point": OPERATING_POINT,
             "extensions": ["smart_scan", "adaptive_inference", "runtime_engine"]},
}

# What `gbench speed` measures, in this order, and the ones that also go through an AI gateway.
SPEED = ["O3", "O6", "O4", "O5", "O1", "E3p", "E9", "E10p"]
GATEWAY = ["O4", "O5", "O1"]

NOT_MEASURED = "Wolf Nano (Internal) has no ark-api path (it is not an extension), so it is not measured."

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


def resolve(text: str) -> str:
    """A configuration id from its id or its title, ignoring case: 'o2' or 'Wolf Small'."""
    for cid, base in ALL.items():
        if text.lower() in (cid.lower(), base["title"].lower()):
            return cid
    raise KeyError(f"unknown configuration {text!r}; `gbench list` shows the known ones")


def spec(config_id: str) -> dict[str, Any]:
    return {"id": config_id, **ALL[resolve(config_id)]}
