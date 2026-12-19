"""ark-api as the standalone guardrail: worker and entrypoint configs for one CPU layout.

A layout is N ark-api workers (Compose replicas), each with a CPU quota and as many
ONNX Runtime threads, behind one `ark-api-entrypoint` with Redis -- the way ark-api
scales on one host (see ark-api/docker-compose.yml). Each worker runs ark-api's default
`l3_threads` (one per CPU of its quota) and the entrypoint sends it as many requests at
once (`max_inflight_per_worker` unset); `l3_threads` and `max_inflight_per_worker` set
them instead.

The worker pipeline is the in-process Ark Core configuration of the same id
(`pipelines.ark_core.scanner_config`) with L2 off, so ark-api runs the same
L1 -> Wolf cascade, plus a disabled decision cache: the workload repeats texts and
cache hits would not measure the models. Adaptive Inference (`execute_adaptive`) is Ark with its NTDB package
(L2 on, the dedicated Wolf Small package, fetched with the HF token the worker container gets) at the
configuration's operating point (`ntdb_operating_point` of the worker pipeline). Models live in the image's /data/models
(owned by its arkapi user), kept in a volume; configurations the image does not
carry are downloaded into it once.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from .pipelines.ark_core import scanner_config

PROJECT = "patronus-guardrail-bench"  # docker compose project name (deploy/docker-compose.yml)
PORT = 8000
# The entrypoint's waiting queue: its maximum, so overload shows as latency, not as 429s
# from the default queue of 64.
MAX_WAITING = 1024


def sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def worker_threads(cpus: float) -> int:
    """ONNX intra-op threads for a worker with this CPU quota (1.5 -> 2)."""
    return max(1, math.ceil(cpus))


def serves(spec: dict[str, Any]) -> bool:
    """Whether ark-api runs this configuration: the Ark Core ones and Adaptive Inference (Ark with its NTDB package).

    Adaptive Inference on the Runtime Engine runs in the Python service: the engine needs ONNX Runtime >= 1.31, which
    Ark loads only in the wheel built with `ort-dynamic`; ark-api links the bundled 1.28."""
    return spec.get("kind") == "ark_core" or (spec.get("entry") == "execute_adaptive"
                                              and spec.get("options", {}).get("runtime") != "prt")


NO_DEADLINE_MS = 86_400_000   # one day: in practice no L3 deadline


def worker_config(spec: dict[str, Any], cpus: float, worker_token: str,
                  l3_threads: int | None = None) -> dict[str, Any]:
    if not serves(spec):
        raise ValueError(f"{spec['id']}: ark-api runs the Ark Core configurations and Adaptive Inference only")
    shared = {"intra_op_threads": worker_threads(cpus), "cache_root": "/data/models", "download": "missing"}
    if spec.get("kind") == "ark_core":
        pipeline = scanner_config({**spec, **shared})
        pipeline.update(l2=False)
    else:   # Adaptive Inference: the layered NTDB package decides on L2, what it does not decide goes to Wolf
        pipeline = scanner_config({**spec, **shared, "cuts": "wolf", "wolf_model": spec["options"]["wolf"]})
        pipeline.update(l2=True, l3_strategy="dedicated", ntdb_operating_point=spec["options"]["operating_point"])
    # No L3 deadline: Ark degrades an L3 job after 15 s by default, the benchmark lets every request finish.
    pipeline.update(l3_categories=["injection"], cache={"memory_max_entries": 0},
                    l3_policy={"ttl_ms": {"injection": NO_DEADLINE_MS}})
    if l3_threads is not None:   # unset: ark-api's default, one L3 thread per CPU
        pipeline["l3_threads"] = l3_threads
    return {"server": {"bind": "0.0.0.0:8080", "max_upload_mb": 25},
            "auth": {"keys": [{"name": "entrypoint", "key_hash": "sha256:" + sha256(worker_token),
                               "categories": ["injection"], "default_categories": ["injection"]}]},
            "pipeline": pipeline}


def entrypoint_config(workers: int, client_key: str, worker_token: str,
                      max_inflight_per_worker: int | None = None) -> dict[str, Any]:
    # Unset max_inflight_per_worker: each worker gets as many requests at once as it has L3 threads.
    inflight = {} if max_inflight_per_worker is None else {"max_inflight_per_worker": max_inflight_per_worker}
    return {"server": {"bind": f"0.0.0.0:{PORT}"},
            "auth": {"keys": [{"name": "bench-client", "key_hash": sha256(client_key)}]},
            "gateway": {"redis_url": "redis://redis:6379/0", "worker_token": worker_token,
                        "retention_secs": 90, "max_waiting_requests": MAX_WAITING,
                        "worker_wait_secs": 0,   # wait for a free worker as long as it takes
                        "workers": [{"name": f"ark-api-{i}", "url": f"http://{PROJECT}-ark-api-{i}:8080"}
                                    for i in range(1, workers + 1)], **inflight}}


def write_layout(directory: Path, spec: dict[str, Any], workers: int, cpus: float,
                 client_key: str, worker_token: str, l3_threads: int | None = None,
                 max_inflight_per_worker: int | None = None) -> dict[str, str]:
    """Write worker.yaml and entrypoint.yaml (JSON is valid YAML); returns the Compose env."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "worker.yaml").write_text(json.dumps(worker_config(spec, cpus, worker_token, l3_threads), indent=1))
    (directory / "entrypoint.yaml").write_text(json.dumps(
        entrypoint_config(workers, client_key, worker_token, max_inflight_per_worker), indent=1))
    return {"ARK_LAYOUT_DIR": str(directory.resolve()), "ARK_WORKERS": str(workers),
            "ARK_WORKER_CPUS": str(cpus)}


def scan_action(payload: dict[str, Any]) -> tuple[str, float | None, list[str]]:
    """(allow|block, server total_ms, deciding layer per input) of a /v1/scan/sync answer:
    block if any input's injection decision detected an attack."""
    decisions = [d for job in payload["jobs"] for d in job["decision"] if d["module"] == "injection"]
    if len(decisions) != len(payload["jobs"]):
        raise ValueError("every job needs one injection decision")
    action = "block" if any(d["outcome"] == "detected" for d in decisions) else "allow"
    return action, payload.get("total_ms"), [d.get("decided_by", "") for d in decisions]
