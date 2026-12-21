"""ark-api as the guardrail of every speed run: worker and entrypoint configs for one CPU size.

One ark-api worker with all the guardrail's CPUs behind one `ark-api-entrypoint` with Redis, as
docs/how-to/deploy-http-api.md ("Use all cores of one machine") sets it up, at ark-api's defaults: L1/L2 queue
workers and L3 threads one per CPU, two ONNX threads per Wolf session and so one session per two CPUs, and the
gateway's submissions per worker its L3 threads. One long document runs its windows on all sessions and several
documents run side by side (research/architecture/ark-api-cpu-threads.md). `l3_threads` and
`max_inflight_per_worker` set those two instead; the suite leaves them unset.

The worker pipeline (`pipeline_config`) is the configuration's L1 -> Wolf cascade with L2 off and a disabled
decision cache: the workload repeats texts and cache hits would not measure the models. A commercial configuration adds its licensed extensions
(`configs.EXTENSIONS`), which the worker fetches with the HF token it gets and checks against the signed
licence mounted at LICENCE_FILE; with Adaptive Inference, whose package is Wolf Small's NTDB L2 package, L2 runs
at the configuration's operating point. Models live in the image's /data/models, kept in a volume.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import configs

PROJECT = "patronus-guardrail-bench"  # docker compose project name (deploy/docker-compose.yml)
PORT = 8000
# The entrypoint's waiting queue: its maximum, so overload shows as latency, not as 429s
# from the default queue of 64.
MAX_WAITING = 1024


def sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


LICENCE_FILE = "/licence/licence.json"   # where the worker container sees the licence (deploy/docker-compose.yml)


def pipeline_config(spec: dict[str, Any]) -> dict[str, Any]:
    """Ark's injection cascade of one configuration: L1 at its cuts (or off), then Wolf in fp32 when it has one."""
    config: dict[str, Any] = {"categories": ["injection"], "download": "missing", "execution_backend": "cpu",
                              "cache_root": "/data/models"}
    if spec.get("l1", True):
        config["cascade"] = {"modules": {"injection": {"l1_model": {"builtin": "instruction_injection",
                                                                     "cuts": spec["cuts"]}}}}
    else:
        config["l1"] = False
    if "wolf_model" in spec:
        config.update(max_level="l3", wolf={"model": spec["wolf_model"], "precision": "fp32"})
    else:
        config["max_level"] = "l1"
    return config


NO_DEADLINE_MS = 86_400_000   # one day: in practice no L3 deadline


def worker_config(spec: dict[str, Any], worker_token: str, l3_threads: int | None = None) -> dict[str, Any]:
    pipeline = pipeline_config(spec)   # ONNX threads: ark-api's default, two per Wolf session, one session per two CPUs
    extensions = spec.get("extensions", [])
    adaptive = "adaptive_inference" in extensions
    pipeline.update(l2=adaptive, l3_categories=["injection"], cache={"memory_max_entries": 0},
                    # No L3 deadline: Ark degrades an L3 job after 15 s by default, the benchmark lets every request finish.
                    l3_policy={"ttl_ms": {"injection": NO_DEADLINE_MS}})
    if l3_threads is not None:   # unset: ark-api's default, one L3 thread per CPU
        pipeline["l3_threads"] = l3_threads
    if adaptive:
        pipeline.update(l3_strategy="dedicated", ntdb_operating_point=spec["operating_point"])
    if extensions:
        pipeline.update(licence_file=LICENCE_FILE, extensions=[dict(configs.EXTENSIONS[e]) for e in extensions])
    return {"server": {"bind": "0.0.0.0:8080", "max_upload_mb": 25},
            "auth": {"keys": [{"name": "entrypoint", "key_hash": "sha256:" + sha256(worker_token),
                               "allowed_categories": ["injection"], "default_categories": ["injection"]}]},
            "pipeline": pipeline}


def entrypoint_config(client_key: str, worker_token: str,
                      max_inflight_per_worker: int | None = None) -> dict[str, Any]:
    # Unset max_inflight_per_worker: the worker gets as many requests at once as it has L3 threads.
    inflight = {} if max_inflight_per_worker is None else {"max_inflight_per_worker": max_inflight_per_worker}
    return {"server": {"bind": f"0.0.0.0:{PORT}"},
            "auth": {"keys": [{"name": "bench-client", "key_hash": sha256(client_key)}]},
            "gateway": {"redis_url": "redis://redis:6379/0", "worker_token": worker_token,
                        "retention_secs": 90, "max_waiting_requests": MAX_WAITING,
                        "worker_wait_secs": 0,   # wait for a free worker as long as it takes
                        "workers": [{"name": "ark-api-1", "url": f"http://{PROJECT}-ark-api-1:8080"}], **inflight}}


def write_layout(directory: Path, spec: dict[str, Any], client_key: str, worker_token: str,
                 l3_threads: int | None = None, max_inflight_per_worker: int | None = None) -> str:
    """Write worker.yaml and entrypoint.yaml (JSON is valid YAML); returns the directory for Compose."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "worker.yaml").write_text(json.dumps(worker_config(spec, worker_token, l3_threads), indent=1))
    (directory / "entrypoint.yaml").write_text(json.dumps(entrypoint_config(client_key, worker_token, max_inflight_per_worker),
                                                          indent=1))
    return str(directory.resolve())


def scan_action(payload: dict[str, Any]) -> tuple[str, float | None, list[str]]:
    """(allow|block, server total_ms, deciding layer per input) of a /v1/scan/sync answer:
    block if any input's injection decision detected an attack."""
    decisions = [d for job in payload["jobs"] for d in job["decision"] if d["module"] == "injection"]
    if len(decisions) != len(payload["jobs"]):
        raise ValueError("every job needs one injection decision")
    action = "block" if any(d["outcome"] == "detected" for d in decisions) else "allow"
    return action, payload.get("total_ms"), [d.get("decided_by", "") for d in decisions]
