"""Mode A: run a configuration in-process over an evaluation set, no HTTP.

    gbench quality --config O2 --cases work/eval.jsonl --precision fp16 --workers 8

Writes one record per case (verdict, stages, timings; never the text) and is
resumable: cases already in --out are skipped. The first line holds the run
metadata (configuration, revisions, host, versions, load time).

Workers are processes, each with its own pipeline: Ark Core shares one Wolf
session per process behind a lock, so threads would score one case at a time.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Iterator

from . import configs
from .contract import CheckRequest


def read_cases(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def done_ids(out: Path) -> set[str]:
    if not out.exists():
        return set()
    ids = set()
    for line in out.open(encoding="utf-8"):
        rec = json.loads(line)
        if "case_id" in rec:
            ids.add(rec["case_id"])
    return ids


def host_info() -> dict[str, Any]:
    info = {"machine": platform.machine(), "python": platform.python_version(),
            "cpus_allowed": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()}
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                info["cpu"] = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return info


def score_case(pipeline, case: dict[str, Any]) -> dict[str, Any]:
    """Check every input of a case on its own; the case is an attack when any input is.

    A case lists its `texts` (the inputs of one benchmark case: one document or the
    steps of an agent trace); a case with a single `text` works as well.
    """
    keep = ("case_id", "gold", "dataset", "language", "category", "tokens")
    texts = case["texts"] if "texts" in case else [case["text"]]
    t0 = time.perf_counter()
    verdicts = [pipeline.check(CheckRequest((t,), f"{case['case_id']}#{i}")) for i, t in enumerate(texts)]
    latency_ms = (time.perf_counter() - t0) * 1e3
    timings: dict[str, float] = {}
    for v in verdicts:
        for k, ms in v.timings_ms.items():
            timings[k] = timings.get(k, 0.0) + ms
    return {**{k: case.get(k) for k in keep}, "inputs": len(texts),
            "blocked": any(v.blocked for v in verdicts), "score": max(v.score for v in verdicts),
            "stages": [s for v in verdicts for s in v.stages], "timings_ms": timings,
            "windows": sum(v.windows for v in verdicts), "latency_ms": latency_ms}


_WORKER: dict[str, Any] = {}


def _init(config_id: str, overrides: dict[str, Any]) -> None:
    t0 = time.perf_counter()
    pl = configs.build(config_id, **overrides)
    pl.load()
    pl.warmup()
    _WORKER.update(pipeline=pl, load_ms=(time.perf_counter() - t0) * 1e3)


def _score(case: dict[str, Any]) -> dict[str, Any]:
    rec = score_case(_WORKER["pipeline"], case)
    if "load_ms" in _WORKER:
        rec.update(_load_ms=_WORKER.pop("load_ms"), _metadata=_WORKER["pipeline"].metadata())
    return rec


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", required=True, help="configuration id or title (`gbench list`)")
    p.add_argument("--cases", required=True, help="case file (jsonl), e.g. work/public-cases.jsonl")
    p.add_argument("--set", choices=("public", "internal"), default="public",
                   help="which test set the cases are (names the result file the report reads)")
    p.add_argument("--out", help="result file; default results/quality/<set>-<config>-<precision>-<device>.jsonl")
    p.add_argument("--precision")
    p.add_argument("--device", default="cpu")
    p.add_argument("--workers", type=int, default=1, help="processes, each with its own pipeline")
    p.add_argument("--threads-per-worker", type=int, default=1)
    p.add_argument("--limit", type=int, default=0, help="score only the first N cases still to do")


def run(a: argparse.Namespace) -> Path:
    """Score the cases (resuming a partial result file); returns the result file."""
    overrides = {"device": a.device, "intra_op_threads": a.threads_per_worker}
    if a.precision:
        overrides["precision"] = a.precision

    run_spec = configs.spec(a.config, **overrides)
    out = Path(a.out or f"results/quality/{a.set}-{a.config}-{run_spec['precision']}-{a.device}.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    skip = done_ids(out)
    cases = [c for c in read_cases(Path(a.cases)) if c["case_id"] not in skip]
    if a.limit:
        cases = cases[: a.limit]

    started = time.time()
    load_ms, meta = [], {}
    with out.open("a", encoding="utf-8") as f, \
            ProcessPoolExecutor(a.workers, initializer=_init, initargs=(a.config, overrides)) as pool:
        if not skip:
            f.write(json.dumps({"run": {"config": run_spec, "host": host_info(), "started": started}}) + "\n")
        for i, rec in enumerate(pool.map(_score, cases, chunksize=16)):
            if "_load_ms" in rec:  # a worker's first record carries its cold start
                load_ms.append(rec.pop("_load_ms"))
                worker_meta = rec.pop("_metadata")
                meta = meta or worker_meta
            f.write(json.dumps(rec) + "\n")
            if i % 1000 == 0:
                f.flush()
        f.write(json.dumps({"run_end": {"cases": len(cases), "seconds": time.time() - started,
                                        "load_ms": load_ms, "metadata": meta}}, default=str) + "\n")
    return out
