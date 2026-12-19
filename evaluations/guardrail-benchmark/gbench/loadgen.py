"""External load generator: a fixed number of clients send one fixed set of requests, each client its next
request as soon as its last one answered, until every request of the set is done (`--min-seconds`: the whole set again until the run has lasted that long).

    gbench loadgen --target ark --url http://ark:8000 --api-key $KEY \
        --workload workload.jsonl --concurrency 4 --requests 100 --out run.jsonl
    gbench loadgen --target openai --url http://aisix:3000 --api-key $KEY \
        --model mock --workload workload.jsonl --concurrency 16 --per-band 20 --out run.jsonl

The set is the same for every configuration (`--requests N`: N cases of the workload, the length bands in the
shares the workload has; `--per-band N`: N cases of every band), so requests/s (N / wall time) and tokens/s (the
set's tokens / the same wall time) describe the same work, and the run ends when the set is done, however long
that takes: no request is cut off or dropped. Every request is recorded, including errors (status 0, latency =
time until the client gave up). `action` (allow|block) is set when the service answered with a verdict.

Targets are the request shapes a service speaks: `ark` (ark-api's `/v1/scan/sync`, which the harness's
Python service speaks too) and `openai` (chat completions, used by the AI gateways of `gateways.py`; a gateway
that blocks answers with its `--block-status`). A new gateway needs a registry entry and its own folder, not a new target.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import random
import time
from pathlib import Path
from typing import Any

import aiohttp

from .ark_api import scan_action
from .metrics import speed_bucket


def ark_body(case: dict[str, Any], _: str, __: argparse.Namespace) -> dict[str, Any]:
    form = aiohttp.FormData(default_to_multipart=True)  # ark-api reads multipart only
    form.add_field("text", case["text"])
    return {"data": form}


def openai_body(case: dict[str, Any], request_id: str, args: argparse.Namespace) -> dict[str, Any]:
    return {"json": {"model": args.model, "messages": [{"role": "user", "content": case["text"]}],
                     "user": request_id}}


TARGETS = {
    "ark": ("/v1/scan/sync", ark_body),
    "openai": ("/v1/chat/completions", openai_body),
}


async def one(session: aiohttp.ClientSession, args: argparse.Namespace, case: dict[str, Any],
              index: int, t0: float) -> dict[str, Any]:
    path, body_fn = TARGETS[args.target]
    request_id = f"{args.run_id}-{index}"
    headers = {}
    if args.api_key:
        headers["authorization"] = f"Bearer {args.api_key}"
    sent = time.perf_counter()
    record = {"i": index, "request_id": request_id, "case_id": case.get("case_id"),
              "tokens": case.get("tokens"), "start_s": sent - t0}
    try:
        async with session.post(args.url.rstrip("/") + path, headers=headers,
                                **body_fn(case, request_id, args)) as resp:
            payload = await resp.read()
            record["status"] = resp.status
            if args.target == "ark" and resp.status == 200:
                record["action"], server_ms, record["decided_by"] = scan_action(json.loads(payload))
                record["timings_ms"] = {"service_total": server_ms}
            elif args.target == "openai":
                record["action"] = {200: "allow", args.block_status: "block"}.get(resp.status)
    except aiohttp.ClientError as exc:
        record["status"] = 0
        record["error"] = type(exc).__name__
    done = time.perf_counter()
    record["latency_ms"] = (done - sent) * 1e3
    return record


async def run_closed(args, cases, session) -> list[dict[str, Any]]:
    """`--concurrency` clients work through the set, in order, until it is done. With `--min-seconds` the whole
    set is repeated (a pass starts only when the last one is done) until the run has lasted that long; the
    requests are the same in every pass and each record carries its `pass`."""
    t0 = time.perf_counter()
    records: list[dict[str, Any]] = []
    passes = 0
    while passes == 0 or time.perf_counter() - t0 < args.min_seconds:
        counter = iter(range(len(cases)))

        async def client() -> None:
            for i in counter:
                record = await one(session, args, cases[i], passes * len(cases) + i, t0)
                record["pass"] = passes
                records.append(record)

        await asyncio.gather(*(client() for _ in range(args.concurrency)))
        passes += 1
    return records


def per_band_sample(cases: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    """The first n cases of every speed band, in workload order (already shuffled by the seed)."""
    taken: dict[str, int] = {}
    out = []
    for case in cases:
        band = speed_bucket(int(case["tokens"]))
        if taken.get(band, 0) < n:
            taken[band] = taken.get(band, 0) + 1
            out.append(case)
    return out


def fixed_set(cases: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    """n cases with every speed band in the share it has in the workload (largest remainder), the first ones of
    each band in workload order, interleaved in workload order: the same set for every configuration."""
    bands: dict[str, list[dict[str, Any]]] = {}
    for case in cases:
        bands.setdefault(speed_bucket(int(case["tokens"])), []).append(case)
    n = min(n, len(cases))
    exact = {b: n * len(v) / len(cases) for b, v in bands.items()}
    quota = {b: math.floor(x) for b, x in exact.items()}
    for b in sorted(exact, key=lambda b: exact[b] - quota[b], reverse=True)[:n - sum(quota.values())]:
        quota[b] += 1
    chosen = {id(c) for b, v in bands.items() for c in v[:quota[b]]}
    return [c for c in cases if id(c) in chosen]


def load_workload(path: Path, seed: int) -> list[dict[str, Any]]:
    cases = [json.loads(line) for line in path.open(encoding="utf-8") if line.strip()]
    if not cases:
        raise ValueError(f"{path} holds no cases")
    random.Random(seed).shuffle(cases)
    return cases


async def main_async(args) -> None:
    cases = load_workload(Path(args.workload), args.seed)
    cases = per_band_sample(cases, args.per_band) if args.per_band else fixed_set(cases, args.requests)
    timeout = aiohttp.ClientTimeout(total=None)   # no timeout anywhere: a request counts when it finishes
    connector = aiohttp.TCPConnector(limit=0, force_close=False)
    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        records = await run_closed(args, cases, session)
    meta = {k: v for k, v in vars(args).items() if k != "api_key"}
    with open(args.out, "w", encoding="utf-8") as out:
        out.write(json.dumps({"run": meta}) + "\n")
        for r in records:
            out.write(json.dumps(r) + "\n")


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--target", choices=sorted(TARGETS), required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--workload", required=True, help="jsonl with text, case_id, tokens")
    p.add_argument("--out", required=True)
    p.add_argument("--concurrency", type=int, default=1, help="clients")
    p.add_argument("--model", default="mock")
    p.add_argument("--api-key", default="")
    p.add_argument("--seed", type=int, default=20261216)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--requests", type=int, default=0, help="the set: this many cases, bands in the workload's shares")
    group.add_argument("--per-band", type=int, default=0, help="the set: this many cases of every length band")
    p.add_argument("--block-status", type=int, default=422, help="openai: the status a gateway blocks with")
    p.add_argument("--min-seconds", type=float, default=0,
                   help="repeat the whole set until the run has lasted this long (0: one pass)")
    p.add_argument("--run-id", default="run")


def run(a: argparse.Namespace) -> None:
    asyncio.run(main_async(a))
