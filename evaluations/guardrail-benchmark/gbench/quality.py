"""Detection quality of one configuration over a case file, through ark-api.

    gbench quality --config O5 --cases work/public-cases.jsonl

Starts the configuration's ark-api stack on 8 vCPU the way `gbench speed` does, posts the inputs of every case to
`/v1/scan/sync` (a case is an attack when any of its inputs is), writes one record per case without its texts to
results/quality/<config>.jsonl and prints the confusion counts overall, per data set, length band and language.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
from typing import Any

import aiohttp

from . import ark_api, metrics, suite

KEEP = ("case_id", "gold", "dataset", "language", "tokens")


async def score(url: str, key: str, cases: list[dict[str, Any]], clients: int) -> list[dict[str, Any]]:
    queue = iter(cases)
    records: list[dict[str, Any]] = []
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None)) as session:
        async def client() -> None:
            for case in queue:
                form = aiohttp.FormData(default_to_multipart=True)
                for text in case.get("texts") or [case["text"]]:
                    form.add_field("text", text)
                async with session.post(f"{url}/v1/scan/sync", data=form,
                                        headers={"authorization": f"Bearer {key}"}) as resp:
                    resp.raise_for_status()
                    action = ark_api.scan_action(await resp.json())[0]
                records.append({**{k: case.get(k) for k in KEEP}, "blocked": action == "block"})

        await asyncio.gather(*(client() for _ in range(clients)))
    return records


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", required=True, help="configuration id or title (`gbench list`)")
    p.add_argument("--cases", required=True, help="case file (jsonl), e.g. work/public-cases.jsonl")
    p.add_argument("--clients", type=int, default=16, help="requests in flight")


def run(a: argparse.Namespace) -> dict[str, Any]:
    cases = [json.loads(line) for line in Path(a.cases).open(encoding="utf-8") if line.strip()]
    out = suite.HERE / "results" / "quality"
    out.mkdir(parents=True, exist_ok=True)
    key = "bench-" + os.urandom(16).hex()
    stack = suite.start(suite.plan(a.config, 8, None), out / a.config, key)
    try:
        records = asyncio.run(score(f"http://localhost:{ark_api.PORT}", key, cases, a.clients))
    finally:
        stack.compose("down", "--remove-orphans", check=False)
    (out / f"{a.config}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    report = metrics.quality_report(records)
    print(json.dumps(report, indent=1))
    return report
