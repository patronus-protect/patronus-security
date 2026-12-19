"""Standalone HTTP guardrail for configurations ark-api does not run (enterprise, bare Wolf),
speaking ark-api's request and answer shape.

    gbench service --config E1 --workers 4 --threads-per-worker 1

Endpoints: POST /v1/scan/sync (multipart `text` fields, one job each), GET /livez,
GET /readyz, GET /v1/info.
By default every request waits as long as it takes (the benchmark measures time); `--max-queue`
bounds the queue (503 beyond it) and `--timeout-ms` answers 504 after that long, when set.
Every answer carries its queue and inference times so the load generator can
split end-to-end latency into HTTP, queue and model time.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import queue
import threading
import time
from concurrent.futures import Future
from typing import Any

from aiohttp import web

from . import configs
from .contract import CheckRequest


class WorkerPool:
    """N threads, each with its own pipeline instance, fed from one bounded queue."""

    def __init__(self, config_id: str, workers: int, overrides: dict[str, Any], max_queue: int):
        self.jobs: queue.Queue = queue.Queue(maxsize=max_queue)
        self.config_id, self.workers, self.overrides = config_id, workers, overrides
        self.ready = threading.Event()
        self.load_ms: list[float] = []  # cold start per worker: load + warm-up
        self.busy = 0
        self.lock = threading.Lock()
        self.metadata: dict[str, Any] = {}
        self.error: str | None = None

    def start(self) -> None:
        started = threading.Barrier(self.workers + 1)
        for i in range(self.workers):
            threading.Thread(target=self._run, args=(i, started), daemon=True).start()
        started.wait()
        if self.error is None:
            self.ready.set()

    def _run(self, index: int, started: threading.Barrier) -> None:
        try:
            t0 = time.perf_counter()
            pipeline = configs.build(self.config_id, **self.overrides)
            pipeline.load()
            pipeline.warmup()
            with self.lock:
                self.load_ms.append((time.perf_counter() - t0) * 1e3)
                if index == 0:
                    self.metadata = pipeline.metadata()
        except Exception as exc:  # noqa: BLE001 - reported on /readyz
            self.error = f"{type(exc).__name__}: {exc}"
            started.wait()
            return
        started.wait()
        while True:
            request, enqueued, fut = self.jobs.get()
            start = time.perf_counter()
            with self.lock:
                self.busy += 1
            try:
                verdict = pipeline.check(request)
                verdict.timings_ms["queue"] = (start - enqueued) * 1e3
                verdict.timings_ms["service_total"] = (time.perf_counter() - enqueued) * 1e3
                fut.set_result(verdict)
            except Exception as exc:  # noqa: BLE001
                fut.set_exception(exc)
            finally:
                with self.lock:
                    self.busy -= 1

    def submit(self, request: CheckRequest) -> Future:
        fut: Future = Future()
        self.jobs.put_nowait((request, time.perf_counter(), fut))  # raises queue.Full
        return fut


def make_app(pool: WorkerPool, timeout_ms: int) -> web.Application:
    async def scan_sync(http: web.Request) -> web.Response:
        started = time.perf_counter()
        try:
            texts = [await part.text() async for part in await http.multipart()
                     if part.name != "config" and part.filename is None]
        except (ValueError, AssertionError, UnicodeDecodeError) as exc:
            return web.json_response({"error": f"invalid multipart body: {exc}"}, status=400)
        texts = [t for t in texts if t.strip()]
        if not texts:
            return web.json_response({"error": "no text"}, status=400)
        if not pool.ready.is_set():
            return web.json_response({"error": "not ready"}, status=503)
        try:
            futs = [pool.submit(CheckRequest((t,), str(i))) for i, t in enumerate(texts)]
        except queue.Full:
            return web.json_response({"error": "queue full"}, status=503)
        try:
            verdicts = await asyncio.wait_for(asyncio.gather(*map(asyncio.wrap_future, futs)),
                                              timeout_ms / 1e3 if timeout_ms else None)
        except asyncio.TimeoutError:
            return web.json_response({"error": "timeout"}, status=504)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": f"{type(exc).__name__}: {exc}"}, status=500)
        return web.json_response({"jobs": [v.to_scan_job(len(t.encode())) for v, t in zip(verdicts, texts)],
                                  "total_ms": (time.perf_counter() - started) * 1e3})

    async def livez(_: web.Request) -> web.Response:
        return web.Response(text="ok")

    async def readyz(_: web.Request) -> web.Response:
        if pool.error:
            return web.json_response({"ready": False, "error": pool.error}, status=500)
        status = 200 if pool.ready.is_set() else 503
        return web.json_response({"ready": pool.ready.is_set()}, status=status)

    async def info(_: web.Request) -> web.Response:
        return web.json_response({"config": pool.config_id, "workers": pool.workers,
                                  "load_ms": pool.load_ms, "queue_depth": pool.jobs.qsize(),
                                  "busy_workers": pool.busy, "metadata": pool.metadata},
                                 dumps=lambda o: json.dumps(o, default=str))

    app = web.Application(client_max_size=64 * 1024 * 1024)
    app.add_routes([web.post("/v1/scan/sync", scan_sync), web.get("/livez", livez),
                    web.get("/readyz", readyz), web.get("/v1/info", info)])
    return app


def add_arguments(p: argparse.ArgumentParser) -> None:
    env = os.environ.get
    p.add_argument("--config", default=env("GBENCH_CONFIG", "O2"))
    p.add_argument("--workers", type=int, default=int(env("GBENCH_WORKERS", "1")))
    p.add_argument("--threads-per-worker", type=int, default=int(env("GBENCH_THREADS", "1")))
    p.add_argument("--precision", default=env("GBENCH_PRECISION", "fp16"))
    p.add_argument("--device", default=env("GBENCH_DEVICE", "cpu"))
    p.add_argument("--max-queue", type=int, default=int(env("GBENCH_MAX_QUEUE", "0")),
                   help="0: unbounded")
    p.add_argument("--timeout-ms", type=int, default=int(env("GBENCH_TIMEOUT_MS", "0")),
                   help="0: no limit")
    p.add_argument("--port", type=int, default=int(env("GBENCH_PORT", "8000")))


def run(a: argparse.Namespace) -> None:
    pool = WorkerPool(a.config, a.workers, {"precision": a.precision, "device": a.device,
                                            "intra_op_threads": a.threads_per_worker}, a.max_queue)
    threading.Thread(target=pool.start, daemon=True).start()
    web.run_app(make_app(pool, a.timeout_ms), port=a.port, access_log=None)
