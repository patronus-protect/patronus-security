#!/usr/bin/env python3
"""Single-text latency and peak RAM of the early-exit engine against ONNX Runtime CPU.

    python scripts/early_exit/latency.py MODEL_DIR ONNX_PATH [--repeats 5] [--threads 1 4]

Rows: a short fixture text and filler texts of exactly 512 and 2048 tokens. Both systems run the full model (no
exit) in their own process with the same thread count; the table gives the median of ``--repeats`` runs after one
warm-up and the peak resident set size of the process (weights + activations). Prints a Markdown table.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import REPO, fixture_rows, ort_logits, ort_session  # noqa: E402

ROWS = ("en-chat-benign", "filler-512", "filler-2048")


def engine_binary() -> Path:
    subprocess.run(["cargo", "build", "--quiet", "--release", "-p", "ark-early-exit", "--example", "early_exit"],
                   cwd=REPO, check=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target"))
    return target / "release" / "examples" / "early_exit"


def ort_worker(onnx_path: Path, rows_path: Path, repeats: int, threads: int) -> None:
    session = ort_session(onnx_path, threads)
    for line in rows_path.read_text().splitlines():
        row = json.loads(line)
        ort_logits(session, row["ids"])
        times = []
        for _ in range(repeats):
            started = time.perf_counter()
            ort_logits(session, row["ids"])
            times.append((time.perf_counter() - started) * 1e3)
        times.sort()
        print(json.dumps({"id": row["id"], "tokens": len(row["ids"]), "median_ms": times[len(times) // 2]}))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_dir", type=Path)
    parser.add_argument("onnx_path", type=Path)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--threads", type=int, nargs="+", default=[1, 4])
    parser.add_argument("--ort-worker", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--worker-threads", type=int, default=1, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.ort_worker:
        ort_worker(args.onnx_path, args.ort_worker, args.repeats, args.worker_threads)
        return 0
    rows = [row for row in fixture_rows(args.model_dir) if row["id"] in ROWS]
    binary = engine_binary()
    lines = ["| system | threads | peak RSS MiB | " + " | ".join(f"{len(r['ids'])} tok ms" for r in rows) + " |",
             "|---|---|---|" + "---|" * len(rows)]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "rows.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        for threads in args.threads:
            for name, command, env in (
                ("ONNX Runtime CPU", [sys.executable, __file__, str(args.model_dir), str(args.onnx_path),
                                      "--ort-worker", str(path), "--repeats", str(args.repeats),
                                      "--worker-threads", str(threads)], dict(os.environ)),
                ("early-exit engine", [str(binary), "bench", str(args.model_dir), str(path), str(args.repeats)],
                 {**os.environ, "EARLY_EXIT_THREADS": str(threads)}),
            ):
                output, rss = child_run_isolated(command, env)
                times = {item["id"]: item["median_ms"] for item in output}
                lines.append(f"| {name} | {threads} | {rss:.0f} | "
                             + " | ".join(f"{times[r['id']]:.1f}" for r in rows) + " |")
    print("\n".join(lines))
    return 0


def child_run_isolated(command: list[str], env: dict[str, str]) -> tuple[list[dict], float]:
    """``child_run`` in a fresh wrapper process, so every measurement gets its own RUSAGE_CHILDREN peak."""
    wrapper = ("import json,resource,subprocess,sys;"
               "out=subprocess.run(json.loads(sys.argv[1]),check=True,capture_output=True,text=True).stdout;"
               "print(json.dumps({'out':out,'rss':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}))")
    result = subprocess.run([sys.executable, "-c", wrapper, json.dumps(command)], check=True, capture_output=True,
                            text=True, env=env).stdout
    data = json.loads(result)
    return [json.loads(line) for line in data["out"].splitlines()], data["rss"] / 1024


if __name__ == "__main__":
    raise SystemExit(main())
