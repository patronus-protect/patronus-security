#!/usr/bin/env python3
"""Measure the early-exit L3 encoder on one ONNX Runtime execution provider against the monolithic session.

    python scripts/l3_early_exit/device_benchmark.py PROVIDER --model MODEL.onnx --segments SEGMENTS_DIR \
        --ntdb-package NTDB_PACKAGE_DIR [--out results.jsonl] [--dry-run]

PROVIDER is `cpu`, `cuda`, `rocm`, `directml` or `coreml`. The script builds
`rust/dev/l3_early_exit_benchmark.rs` with the provider's Cargo feature and runs one process per cell
(tokens x batch), one after another, each under a resident-memory guard: p50 / p95 / mean per text and
throughput at the forced exit rates 0 / 30 / 60 / 90 % (rate 0 twice: heads scoring without firing, and exits
off), batch 1 / 8 / 32 / 128, against the monolithic session of the same model on the same provider. Both
systems run on the device path (`SegmentedEncoder::load_on_device`: IO binding, hidden state on the device),
and the exit heads decide on the device too: SEGMENTS_DIR must carry the NTDB head compiled by
`exit_head_onnx.py` from the same package, so only the decisions come back to the host.
`--dry-run` runs a small matrix on the CPU provider to check the pipeline end to end. The JSON lines go to
`--out`; a Markdown table goes to stdout.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FEATURES = {
    "cpu": [],
    "cuda": ["onnx-cuda"],
    "rocm": ["onnx-rocm"],
    "directml": ["onnx-directml"],
    "coreml": ["onnx-coreml"],
}
RATES = (0, 30, 60, 90)
FULL = {"lengths": (512, 1024, 2048), "batches": (1, 8, 32, 128), "texts": 128, "rounds": 2}
DRY_RUN = {"lengths": (64,), "batches": (1, 8), "texts": 8, "rounds": 1}


def build_command(provider: str) -> list[str]:
    features = ",".join(["l3-early-exit", *FEATURES[provider]])
    return ["cargo", "build", "--release", "--features", features, "--example", "l3_early_exit_benchmark"]


def binary() -> Path:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    suffix = ".exe" if sys.platform == "win32" else ""
    return target / "release" / "examples" / f"l3_early_exit_benchmark{suffix}"


def cell_command(args: argparse.Namespace, length: int, batch: int, texts: int, rounds: int) -> list[str]:
    return [
        str(binary()), "bench", str(args.model), str(args.segments), str(args.ntdb_package), str(args.threads),
        str(length), str(batch), ",".join(map(str, RATES)), str(max(texts, batch)), str(rounds),
        str(args.segmented_from_tokens), args.provider,
    ]


def resident_bytes(pid: int) -> int:
    """Resident memory of a process on Linux; 0 where /proc is unavailable."""
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return 0
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) * 1024
    return 0


def run_cell(command: list[str], max_rss: int) -> tuple[list[dict], str | None]:
    """Runs one cell; returns its JSON lines and an error (non-zero exit or the memory guard)."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    while process.poll() is None:
        if resident_bytes(process.pid) > max_rss:
            process.kill()
            process.wait()
            return [], f"stopped above {max_rss / 2**30:.1f} GiB resident memory"
        time.sleep(0.2)
    stdout, stderr = process.communicate()
    rows = [json.loads(line) for line in stdout.splitlines() if line.startswith("{")]
    if process.returncode != 0:
        return rows, (stderr.strip().splitlines() or [f"exit {process.returncode}"])[-1]
    return rows, None


def markdown(rows: list[dict]) -> str:
    header = ("| device | tokens | batch | system | observed exit | mean ms | p50 ms | p95 ms | texts/s "
              "| mean x | p95 x | throughput x |\n|---|---|---|---|---|---|---|---|---|---|---|---|")
    lines = [header]
    for row in rows:
        if "system" not in row:
            continue
        if row["system"] == "monolithic":
            system, exited, ratios = "monolithic", "-", ("1.00", "1.00", "1.00")
        else:
            system = f"rate {row['forced_exit_rate']} %" + (", exits off" if row["heads"] == "off" else "")
            exited = f"{100 * row['observed_exit_rate']:.1f} %"
            ratios = tuple(f"{row[key]:.2f}" for key in ("mean_vs_monolithic", "p95_vs_monolithic",
                                                          "throughput_vs_monolithic"))
        lines.append(f"| {row['device']} | {row['tokens']} | {row['batch']} | {system} | {exited} | "
                     f"{row['mean_ms']:.1f} | {row['p50_ms']:.1f} | {row['p95_ms']:.1f} | "
                     f"{row['throughput_per_s']:.1f} | {ratios[0]} | {ratios[1]} | {ratios[2]} |")
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("provider", choices=sorted(FEATURES))
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--segments", type=Path, required=True)
    parser.add_argument("--ntdb-package", type=Path, required=True)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--segmented-from-tokens", type=int, default=0,
                        help="windows shorter than this run the monolithic session (0: every window segmented)")
    parser.add_argument("--max-rss-gb", type=float, default=6.0)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--dry-run", action="store_true", help="small matrix, CPU provider only")
    args = parser.parse_args(argv)
    if args.dry_run and args.provider != "cpu":
        parser.error("--dry-run runs on the cpu provider")
    return args


def require_exit_head(segments: Path) -> dict:
    """The device exit head recorded in `segments.json`; without it the heads would score on the host."""
    manifest = json.loads((segments / "segments.json").read_text(encoding="utf-8"))
    head = (manifest.get("device_graphs") or {}).get("exit_head")
    if not head:
        raise SystemExit(f"{segments}/segments.json has no device exit head; run exit_head_onnx.py PACKAGE {segments}")
    return head


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    require_exit_head(args.segments)
    matrix = DRY_RUN if args.dry_run else FULL
    subprocess.run(build_command(args.provider), cwd=ROOT / "rust", check=True)
    rows: list[dict] = []
    failures = 0
    for length in matrix["lengths"]:
        for batch in matrix["batches"]:
            cell, error = run_cell(cell_command(args, length, batch, matrix["texts"], matrix["rounds"]),
                                   int(args.max_rss_gb * 2**30))
            rows.extend(cell)
            if error:
                failures += 1
                rows.append({"device": args.provider, "tokens": length, "batch": batch, "error": error})
                print(f"{length} x {batch}: {error}", file=sys.stderr)
    if args.out:
        args.out.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    print(markdown(rows))
    return 1 if failures and args.dry_run else 0


if __name__ == "__main__":
    sys.exit(main())
