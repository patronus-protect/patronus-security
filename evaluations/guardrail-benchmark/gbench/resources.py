"""Sample CPU and memory of Docker containers from their cgroups (v2), once per interval.

    python -m gbench.resources --containers guardrail aisix --out results/run-res.jsonl --seconds 130

Reads cpu.stat (usage_usec) and memory.stat (anon) directly, so sampling costs next to
nothing and does not compete with the measured services. One line per sample:
{"t", "container", "cpu_cores", "mem_bytes"}; cpu_cores is the average number of busy
cores since the previous sample, mem_bytes the container's process memory (anonymous
memory: heap, model weights, buffers). memory.current and memory.peak are not used: they
count the file cache too (model files read, network buffers), which is not memory the
service needs.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path


def cgroup_dir(container: str) -> Path:
    cid = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", container], check=True,
                         capture_output=True, text=True).stdout.strip()
    for candidate in (Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope"), Path(f"/sys/fs/cgroup/docker/{cid}")):
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"no cgroup v2 directory for {container}")


def read_usage_usec(d: Path) -> int:
    for line in (d / "cpu.stat").read_text().splitlines():
        if line.startswith("usage_usec"):
            return int(line.split()[1])
    raise ValueError(f"{d}/cpu.stat has no usage_usec")


def read_anon_bytes(d: Path) -> int | None:
    """The container's anonymous memory from memory.stat: what its processes hold, without the file cache."""
    try:
        for line in (d / "memory.stat").read_text().splitlines():
            if line.startswith("anon "):
                return int(line.split()[1])
    except (OSError, ValueError):
        return None
    return None


def summarize(samples: list[dict], roles: dict[str, str] | None = None) -> dict[str, dict]:
    """Per role (container name or id when no role is given): mean busy cores summed over its
    containers (e.g. all ark-api workers), the highest single-container sample, and the highest
    sampled process memory of each container, summed over its containers."""
    per: dict[str, dict] = {}
    for s in samples:
        c = per.setdefault(s["container"], {"cpu": [], "ram_peak_bytes": 0})
        c["cpu"].append(s["cpu_cores"])
        c["ram_peak_bytes"] = max(c["ram_peak_bytes"], s.get("mem_bytes") or 0)
    out: dict[str, dict] = {}
    for container, v in per.items():
        if not v["cpu"]:
            continue
        r = out.setdefault((roles or {}).get(container, container),
                           {"containers": 0, "cpu_cores_mean": 0.0, "cpu_cores_max_one": 0.0, "ram_peak_bytes": 0})
        r["containers"] += 1
        r["cpu_cores_mean"] += sum(v["cpu"]) / len(v["cpu"])
        r["cpu_cores_max_one"] = max(r["cpu_cores_max_one"], max(v["cpu"]))
        r["ram_peak_bytes"] += v["ram_peak_bytes"]
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--containers", nargs="+", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--seconds", type=float, required=True)
    p.add_argument("--interval", type=float, default=1.0)
    a = p.parse_args()
    dirs = {c: cgroup_dir(c) for c in a.containers}
    last = {c: (time.monotonic(), read_usage_usec(d)) for c, d in dirs.items()}
    end = time.monotonic() + a.seconds
    with open(a.out, "w") as f:
        while time.monotonic() < end:
            time.sleep(a.interval)
            for c, d in dirs.items():
                now, usage = time.monotonic(), read_usage_usec(d)
                t0, u0 = last[c]
                last[c] = (now, usage)
                f.write(json.dumps({"t": time.time(), "container": c, "cpu_cores": (usage - u0) / 1e6 / (now - t0),
                                    "mem_bytes": read_anon_bytes(d)}) + "\n")
            f.flush()


if __name__ == "__main__":
    main()
