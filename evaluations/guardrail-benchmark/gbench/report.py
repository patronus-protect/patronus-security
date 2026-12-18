"""The speed report and one report per AI gateway, from the raw results of suite.py.

    gbench report --results results --out reports                       # reports/summary.md (one page) and speed.md
    gbench report --results results --out reports --gateway aisix       # reports/aisix.md only

Input (everything is read, nothing is re-measured):
  results/latency/<config>-<n>vcpu/summary.json     suite.py, one per configuration and CPU size: latency per length
                                                    band (one client), throughput at 1, 4 and 16 clients, and with a
                                                    gateway the same steps through it
A configuration without results is listed as "not run"; no number is ever filled in, except the two rows of the
summary computed from measured ones with ADAPTIVE_SPEEDUP (the rows with Adaptive Inference).
Detection quality is not part of the standard flow: `quality.md` next to these reports holds the table measured once.
"""
from __future__ import annotations

import argparse
import json
import sys
import re
from pathlib import Path
from typing import Any

from . import gateways, metrics
from .configs import ALL, PARTS, SPEED, UNSUPPORTED, part
from .suite import SERVED_BY

LATENCY_DIR = re.compile(r"^(\w+)-(\d+)vcpu$")
# Categorical slots of the reference palette (light), in fixed order; color follows the entity.


def load_latency(results: Path) -> list[dict[str, Any]]:
    out = []
    for path in sorted((results / "latency").glob("*/summary.json")):
        if LATENCY_DIR.match(path.parent.name):
            out.append({"dir": path.parent, **json.loads(path.read_text())})
    return out


def fmt(v: Any, pct: bool = False, digits: int = 1) -> str:
    if v is None:
        return "–"
    return f"{v * 100:.{digits}f} %" if pct else f"{v:,.{digits}f}"


def table(head: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    return "\n".join(lines + ["| " + " | ".join(r) + " |" for r in rows])


def title(cfg: str) -> str:
    return ALL[cfg]["title"] if cfg in ALL else cfg


def in_part(layouts: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    return [s for s in layouts if part(s["config"]) == key]


def reproduce(gateway: str | None = None) -> list[str]:
    """How anyone measures the MIT part again: no licence and no token needed."""
    flag = f" --gateway {gateway}" if gateway else ""
    out = "python3 -m gbench report" + flag
    return ["Everything in the MIT part runs without a licence or a token: without `HF_TOKEN` `gbench speed` measures "
            "only the MIT configurations. The steps run on a Linux x86-64 host with Docker and 16 vCPUs (for example an "
            "AWS `c7i.4xlarge`); the README of this folder has each step with its output.", "",
            "1. Build the images from the repository root and install the harness:", "",
            "   ```bash",
            "   docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile -t patronus-guardrail-bench:local .",
            "   cd evaluations/guardrail-benchmark && pip install -r requirements.txt && cp deploy/.env.example deploy/.env",
            "   (cd deploy && CALLER_API_KEY=x CALLER_API_KEY_SHA256=x docker compose --profile ark build)",
            "   ```", "",
            "2. Rebuild the public texts and the sets the run sends, from the pinned upstream files:", "",
            "   ```bash",
            "   git clone --depth 1 https://github.com/patronus-protect/patronus-security repo",
            "   python3 -m gbench data public --repo repo && python3 -m gbench data workload && python3 -m gbench data sample",
            "   ```", "",
            "3. Measure and write the report:", "",
            "   ```bash",
            f"   python3 -m gbench speed{flag} --force",
            f"   {out}",
            "   ```", "",
            "`--force` measures every case again: the results of this report are in `results/latency/` and a case "
            "with a result is skipped otherwise. Every configuration gets the same texts as here, so the length "
            "bands hold the same texts; the times "
            "depend on the CPU of the host.", ""]


def by_layout(layouts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """In the order `gbench speed` measures: configuration, then CPU size."""
    return sorted(layouts, key=lambda s: (SPEED.index(s["config"]) if s["config"] in SPEED else len(SPEED), s["vcpus"]))


def label(s: dict[str, Any]) -> str:
    return f"{title(s['config'])}, {s['vcpus']} vCPU"


def peak_ram_mib(s: dict[str, Any]) -> float | None:
    """Peak process memory of the screening containers over the case, summed over the workers."""
    steps = [s.get("lengths", {}), *s.get("concurrency", {}).values()]
    peak = max(((st.get("resources") or {}).get("guardrail", {}).get("ram_peak_bytes") or 0) for st in steps)
    return peak / 2**20 if peak else None


def served_table(layouts: list[dict[str, Any]]) -> str:
    """Which container served each row, how the CPUs were split, and the peak memory of the screening service."""
    rows = []
    for s in by_layout(layouts):
        ram = peak_ram_mib(s)
        rows.append([title(s["config"]), str(s["vcpus"]), SERVED_BY[s["backend"]], f"{s['workers']} x {s['cpus_per_worker']:g}",
                     str(s["onnx_threads"]), fmt(ram, digits=0), fmt(ram / s["workers"] if ram else None, digits=0),
                     fmt(s["seconds"]["total"], digits=0)])
    return table(["Configuration", "vCPU", "Served by", "Workers x CPUs each", "ONNX threads per worker",
                  "Peak RAM MiB (all workers)", "Peak RAM MiB per worker", "Wall time s"], rows)


def speed_by_length_table(layouts: list[dict[str, Any]], configs: list[str] | None = None, vcpus: int | None = None) -> str:
    """Latency per length band, one client, no queueing: the same columns for every configuration."""
    rows = []
    for s in by_layout(layouts):
        if (configs and s["config"] not in configs) or (vcpus and s["vcpus"] != vcpus):
            continue
        by = s["lengths"].get("latency_by_bucket") or {}
        for _, _, band in metrics.SPEED_BUCKETS:
            if b := by.get(band):
                rows.append([label(s), band, str(b["requests"]), fmt(b["mean"]), fmt(b["p50"]), fmt(b["p95"]),
                             fmt(b.get("ms_per_1k_tokens"))])
    return table(["Configuration", "Wolf tokens", "Texts", "mean ms", "p50 ms", "p95 ms", "ms per 1,000 tokens"], rows)


def mix(datasets: dict[str, int], top: int = 4) -> str:
    """The largest data sets of a band, the rest summed up."""
    items = list(datasets.items())
    rest = sum(v for _, v in items[top:])
    return ", ".join([f"{k} {v}" for k, v in items[:top]] + ([f"{len(items) - top} others {rest}"] if rest else [])) or "–"


def band_mix_table(layouts: list[dict[str, Any]]) -> str:
    """What each length band holds: every configuration gets the same texts, so one run describes them all."""
    run = next((s for s in by_layout(layouts) if (s["lengths"].get("latency_by_bucket") or {})), None)
    by = run["lengths"]["latency_by_bucket"] if run else {}
    rows = [[band, str(b["requests"]), fmt(b["tokens"] / b["requests"], digits=0) if b.get("tokens") else "–",
             mix(b.get("datasets") or {})]
            for _, _, band in metrics.SPEED_BUCKETS if (b := by.get(band))]
    return table(["Wolf tokens", "Texts", "Mean tokens", "Data sets (texts)"], rows)


def throughput_table(layouts: list[dict[str, Any]]) -> str:
    """Requests/s and tokens/s over the fixed set at 1, 4 and 16 clients, with the screening containers' CPU and memory."""
    rows = []
    for s in by_layout(layouts):
        for c, step in sorted(s["concurrency"].items(), key=lambda kv: int(kv[0])):
            guard = step.get("resources", {}).get("guardrail", {})
            rows.append([label(s), c, str(step["requests"]), str(step.get("repeats", 1)), fmt(step["achieved_rps"], digits=2), fmt(step["tokens_per_s"], digits=0),
                         fmt(step["latency_ms"]["p50"]), fmt(step["latency_ms"]["p95"]), str(step["errors"]),
                         fmt(step["wall_s"]), fmt(guard.get("cpu_cores_mean"), digits=2),
                         fmt((guard.get("ram_peak_bytes") or 0) / 2**20 or None, digits=0)])
    return table(["Configuration", "Clients", "Requests", "Set repeats", "req/s", "tokens/s", "p50 ms", "p95 ms", "Errors", "Wall time s",
                  "CPU cores used", "Peak RAM MiB"], rows)


# ---- reports ----

def speed_part(layouts: list[dict[str, Any]], key: str) -> list[str]:
    """One part of the speed report: how each configuration reads a text, which container served it, the latency per
    length band and the throughput, for the configurations of that part."""
    name, licence = PARTS[key]
    configs = [c for c in SPEED if part(c) == key]
    runs = in_part(layouts, key)
    parts = [f"## {name}", "", licence, "", "### How each configuration reads a text", "", reads_table(configs), ""]
    if not runs:
        return parts + ["No speed run of this part yet.", ""]
    parts += ["### Which container served each row", "",
              "Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the "
              "file cache) of the screening containers during the case, sampled from their cgroups and summed over "
              "the workers; runs made before it was sampled this way show –.", "", served_table(runs), "",
              "### Latency per length band", "",
              "One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).", "",
              speed_by_length_table(runs), "",
              "### Throughput", "", throughput_table(runs), ""]
    missing = [c for c in configs if not any(s["config"] == c for s in runs)]
    return parts + (["Not run yet: " + ", ".join(title(c) for c in missing) + ".", ""] if missing else [])


def cpu_unsupported() -> dict[str, str]:
    """The combinations that are not run, without the GPU ones: the reports show CPU runs only."""
    return {k: v for k, v in UNSUPPORTED.items() if "cuda" not in k}


# Adaptive Inference's early exit on texts it is built for (owner 2026-12-18): about 1.3x faster than the Wolf it runs
# on. The public texts here rarely let a window leave early, so the summary computes these rows instead of measuring them.
ADAPTIVE_SPEEDUP = 1.3
# The one-page summary, one table: (name on the page, the measured configuration it shows, divided by this factor).
SUMMARY = [("L1 only", "O3", 1.0), ("L1 (wolf) + Wolf", "O5", 1.0), ("L1 (fast) + Wolf", "O4", 1.0), ("Wolf only", "O1", 1.0),
           ("Smart Scan + Runtime Engine", "E3p", 1.0),
           ("Smart Scan + Runtime Engine + Adaptive Inference", "E3p", ADAPTIVE_SPEEDUP),
           ("L1 + Smart Scan + Runtime Engine + Adaptive Inference", "E9", ADAPTIVE_SPEEDUP),
           ("Wolf Nano", "E2c", 1.0)]
# The names the one-page reports give the measured configurations.
NAMES = {cfg: name for name, cfg, factor in SUMMARY if factor == 1.0}
# Plausibility: L1 in front only takes work away from the piece behind it, so a chain is never slower than that piece
# alone on the same long texts (2026-12-18: Ark's Wolf without ONNX Runtime's memory arena broke this unnoticed).
L1_IN_FRONT = {"O4": "O1", "O5": "O1", "O6": "O1", "E9": "E3p"}
PLAUSIBLE_SLACK = 1.10   # measurement noise allowed before a chain counts as slower


def implausible(layouts: list[dict[str, Any]]) -> list[str]:
    """One line per case where L1 in front makes a configuration slower than its end piece alone on long texts."""
    by = {(s["config"], s["vcpus"]): s for s in layouts}
    out = []
    for (cfg, vcpus), s in sorted(by.items()):
        alone = by.get((L1_IN_FRONT.get(cfg), vcpus))
        a, b = _band(s, LONG_BAND, "ms_per_1k_tokens"), alone and _band(alone, LONG_BAND, "ms_per_1k_tokens")
        if a and b and a > b * PLAUSIBLE_SLACK:
            out.append(f"implausible: {title(cfg)}, {vcpus} vCPU, takes {a:,.1f} ms per 1,000 tokens on long texts, "
                       f"{title(alone['config'])} alone {b:,.1f}")
    return out
SHORT_BAND, MID_BAND, K8_BAND, LONG_BAND = "257-512", "2049-4096", "4097-8192", ">16384"
CELLS = "Every cell is **4 vCPU / 8 vCPU**"


def _both(layouts: list[dict[str, Any]], cfg: str, value, digits: int = 0) -> str:
    """'<4 vCPU> / <8 vCPU>' of one value of a configuration; – where a size has no run or no value."""
    by = {s["vcpus"]: s for s in layouts if s["config"] == cfg}
    return " / ".join(fmt(value(by[v]), digits=digits) if v in by else "–" for v in (4, 8))


def _band(s: dict[str, Any], band: str, key: str) -> float | None:
    return ((s["lengths"].get("latency_by_bucket") or {}).get(band) or {}).get(key)


def summary_row(layouts: list[dict[str, Any]], name: str, cfg: str, factor: float) -> list[str]:
    def scaled(f):
        return lambda s: (v / factor) if (v := f(s)) is not None else None
    return [name, PARTS[part(cfg)][0],
            _both(layouts, cfg, scaled(lambda s: _band(s, SHORT_BAND, "mean"))),
            _both(layouts, cfg, scaled(lambda s: _band(s, MID_BAND, "mean"))),
            _both(layouts, cfg, scaled(lambda s: _band(s, K8_BAND, "mean"))),
            _both(layouts, cfg, scaled(lambda s: _band(s, LONG_BAND, "ms_per_1k_tokens")), digits=1),
            _both(layouts, cfg, lambda s: None if factor != 1.0 else s["concurrency"]["16"]["achieved_rps"], digits=1)]


def write_summary(results: Path, out: Path) -> Path:
    """One page, one table: per configuration that matters, a short text, a ~3k- and a 4k–8k-token text, long texts
    and throughput, each as '4 vCPU / 8 vCPU'. The full tables are in speed.md."""
    out.mkdir(parents=True, exist_ok=True)
    layouts = load_latency(results)
    head = ["Configuration", "Licence", f"Short text ({SHORT_BAND} tokens), ms", f"~3k-token text ({MID_BAND}), ms",
            f"4k–8k-token text ({K8_BAND}), ms", "Long texts (>16k tokens), ms per 1,000 tokens", "req/s, 16 clients"]
    parts = ["# Guardrail speed on the CPU", "",
             f"Prompt-injection screening, fp32 on Intel Xeon (c7i), measured by `gbench speed`. {CELLS}; latency is "
             "the mean per text with one client, throughput is over the public workload's length mix. Full tables, "
             "band contents and the method: [speed.md](speed.md).", "",
             table(head, [summary_row(layouts, *row) for row in SUMMARY]), "",
             "Wolf is Wolf Edge; Wolf Nano is Wolf Nano (Internal) in its AVX2 build. "
             + " ".join(licence for _, licence in PARTS.values()), "",
             "Adaptive Inference lets each window of a text leave Wolf after an early layer when its probe is sure; "
             f"on the texts it is built for that is about {ADAPTIVE_SPEEDUP}x faster than the Wolf it runs on. The "
             "public texts measured here rarely let a window leave early, so the two rows with Adaptive Inference are "
             "the measured rows without it divided by that factor.", "",
             "The MIT rows run again without a licence or a token: [speed.md](speed.md#reproduce-the-mit-part) "
             "has the three steps.", ""]
    path = out / "summary.md"
    path.write_text("\n".join(parts))
    return path


def write_speed_report(results: Path, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    layouts = load_latency(results)
    parts = ["# Speed", "",
             "Every number below is measured by `gbench speed` on the CPU; the raw records are in `results/latency/`. "
             "Each row is one configuration on one CPU size, measured in one container start. The report has three "
             "parts: the MIT configurations, the commercial ones, and how to measure the MIT part again. Detection "
             "quality is in [quality.md](quality.md), measured once.", ""]
    if not layouts:
        parts += ["No speed run yet.", ""]
    else:
        parts += ["## How it is measured", "",
                  "**Latency per length band.** One client sends texts of every length band, each once, so nothing "
                  "queues. Every configuration gets the same texts. Wolf tokens count the text with Wolf's tokenizer. "
                  "mean, p50 and p95 are over the texts of the band, per text. ms per 1,000 tokens is the total time over "
                  f"the total tokens of the texts with at least {metrics.PER_1K_MIN_TOKENS:,} tokens (on shorter texts the "
                  "fixed cost of a request sets the number, so it is left out there); it compares long bands and "
                  "configurations directly, also when a configuration (Smart Scan) is fast on some texts and slow on others.", "",
                  "**Throughput.** 1, 4 and 16 clients each send the same fixed set of requests (the length bands in the "
                  "shares of the public workload), repeated whole until the step has lasted at least 20 s; every request "
                  "runs to the end and is counted. Requests = all completed, Set repeats = how often the set ran. req/s = "
                  "requests / wall time, tokens/s = their tokens / the same wall time, p50 and p95 over all of them.", "",
                  "### What each band holds", "", band_mix_table(layouts), "",
                  *speed_part(layouts, "mit"), *speed_part(layouts, "commercial")]
    parts += ["## Reproduce the MIT part", "", *reproduce(),
              "## Not supported", "", table(["Combination", "Why it is not run"], [[k, v] for k, v in cpu_unsupported().items()]), ""]
    path = out / "speed.md"
    path.write_text("\n".join(parts))
    return path


# ---- one report per AI gateway ----

# How each configuration reads a text, in the order the reports show them. Every Wolf, the Runtime Engine (Wolf Edge),
# Adaptive Inference (Wolf Small cut into segments) and Wolf Nano (Internal) read windows of 2,048 positions (2,046 text tokens and
# CLS/SEP) that overlap by 64 tokens, pooled with smoothmax.
WINDOWS = "windows of 2,048 tokens, overlap 64, smoothmax over the windows"
READS = {
    "O3": "Ark L1 alone: rules and the L1 model over the whole text, no model behind it",
    "O6": "Ark L1 (standard cuts) cuts the text into chunks of 512 tokens (overlap 64); Wolf Edge reads each run of "
          f"unsure chunks plus 128 tokens of context on each side, in {WINDOWS}",
    "O4": "the same with the fast cuts, which hand fewer chunks to Wolf",
    "O5": "the same with the wolf cuts, which hand most chunks to Wolf",
    "E7": f"Wolf Small cut into segments, in Wolf's {WINDOWS}; each window leaves at the exit after layer 4, 10 or 16 "
          "when its probe allows (operating point best_latency_in_f1), otherwise it runs all 22 layers",
    "E7p": "the same as the row above, with Wolf Small's segments on the Runtime Engine",
    "O1": f"Wolf Edge alone, {WINDOWS}",
    "E3p": f"Smart Scan selects the regions of the text the end piece reads; the Runtime Engine (Wolf Edge) reads them in {WINDOWS}",
    "E8": f"Smart Scan selects the regions; Adaptive Inference reads them in Wolf's {WINDOWS}",
    "E10p": "the same as the row above, with Wolf Small's segments on the Runtime Engine",
    "E2c": f"Wolf Nano (Internal) on its CPU engine (AVX2 build), {WINDOWS}",
    "E9": "Ark L1 (wolf cuts) first; a text it hands on goes whole to Smart Scan, then to the Runtime Engine as in the row above",
    "E10": "Ark L1 (wolf cuts) first; a text it hands on goes whole to Smart Scan, then to Adaptive Inference",
}


def reads_table(configs: list[str]) -> str:
    return table(["Configuration", "How it reads a text"], [[title(c), READS[c]] for c in configs if c in READS])


# The gateway report: per part the configurations an AI gateway would run, every number measured (no computed row).
GATEWAY_ROWS = {"mit": [("L1 only", "O3"), ("L1 (wolf) + Wolf", "O5"), ("L1 (fast) + Wolf", "O4"), ("Wolf only", "O1")],
                "commercial": [("Smart Scan + Runtime Engine", "E3p"), ("L1 + Smart Scan + Runtime Engine", "E9"),
                               ("L1 + Smart Scan + Runtime Engine + Adaptive Inference", "E10p"), ("Wolf Nano", "E2c")]}


# Detection quality of the same rows, measured once with `gbench quality` (reports/quality.md): F1 and FPR on the
# public English cases, F1, recall, precision and FPR on the sealed internal set; None = not measured.
QUALITY_PUBLIC_CASES, QUALITY_INTERNAL_CASES = 37_856, 180_002
QUALITY = {"L1 only": ("fp16", 57.2, 0.61, 27.3, 15.8, 98.1, 0.30),
           "L1 (wolf) + Wolf": ("fp16", 93.4, 2.25, 94.4, 90.8, 98.3, 1.45),
           "L1 (fast) + Wolf": ("fp16", 63.7, 0.78, 49.0, 32.6, 98.5, 0.46),
           "Wolf only": ("fp16", 92.8, 1.90, 94.5, 90.8, 98.5, 1.33),
           # the Runtime Engine scores Wolf Edge in fp32: Smart Scan -> Wolf Edge, fp32
           "Smart Scan + Runtime Engine": ("fp32", 92.7, 1.95, 94.4, 90.7, 98.5, 1.35),
           # L1 in front, per case: the L1 (wolf) verdict where L1 decided, the verdict of the run behind it otherwise
           # (Smart Scan -> Wolf Edge, Smart Scan -> Adaptive Inference best_promote)
           "L1 + Smart Scan + Runtime Engine": ("fp32", 93.2, 2.30, 94.3, 90.6, 98.3, 1.47),
           "L1 + Smart Scan + Runtime Engine + Adaptive Inference": ("fp32", 93.4, 3.29, 94.5, 91.5, 97.8, 1.97),
           "Wolf Nano": ("fp16", 88.3, 4.52, 90.9, 86.1, 96.4, 3.09)}


def quality_row(name: str) -> list[str]:
    fmt_ = [None, 1, 2, 1, 1, 1, 2]
    q = QUALITY[name]
    return [name, q[0], *(fmt(v, digits=d) for v, d in zip(q[1:], fmt_[1:]))]


def per_day(tokens_per_s: float | None) -> str | None:
    """Tokens a host screens in 24 h at that rate, as '1.3 bn' or '185 M'."""
    if tokens_per_s is None:
        return None
    day = tokens_per_s * 86_400
    return f"{day / 1e9:,.1f} bn" if day >= 1e9 else f"{day / 1e6:,.0f} M"


def gateway_row(layouts: list[dict[str, Any]], name: str, cfg: str) -> list[str]:
    """Latency per token band with one client, then throughput with 16 clients."""
    def step(key):
        return lambda s: (s["concurrency"].get("16") or {}).get(key)
    by = {s["vcpus"]: s for s in layouts if s["config"] == cfg}
    return [name, *(_both(layouts, cfg, lambda s, b=b: _band(s, b, "mean")) for b in (SHORT_BAND, MID_BAND, K8_BAND)),
            _both(layouts, cfg, lambda s: _band(s, LONG_BAND, "ms_per_1k_tokens"), digits=1),
            _both(layouts, cfg, step("achieved_rps"), digits=1), _both(layouts, cfg, step("tokens_per_s")),
            " / ".join((per_day(step("tokens_per_s")(by[v])) or "–") if v in by else "–" for v in (4, 8))]


def write_gateway_report(results: Path, out: Path, gateway: gateways.Gateway) -> Path:
    """reports/<key>.md for one gateway: per part one table of latency per token band and throughput, what the
    screening adds behind the gateway, how long texts are handled and how to measure the MIT part again."""
    out.mkdir(parents=True, exist_ok=True)
    layouts = load_latency(results)
    runs = [s for s in layouts if s.get("gateway_name") == gateway.display]
    name = gateway.display
    head = ["Configuration", f"Short text ({SHORT_BAND} tokens), ms", f"~3k-token text ({MID_BAND}), ms",
            f"4k–8k-token text ({K8_BAND}), ms", "Long texts (>16k tokens), ms per 1,000 tokens", "req/s",
            "tokens/s", "tokens per day"]
    parts = [f"# {name} integration", "",
             f"Prompt-injection screening for {name} on the CPU (fp32, Intel Xeon c7i). **Speed:** {CELLS[0].lower()}"
             f"{CELLS[1:]}. Latency is the mean per text of a token band with one client; req/s and tokens/s are with "
             "16 clients sending the public workload's length mix (mean about 1,480 tokens per request). Tokens per "
             "day is tokens/s × 24 h at full load: plan with about half of it for peaks. **Detection quality:** "
             "attack is the positive class, FPR the share of benign cases blocked; public = the English cases of the "
             "public data set `ark-threat-comparison`, internal = Patronus' sealed set (only its numbers are "
             "published). Every Wolf verdict is scored at the default threshold 0.5 on the attack probability (L1 at "
             "its own cuts, Adaptive Inference at its operating point). The threshold is configurable: a higher one "
             "gives a lower FPR at some recall, a lower one the opposite.", ""]
    qhead = ["Configuration", "Format", f"F1, public ({QUALITY_PUBLIC_CASES:,} cases), %", "FPR, public, %",
             f"F1, internal ({QUALITY_INTERNAL_CASES:,} cases), %", "Recall, internal, %", "Precision, internal, %",
             "FPR, internal, %"]
    notes = {"mit": [], "commercial": [
        "Adaptive Inference ran on Wolf Small for speed, and on this workload its windows rarely leave Wolf early: "
        "the row is measured as it is. Its quality is at the operating point best_promote. The Runtime Engine "
        "scores like Wolf Edge in fp32. The quality of the rows with L1 in front is per case the L1 verdict where L1 "
        "decided and the verdict of the measured run without L1 otherwise. Wolf Nano's speed is its fp32 AVX2 build, its quality fp16.", ""]}
    for key in ("mit", "commercial"):
        parts += [f"## {PARTS[key][0]}", "", PARTS[key][1], "", "**Speed**", "",
                  table(head, [gateway_row(layouts, *row) for row in GATEWAY_ROWS[key]]), "",
                  "**Detection quality**", "", table(qhead, [quality_row(n) for n, _ in GATEWAY_ROWS[key]]), "",
                  *notes[key]]
    added = [f"{NAMES.get(s, title(s))} {_both(runs, s, lambda r: r.get('added_vs_gateway_ms', {}).get('1', {}).get('latency', {}).get('p50'), digits=1)} ms"
             for s in [c for c in SPEED if any(r["config"] == c for r in runs)]]
    parts += [f"## Behind {name}", "",
              (f"The MIT rows also ran through {name}'s guardrail hook, against {name} alone on the same requests; "
               f"a smoke check first makes sure the hook blocks a known attack. Median added per request, one client: "
               + "; ".join(added) + f". The commercial rows add their own time above the same way.") if runs
              else f"No speed run with `--gateway {gateway.key}` yet.", "",
              "**Long payloads (more than 2,000 tokens).** Wolf reads a long text in windows of 2,046 tokens "
              "(overlap 64, smoothmax over the windows), so its time grows with every window. Ark L1 in front cuts "
              "the text into chunks of 512 tokens, decides the clear ones itself and hands only the uncertain ones "
              "to Wolf. With the wolf cuts, the recommended default, Wolf keeps its detection quality; the fast cuts "
              "let L1 decide almost everything, which is fast but lets most attacks through (its recall above).", "",
              "## Reproduce the MIT part", "", *reproduce(gateway.key)]
    path = out / f"{gateway.key}.md"
    path.write_text("\n".join(parts))
    return path


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--results", type=Path, default=Path("results"))
    p.add_argument("--out", type=Path, default=Path("reports"))
    p.add_argument("--gateway", choices=sorted(gateways.REGISTRY), metavar="GATEWAY",
                   help="write only that AI gateway's report, <out>/<gateway>.md, instead of the speed report")


def run(a: argparse.Namespace) -> None:
    if a.gateway:
        print(write_gateway_report(a.results, a.out, gateways.get(a.gateway)))
    else:
        print(write_speed_report(a.results, a.out))
        print(write_summary(a.results, a.out))
    for line in implausible(load_latency(a.results)):
        print(line, file=sys.stderr)
