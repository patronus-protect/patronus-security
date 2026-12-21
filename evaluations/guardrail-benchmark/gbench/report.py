"""The reports, from the results of `gbench speed` (results/latency/<config>-<n>vcpu/summary.json); nothing is
re-measured and a configuration without a result is listed as not run, never filled in.

    gbench report                    # reports/speed.md: every table and the method
    gbench report --gateway aisix    # reports/aisix.md: the entry report, one page

Detection quality was measured once: QUALITY below holds the numbers of the one-page report, reports/quality.md all.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from . import gateways, metrics
from .configs import ALL, NOT_MEASURED, PARTS, SPEED, part

LATENCY_DIR = re.compile(r"^(\w+)-(\d+)vcpu$")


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


def reproduce(gateway: str | None = None) -> list[str]:
    """How anyone measures the MIT part again: no licence and no token needed."""
    flag = f" --gateway {gateway}" if gateway else ""
    return ["Everything in the MIT part runs without a licence or a token (without `HF_TOKEN` and `GBENCH_LICENCE`, "
            "`gbench speed` measures only the MIT configurations), on a Linux x86-64 host with Docker and 16 vCPUs, for "
            "example an AWS `c7i.4xlarge`. From the repository root (the README of this folder explains each step):", "",
            "```bash",
            "docker build -f evaluations/guardrail-benchmark/deploy/Dockerfile -t patronus-guardrail-bench:local .",
            "cd evaluations/guardrail-benchmark && python3 -m venv .venv && . .venv/bin/activate",
            "pip install -r requirements.txt && cp deploy/.env.example deploy/.env",
            "(cd deploy && CALLER_API_KEY=x CALLER_API_KEY_SHA256=x docker compose --profile ark build)",
            "git clone --depth 1 https://github.com/patronus-protect/patronus-security repo",
            "python3 -m gbench data public --repo repo && python3 -m gbench data workload && python3 -m gbench data sample",
            f"python3 -m gbench speed{flag} --force && python3 -m gbench report{flag}",
            "```", "",
            "`--force` measures again the cases that have a result in `results/latency/`. Every configuration gets the "
            "same texts as here; the times depend on the CPU of the host.", ""]


def by_layout(layouts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """In the order `gbench speed` measures: configuration, then CPU size."""
    return sorted(layouts, key=lambda s: (SPEED.index(s["config"]) if s["config"] in SPEED else len(SPEED), s["vcpus"]))


def peak_ram_mib(s: dict[str, Any]) -> float | None:
    """Peak process memory of the ark-api worker over the case."""
    steps = [s.get("lengths", {}), *s.get("concurrency", {}).values()]
    peak = max(((st.get("resources") or {}).get("guardrail", {}).get("ram_peak_bytes") or 0) for st in steps)
    return peak / 2**20 if peak else None


def measured(layouts: list[dict[str, Any]]) -> list[str]:
    """The configurations with a result, in the order `gbench speed` measures them."""
    return [c for c in SPEED if any(s["config"] == c for s in layouts)]


def served_table(layouts: list[dict[str, Any]]) -> str:
    """The peak memory of the ark-api worker and the wall time of each case."""
    return table(["Configuration", "Peak RAM MiB", "Wall time s"],
                 [[title(c), _both(layouts, c, peak_ram_mib), _both(layouts, c, lambda s: s["seconds"]["total"])]
                  for c in measured(layouts)])


def speed_by_length_table(layouts: list[dict[str, Any]]) -> str:
    """Latency per length band, one client, no queueing: the same columns for every configuration."""
    rows = [[title(c), band, *(_both(layouts, c, lambda s, k=k: _band(s, band, k), digits=1)
                               for k in ("mean", "p50", "p95", "ms_per_1k_tokens"))]
            for c in measured(layouts) for _, _, band in metrics.SPEED_BUCKETS
            if any(_band(s, band, "mean") is not None for s in layouts if s["config"] == c)]
    return table(["Configuration", "Wolf tokens", "mean ms", "p50 ms", "p95 ms", "ms per 1,000 tokens"], rows)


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
    """Requests/s and tokens/s over the fixed set at 1, 4 and 16 clients, with the ark-api worker's CPU and memory."""
    def at(c, key, digits=1):
        return lambda s: key((s["concurrency"].get(c) or {}), s) if callable(key) else (s["concurrency"].get(c) or {}).get(key)

    def guard(step, _):
        return step.get("resources", {}).get("guardrail", {})
    rows = [[title(cfg), c, *(_both(layouts, cfg, at(c, k), digits=d) for k, d in (
                ("requests", 0), ("repeats", 0), ("achieved_rps", 2), ("tokens_per_s", 0),
                (lambda st, s: st["latency_ms"]["p50"], 1), (lambda st, s: st["latency_ms"]["p95"], 1), ("errors", 0),
                ("wall_s", 1), (lambda st, s: guard(st, s).get("cpu_cores_mean"), 2),
                (lambda st, s: (guard(st, s).get("ram_peak_bytes") or 0) / 2**20 or None, 0)))]
            for cfg in measured(layouts) for c in ("1", "4", "16")]
    return table(["Configuration", "Clients", "Requests", "Set repeats", "req/s", "tokens/s", "p50 ms", "p95 ms",
                  "Errors", "Wall time s", "CPU cores used", "Peak RAM MiB"], rows)


# ---- reports ----

def speed_part(layouts: list[dict[str, Any]], key: str) -> list[str]:
    """One part of the speed report: how each configuration reads a text, its memory, the latency per length band and
    the throughput, for the configurations of that part."""
    name, licence = PARTS[key]
    configs = [c for c in SPEED if part(c) == key]
    runs = [s for s in layouts if part(s["config"]) == key]
    parts = [f"## {name}", "", licence, "", "### How each configuration reads a text", "", reads_table(configs), ""]
    if not runs:
        return parts + ["No speed run of this part yet.", ""]
    parts += [f"{CELLS}.", "", "### Memory and wall time", "",
              "Peak RAM is the highest process memory (anonymous memory: heap, model weights, buffers, without the "
              "file cache) of the ark-api worker during the case, sampled from its cgroup.", *RAM_NOTES[key], "",
              served_table(runs), "",
              "### Latency per length band", "",
              "One client, no queueing; the texts of each band are in [What each band holds](#what-each-band-holds).", "",
              speed_by_length_table(runs), "",
              "### Throughput", "", throughput_table(runs), "", *([NOT_MEASURED, ""] if key == "commercial" else [])]
    missing = [c for c in configs if not any(s["config"] == c for s in runs)]
    return parts + (["Not run yet: " + ", ".join(title(c) for c in missing) + ".", ""] if missing else [])


# Measured once against the former layout (several small workers: 2 x 2 CPUs on 4 vCPU, 3 x 2.5 on 8).
LAYOUT_TRADE = ("Against the former layout of several small ark-api workers (2 of 2 CPUs on 4 vCPU, 3 of 2.5 on 8), "
                "a text of over 16,384 tokens that Wolf reads is about two times faster on 4 vCPU and three times on 8 "
                "(Wolf Edge on 8 vCPU: 6.2 against 16.4 s). Two things are worse: a text of 513 to 2,048 tokens, one Wolf "
                "window on two threads, takes up to 15 % longer (Wolf Edge on 8 vCPU: 728 against 631 ms; 1 to 7 % in "
                "the other rows), and on 8 vCPU the worker's peak RAM with long texts is higher (3.0 to 3.2 GiB against "
                "1.9 to 2.3 GiB for all workers together).")


# What the memory of a part includes beyond the models (the Runtime Engine as Ark ships it, PATRONUS_EP_KEEP_MB unset).
RAM_NOTES = {"mit": [], "commercial": [
    "In the Runtime Engine rows it includes the activation buffers every scanning thread keeps between runs (Ark "
    "sets PATRONUS_EP_KEEP_MB to 4,096), which grow with the longest window the thread has run."]}


SHORT_BAND, MID_BAND, K8_BAND, LONG_BAND = "257-512", "2049-4096", "4097-8192", ">16384"
CELLS = "Every cell is **4 vCPU / 8 vCPU**"


def _both(layouts: list[dict[str, Any]], cfg: str, value, digits: int = 0) -> str:
    """'<4 vCPU> / <8 vCPU>' of one value of a configuration; – where a size has no run or no value."""
    by = {s["vcpus"]: s for s in layouts if s["config"] == cfg}
    return " / ".join(fmt(value(by[v]), digits=digits) if v in by else "–" for v in (4, 8))


def _band(s: dict[str, Any], band: str, key: str) -> float | None:
    return ((s["lengths"].get("latency_by_bucket") or {}).get(band) or {}).get(key)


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
        parts += ["## How it is measured", "", ALL_CORES, "", LAYOUT_TRADE, "",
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
    parts += ["## Reproduce the MIT part", "", *reproduce()]
    path = out / "speed.md"
    path.write_text("\n".join(parts))
    return path


# ---- one report per AI gateway ----

# How each configuration reads a text, in the order the reports show them. Every Wolf, the Runtime Engine (Wolf Edge)
# and Adaptive Inference (Wolf Small with early exits) read windows of 2,048 positions (2,046 text tokens and CLS/SEP)
# that overlap by 64 tokens, pooled with smoothmax.
WINDOWS = "windows of 2,048 tokens, overlap 64, smoothmax over the windows"
READS = {
    "O3": "Ark L1 alone: rules and the L1 model over the whole text, no model behind it",
    "O6": "Ark L1 (standard cuts) cuts the text into chunks of 512 tokens (overlap 64); Wolf Edge reads each run of "
          f"unsure chunks plus 128 tokens of context on each side, in {WINDOWS}",
    "O4": "the same with the fast cuts, which hand fewer chunks to Wolf",
    "O5": "the same with the wolf cuts, which hand most chunks to Wolf",
    "O1": f"Wolf Edge alone (Ark with L1 off), {WINDOWS}",
    "E3p": f"L1 off; Smart Scan selects the regions of the text Wolf reads, and the Runtime Engine runs Wolf Edge on "
           f"them in {WINDOWS}",
    "E9": "Ark L1 (wolf cuts) first; what it does not decide goes to Smart Scan, then to the Runtime Engine as in the "
          "row above",
    "E10p": "Ark L1 (wolf cuts) first; Smart Scan selects the regions; Adaptive Inference reads them with Wolf Small's "
            "early exits (after layer 0, 4, 10 or 16, operating point best_latency_in_f1), and what it does not decide "
            f"Wolf Small reads on the Runtime Engine in {WINDOWS}",
}


def reads_table(configs: list[str]) -> str:
    return table(["Configuration", "How it reads a text"], [[title(c), READS[c]] for c in configs if c in READS])


# The one-page gateway reports: per part the configurations shown, every number measured.
GATEWAY_ROWS = {"mit": [("L1 only", "O3"), ("L1 (wolf) + Wolf", "O5"), ("L1 (fast) + Wolf", "O4"), ("Wolf only", "O1")],
                "commercial": [("Smart Scan + Runtime Engine", "E3p"), ("L1 + Smart Scan + Runtime Engine", "E9"),
                               ("L1 + Smart Scan + Runtime Engine + Adaptive Inference", "E10p")]}


# The names the one-page reports give the measured configurations.
NAMES = {cfg: name for rows in GATEWAY_ROWS.values() for name, cfg in rows}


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
           "L1 + Smart Scan + Runtime Engine + Adaptive Inference": ("fp32", 93.4, 3.29, 94.5, 91.5, 97.8, 1.97)}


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


def load_row(layouts: list[dict[str, Any]], name: str, cfg: str) -> list[str]:
    """p50 and p95 per request of the workload's length mix with 1 and 16 clients, 4 / 8 vCPU."""
    return [name, *(_both(layouts, cfg, lambda s, n=n, q=q: s.get("concurrency", {}).get(n, {}).get("latency_ms", {}).get(q))
                    for n in ("1", "16") for q in ("p50", "p95"))]


def report_body(layouts: list[dict[str, Any]], subject: str) -> list[str]:
    """How to read the page, then per part (MIT, commercial) one speed table (latency per token band, throughput, tokens
    per day) and one detection-quality table of the same rows."""
    head = ["Configuration", f"Short text ({SHORT_BAND} tokens), ms", f"~3k-token text ({MID_BAND}), ms",
            f"4k–8k-token text ({K8_BAND}), ms", "Long texts (>16k tokens), ms per 1,000 tokens", "req/s",
            "tokens/s", "tokens per day"]
    qhead = ["Configuration", "Format", f"F1, public ({QUALITY_PUBLIC_CASES:,} cases), %", "FPR, public, %",
             f"F1, internal ({QUALITY_INTERNAL_CASES:,} cases), %", "Recall, internal, %", "Precision, internal, %",
             "FPR, internal, %"]
    parts = [f"Prompt-injection screening{subject} on the CPU (Intel Xeon c7i, fp32), served by ark-api.", "",
             "- **Setup:** one ark-api worker uses all vCPUs. Every cell is **4 vCPU / 8 vCPU**.",
             "- **Latency:** mean time per text with one client, by text length.",
             "- **Throughput:** 16 clients sending a realistic length mix (about 1,480 tokens per request). Tokens "
             "per day assumes full load; plan with half of it for peaks.",
             "- **Quality:** F1 and FPR (share of benign texts blocked). Public = the English cases of the open data "
             "set `ark-threat-comparison`; internal = Patronus' own sealed set. Wolf decides at the default threshold "
             "0.5. The threshold is configurable: higher means fewer false positives and lower recall.",
             "- **Details:** how ark-api splits the cores is in speed.md.", ""]
    notes = {"mit": [], "commercial": [
        "- Adaptive Inference is package version 7 on Wolf Small. Its quality row comes from the previous package and "
        "was not measured again.",
        "- Rows with L1 in front: quality takes the L1 verdict where L1 decided, otherwise the verdict without L1.",
        f"- {NOT_MEASURED}", ""]}
    for key in ("mit", "commercial"):
        parts += [f"## {PARTS[key][0]}", "", PARTS[key][1], "", "**Speed**", "",
                  table(head, [gateway_row(layouts, *row) for row in GATEWAY_ROWS[key]]), "",
                  "**Latency per request with 1 and 16 parallel clients**, in ms. The requests are the same length mix as "
                  "for throughput: about 1,480 tokens on average; 40 % up to 256 tokens, 20 % 257-512, 20 % 513-2,048, "
                  "10 % 2,049-4,096 and 10 % over 4,096.", "",
                  table(["Configuration", "p50, 1 client", "p95, 1 client", "p50, 16 clients", "p95, 16 clients"],
                        [load_row(layouts, *row) for row in GATEWAY_ROWS[key]]), "",
                  "**Detection quality**", "", table(qhead, [quality_row(n) for n, _ in GATEWAY_ROWS[key]]), "",
                  *notes[key]]
    return parts


ALL_CORES = ("Every configuration runs in ark-api: one worker with all 4 or 8 vCPUs behind ark-api-entrypoint, as "
             "docs/how-to/deploy-http-api.md sets it up under \"Use all cores of one machine\", at ark-api's defaults: L1 "
             "and L2 on every core, one L3 thread per core, two ONNX threads per Wolf session and so one session per two "
             "cores. Wolf reads a text in windows of 2,048 tokens and each window is one ONNX run on one session, so the "
             "windows of a long text run side by side, while a text of up to about 2,000 tokens is one window on two "
             "threads. Why this layout: research/architecture/ark-api-cpu-threads.md. The commercial components are the "
             "signed extensions ark-api loads with a licence file.")

LONG_PAYLOADS = ("**Long texts (more than 2,000 tokens).** Wolf reads a text in windows of about 2,000 tokens, so "
                 "its time grows with the number of windows. Ark L1 in front splits the text into chunks of 512 tokens, "
                 "decides the clear ones itself and sends only the uncertain ones to Wolf. With the wolf cuts "
                 "(recommended) Wolf keeps its quality; the fast cuts are faster but miss most attacks.")


def write_gateway_report(results: Path, out: Path, gateway: gateways.Gateway) -> Path:
    """reports/<key>.md for one gateway, the entry report: per part speed and quality, what the screening adds behind
    the gateway, how long texts are handled and how to measure the MIT part again. Every gateway gets the same page."""
    out.mkdir(parents=True, exist_ok=True)
    layouts = load_latency(results)
    runs = [s for s in layouts if s.get("gateway_name") == gateway.display]
    name = gateway.display
    def added(cfg: str, clients: str, q: str) -> str:
        return _both(runs, cfg, lambda r: r.get("added_vs_gateway_ms", {}).get(clients, {}).get("latency", {}).get(q),
                     digits=1)
    rows = [[NAMES.get(c, title(c)), *(added(c, n, q) for n in ("1", "16") for q in ("p50", "p95")),
             _both(runs, c, lambda r: r.get("gateway", {}).get("C", {}).get("16", {}).get("tokens_per_s"))]
            for c in SPEED if any(r["config"] == c for r in runs)]
    behind = [f"{name} calls ark-api (`POST /v1/scan/sync`) from its guardrail hook for every request. Added latency "
              f"per request, against {name} alone on the same requests, in ms, and the tokens per second that pass "
              f"through {name} with 16 clients:", "",
              table(["Configuration", "p50, 1 client", "p95, 1 client", "p50, 16 clients", "p95, 16 clients",
                     f"tokens/s through {name}, 16 clients"], rows), "",
              "The p95 comes from the longest texts: 10 % of the requests in the mix have more than 4,096 tokens. With 16 clients, the rows with "
              "Wolf reading every text get more requests than they can serve (their req/s above), so requests wait "
              "in the queue. A smoke check first makes sure the hook blocks a known attack."]
    parts = [f"# {name} integration", "", *report_body(layouts, f" for {name}"), f"## Behind {name}", "",
             *(behind if runs else [f"No speed run with `--gateway {gateway.key}` yet."]), "", LONG_PAYLOADS, "",
             "## Reproduce the MIT part", "", *reproduce(gateway.key)]
    path = out / f"{gateway.key}.md"
    path.write_text("\n".join(parts))
    return path


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--results", type=Path, default=Path("results"))
    p.add_argument("--out", type=Path, default=Path("reports"))
    p.add_argument("--gateway", choices=sorted(gateways.REGISTRY), metavar="GATEWAY",
                   help="write that AI gateway's report, <out>/<gateway>.md, instead of the speed report")


def run(a: argparse.Namespace) -> None:
    if a.gateway:
        print(write_gateway_report(a.results, a.out, gateways.get(a.gateway)))
    else:
        print(write_speed_report(a.results, a.out))
