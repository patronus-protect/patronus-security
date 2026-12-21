"""The public evaluation cases, and the speed workload and latency sample drawn from them.

    gbench data public --repo repo     # work/public-cases.jsonl
    gbench data workload               # work/workload.jsonl and .meta.json
    gbench data sample                 # work/endpieces-sample.jsonl and .meta.json

`public` downloads the `guardrail` part of the Hugging Face dataset `ark-threat-comparison` at a pinned revision
(64,304 cases: one or more inputs, one gold label, Wolf token count) and rebuilds the texts the package does not
ship with the repository's `scripts/l1_threat/reproduce.py`, which checks every file and text by SHA-256. A case is
an attack when any of its inputs is. Only English and German cases are kept (owner 2026-12-16); the package names no
language, so `detect_language` reads it from the texts.

The workload is about 5,000 single-input cases at the fixed band shares of `BAND_SHARE`, the latency sample
`SAMPLE_PER_BAND` of them per speed band; both are drawn with a fixed seed and their sidecars record the hash of the
selection.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import metrics

LANGUAGES = ("en", "de")
LANGID_CHARS = 2000  # the language of a text shows in its start; a long document is not read to its end

PACKAGE = {"repo": "patronus-studio/ark-threat-comparison", "revision": "8a301b5662af81befa84368721bded27a52000e9",
           "guardrail_seal": "712d3311bfd16341a393ecf8fc7d6778c3ee98df024fa3829cad3ed4d87319a0"}
PART = "guardrail"
REPRODUCE = Path("scripts/l1_threat/reproduce.py")  # in a checkout of patronus-protect/patronus-security

# Share of the speed workload per length band (Wolf tokens): short texts dominate gateway traffic,
# the long bands stay large enough to show how latency grows with length.
BAND_SHARE = {"0-256": 0.40, "257-512": 0.20, "513-2048": 0.20, "2049-4096": 0.10, ">4096": 0.10}
WORKLOAD_SEED = 20261216
SAMPLE_PER_BAND = 50
SAMPLE_SEED = 20261217


def read_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            n += 1
    return n


def check_summary(summary: dict[str, Any]) -> dict[str, int]:
    """The status counts of the guardrail part in `reproduce.py`'s verify.json, after its seal check."""
    seals = {summary.get("guardrail_seal"), summary.get("guardrail_seal_expected")}
    if seals != {PACKAGE["guardrail_seal"]}:
        raise ValueError(f"guardrail seal {sorted(map(str, seals))} is not the pinned {PACKAGE['guardrail_seal']}")
    prefix = f"{PART}:"
    status = {k[len(prefix):]: n for k, n in summary["status"].items() if k.startswith(prefix)}
    if status.get("mismatch"):
        raise ValueError(f"{status['mismatch']} guardrail texts differ from the manifest: "
                         f"{summary['problems']['mismatch'][:5]}")
    return dict(sorted(status.items()))


def detect_language(texts: list[str]) -> str | None:
    """`en` or `de` when every input reads as that language, else None (another language, or inputs that differ)."""
    import langid

    found = {langid.classify(t[:LANGID_CHARS])[0] for t in texts}
    return found.pop() if len(found) == 1 and found <= set(LANGUAGES) else None


def public_cases(rows: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], Counter, Counter]:
    """Cases from the guardrail rows `reproduce.py run` wrote;"""
    cases, missing, other_language = [], Counter(), Counter()
    for row in rows:
        if row.get("part") != PART:
            continue
        if not row.get("texts"):
            missing[row["source"]] += 1
            continue
        language = detect_language(row["texts"])
        if language is None:
            other_language[row["source"]] += 1
            continue
        cases.append({"case_id": row["row_id"], "gold": row["gold"], "dataset": f"ark-threat-comparison/{row['source']}",
                      "language": language, "tokens": row["tokens"], "inputs": len(row["texts"]),
                      "texts": row["texts"], "band": metrics.bucket(row["tokens"])})
    return cases, missing, other_language


def reproduce(repo: Path, package: Path, out: Path) -> dict[str, Any]:
    """Download the pinned package, run the repository's reproduce script over it and return its verify.json."""
    from huggingface_hub import snapshot_download

    repo = repo.resolve()   # `--repo repo` as in the README: the script runs with the checkout as its working directory
    script = repo / REPRODUCE
    if not script.is_file():
        raise FileNotFoundError(f"{script}: --repo must be a checkout of patronus-protect/patronus-security")
    package, out = package.resolve(), out.resolve()  # the script runs in the checkout: no paths relative to ours
    snapshot_download(PACKAGE["repo"], repo_type="dataset", revision=PACKAGE["revision"], local_dir=package)
    done = subprocess.run([sys.executable, str(script), "run", "--package", str(package), "--out", str(out)], cwd=repo)
    if done.returncode > 1:
        raise RuntimeError(f"reproduce.py run failed with exit code {done.returncode}")
    return json.loads((out / "verify.json").read_text(encoding="utf-8"))


def band_quotas(n: int, share: dict[str, float]) -> dict[str, int]:
    """n split by share; largest remainders get the rounding leftovers, so the quotas always sum to n."""
    exact = {b: n * s for b, s in share.items()}
    quotas = {b: int(x) for b, x in exact.items()}
    for b in sorted(exact, key=lambda b: exact[b] - quotas[b], reverse=True)[: n - sum(quotas.values())]:
        quotas[b] += 1
    return quotas


def draw_workload(cases: Iterable[dict[str, Any]], n: int, seed: int,
                  share: dict[str, float] = BAND_SHARE) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """n single-input cases with the band quotas of `share`, and the sidecar describing the selection."""
    pool: dict[str, list[dict[str, Any]]] = {b: [] for b in share}
    for c in sorted(cases, key=lambda c: c["case_id"]):
        if c["inputs"] == 1:
            pool[c["band"]].append(c)
    rng = random.Random(seed)
    quotas = band_quotas(n, share)
    rows, shortfall = [], {}
    for band, quota in quotas.items():
        take = rng.sample(pool[band], min(quota, len(pool[band])))
        if len(take) < quota:
            shortfall[band] = {"wanted": quota, "available": len(pool[band])}
        rows += take
    rng.shuffle(rows)
    out = [{"case_id": c["case_id"], "text": c["texts"][0], "gold": c["gold"], "dataset": c["dataset"],
            "language": c["language"], "tokens": c["tokens"], "band": c["band"]} for c in rows]
    meta = {"cases": len(out), "seed": seed, "band_share": share, "band_counts": {b: sum(r["band"] == b for r in out) for b in share},
            "attacks": sum(r["gold"] for r in out),
            "languages": dict(sorted(Counter(r["language"] for r in out).items())), "shortfall": shortfall,
            "selection_sha256": hashlib.sha256("\n".join(sorted(r["case_id"] for r in out)).encode()).hexdigest(),
            "package": {k: PACKAGE[k] for k in ("repo", "revision", "guardrail_seal")}}
    return out, meta


def draw_sample(rows: Iterable[dict[str, Any]], per_band: int, seed: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """`per_band` workload rows per speed band (all of a smaller band), ordered by length, and the sidecar.
    Rows are ordered by id before the seeded draw, so the sample does not depend on the order of the file."""
    pool: dict[str, list[dict[str, Any]]] = {name: [] for _, _, name in metrics.SPEED_BUCKETS}
    for r in sorted(rows, key=lambda r: r["case_id"]):
        pool[metrics.speed_bucket(int(r["tokens"]))].append(r)
    rng = random.Random(seed)
    out = [r for group in pool.values() for r in rng.sample(group, min(per_band, len(group)))]
    out.sort(key=lambda r: (r["tokens"], r["case_id"]))
    ids = sorted(r["case_id"] for r in out)
    meta = {"cases": len(out), "seed": seed, "per_band": per_band,
            "band_counts": {b: sum(metrics.speed_bucket(int(r["tokens"])) == b for r in out) for b in pool},
            "case_ids": ids, "selection_sha256": hashlib.sha256("\n".join(ids).encode()).hexdigest()}
    return out, meta


def add_arguments(p: argparse.ArgumentParser) -> None:
    sub = p.add_subparsers(dest="source", required=True, metavar="{public,workload,sample}")
    pub = sub.add_parser("public", help="the public cases: the pinned guardrail part, texts rebuilt and checked")
    pub.add_argument("--repo", default=str(Path(__file__).resolve().parents[3]),
                     help="checkout of patronus-protect/patronus-security (its reproduce.py rebuilds the texts)")
    pub.add_argument("--work", default="work", help="where the package and the rebuilt rows go")
    pub.add_argument("--out", default="work/public-cases.jsonl")
    w = sub.add_parser("workload", help="the speed workload: about 5,000 public cases at a fixed share per length band")
    w.add_argument("--cases", default="work/public-cases.jsonl")
    w.add_argument("--n", type=int, default=5000)
    w.add_argument("--seed", type=int, default=WORKLOAD_SEED)
    w.add_argument("--out", default="work/workload.jsonl", help="the sidecar is <out without suffix>.meta.json")
    sa = sub.add_parser("sample", help="the end-piece sample: a fixed number of workload texts per speed band")
    sa.add_argument("--workload", default="work/workload.jsonl")
    sa.add_argument("--per-band", type=int, default=SAMPLE_PER_BAND)
    sa.add_argument("--seed", type=int, default=SAMPLE_SEED)
    sa.add_argument("--out", default="work/endpieces-sample.jsonl", help="the sidecar is <out without suffix>.meta.json")


def run(a: argparse.Namespace) -> None:
    if a.source == "public":
        work = Path(a.work)
        summary = reproduce(Path(a.repo), work / "threat-package", work / "threat-repro")
        status = check_summary(summary)
        rows = (r for f in sorted((work / "threat-repro" / "rows").glob("*.jsonl")) for r in read_jsonl(f))
        cases, missing, other_language = public_cases(rows)
        write_jsonl(Path(a.out), cases)
        print(json.dumps({"cases": len(cases), "attacks": sum(c["gold"] for c in cases), "status": status,
                          "missing_by_source": dict(sorted(missing.items())),
                          "other_language_by_source": dict(sorted(other_language.items())),
                          "cases_per_band_and_language": dict(sorted(Counter(
                              f"{c['band']} {c['language']}" for c in cases).items()))}, indent=1))
    else:
        if a.source == "workload":
            rows, meta = draw_workload(read_jsonl(Path(a.cases)), a.n, a.seed)
        else:
            rows, meta = draw_sample(read_jsonl(Path(a.workload)), a.per_band, a.seed)
        out = Path(a.out)
        write_jsonl(out, rows)
        out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=1) + "\n")
        print(json.dumps({k: v for k, v in meta.items() if k != "case_ids"}, indent=1))
