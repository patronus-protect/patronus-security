"""The public evaluation cases, the speed workload drawn from them, and the seal of a private set.

Public data is the `guardrail` part of the Hugging Face dataset `ark-threat-comparison` at one pinned
revision. The part holds the manifest of 64,304 cases (one or more inputs, one gold label in the
prompt-injection view, Wolf token count, length band; its `language` field is empty) and the texts whose licence allows sharing; the
other texts are rebuilt from their pinned upstream files by the repository's `scripts/l1_threat/reproduce.py`,
which checks every file and every text by SHA-256. `gbench data public` downloads the package, runs that
script and writes the cases in the harness case format (jsonl, one object per case)::

    {"case_id", "gold": 0|1, "dataset", "language", "tokens", "inputs", "texts": [...], "band"}

`tokens` is the Wolf token count of all inputs (as the manifest records it), `band` its length band
(`metrics.QUALITY_BUCKETS`). A case is an attack when any of its inputs is.

Only English and German are measured (owner decision 2026-12-16). The package names no language, so
`detect_language` reads it from the texts (langid, the first `LANGID_CHARS` characters of each input);
a case whose inputs are not all English or all German is left out, and its language is `en` or `de`.

    git clone --depth 1 https://github.com/patronus-protect/patronus-security repo
    gbench data public --repo repo            # -> work/public-cases.jsonl
    gbench data workload                      # -> work/workload.jsonl and work/workload.meta.json

The speed workload is about 5,000 single-input cases of that file, drawn with a fixed seed so that the
five length bands have the fixed shares of `BAND_SHARE`; anyone rebuilds the same selection (its hash is
in the sidecar). `gbench data seal` commits to a private case file without publishing it.

    gbench data sample                        # -> work/endpieces-sample.jsonl and .meta.json

The latency measurement of `gbench speed` runs on a sample of the workload: `SAMPLE_PER_BAND` texts per speed band
(`metrics.SPEED_BUCKETS`, fewer where a band has fewer), drawn with a fixed seed; the sidecar lists the case ids
and their hash.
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
    """The status counts of the guardrail part in `reproduce.py`'s verify.json, after its seal check.

    Raises when the seal is not the pinned one or a shipped text differs from the manifest.
    """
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
    """Cases from the guardrail rows `reproduce.py run` wrote; the first counter lists, per source, the rows whose
    texts could not be rebuilt (they are not cases: nothing can be scored on them), the second the rows left out
    because they are not English or German."""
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
    """Download the pinned package, run the repository's reproduce script over it and return its verify.json.

    The script exits 1 when a check of the other parts differs; the guardrail part is checked by
    `check_summary`, so only an error (exit 2 and above) stops here.
    """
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
    """n single-input cases with the band quotas of `share`, and the sidecar describing the selection.

    Only single-input cases are drawn: a request carries one text, so its token count is the case's.
    A band the cases cannot fill stays short (`shortfall`); it is never padded. Cases are ordered by id
    before the seeded draw, so the selection does not depend on the order of the file.
    """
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


def draw_sample(rows: Iterable[dict[str, Any]], per_band: int, seed: int,
                keep: frozenset[str] = frozenset()) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """`per_band` workload rows per speed band (all of a smaller band), ordered by length, and the sidecar.

    Rows are ordered by id before the seeded draw, so the sample does not depend on the order of the file.
    The texts in `keep` (an earlier sample, whose measurements stay valid) are taken first, up to `per_band`
    in a band, and the seeded draw fills what is missing.
    """
    pool: dict[str, list[dict[str, Any]]] = {name: [] for _, _, name in metrics.SPEED_BUCKETS}
    kept: dict[str, list[dict[str, Any]]] = {name: [] for name in pool}
    for r in sorted(rows, key=lambda r: r["case_id"]):
        (kept if r["case_id"] in keep else pool)[metrics.speed_bucket(int(r["tokens"]))].append(r)
    rng = random.Random(seed)
    out = [r for name, group in pool.items()
           for r in [*kept[name][:per_band], *rng.sample(group, min(max(per_band - len(kept[name]), 0), len(group)))]]
    out.sort(key=lambda r: (r["tokens"], r["case_id"]))
    ids = sorted(r["case_id"] for r in out)
    meta = {"cases": len(out), "seed": seed, "per_band": per_band,
            "band_counts": {b: sum(metrics.speed_bucket(int(r["tokens"])) == b for r in out) for b in pool},
            "case_ids": ids, "selection_sha256": hashlib.sha256("\n".join(ids).encode()).hexdigest()}
    return out, meta


def seal(cases: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """A commitment to a private case list: no text, no ids in clear, only digests and counts.

    `cases_sha256` covers every case's id, text SHA-256 and gold, sorted, so a
    later audit with access can show the set was not changed after the fact.
    """
    lines, gold, datasets_ = [], Counter(), Counter()
    for c in cases:
        text_sha = c.get("text_sha256") or hashlib.sha256(c["text"].encode("utf-8")).hexdigest()
        lines.append(f"{c['case_id']}\t{text_sha}\t{int(c['gold'])}")
        gold[int(c["gold"])] += 1
        datasets_[c.get("dataset")] += 1
    lines.sort()
    digest = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    return {"cases": len(lines), "attacks": gold[1], "benign": gold[0], "datasets": len(datasets_),
            "cases_sha256": digest}


def add_arguments(p: argparse.ArgumentParser) -> None:
    sub = p.add_subparsers(dest="source", required=True, metavar="{public,workload,sample,seal}")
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
    sa.add_argument("--extend", help="an earlier sample (jsonl): its texts stay in, the draw fills the bands up to --per-band")
    sa.add_argument("--out", default="work/endpieces-sample.jsonl", help="the sidecar is <out without suffix>.meta.json")
    s = sub.add_parser("seal", help="the seal of a private case file")
    s.add_argument("--cases", required=True)
    s.add_argument("--out", required=True)


def run(a: argparse.Namespace) -> None:
    if a.source == "public":
        work = Path(a.work)
        summary = reproduce(Path(a.repo), work / "threat-package", work / "threat-repro")
        status = check_summary(summary)
        rows = (r for f in sorted((work / "threat-repro" / "rows").glob("*.jsonl")) for r in read_jsonl(f))
        cases, missing, other_language = public_cases(rows)
        write_jsonl(Path(a.out), cases)
        print(json.dumps({"cases": len(cases), "attacks": sum(c["gold"] for c in cases), "status": status,
                          "missing_by_source": dict(sorted(missing.items())), "seal_ok": True,
                          "other_language_by_source": dict(sorted(other_language.items())),
                          "cases_per_band": dict(Counter(c["band"] for c in cases)),
                          "cases_per_language": dict(Counter(c["language"] for c in cases)),
                          "cases_per_band_and_language": dict(sorted(Counter(
                              f"{c['band']} {c['language']}" for c in cases).items()))}, indent=1))
    elif a.source in ("workload", "sample"):
        if a.source == "workload":
            rows, meta = draw_workload(read_jsonl(Path(a.cases)), a.n, a.seed)
        else:
            keep = frozenset(r["case_id"] for r in read_jsonl(Path(a.extend))) if a.extend else frozenset()
            rows, meta = draw_sample(read_jsonl(Path(a.workload)), a.per_band, a.seed, keep)
        out = Path(a.out)
        write_jsonl(out, rows)
        out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=1) + "\n")
        print(json.dumps({k: v for k, v in meta.items() if k != "case_ids"}, indent=1))
    else:
        Path(a.out).write_text(json.dumps(seal(read_jsonl(Path(a.cases))), indent=1) + "\n")
