"""Detection quality and latency statistics from per-case / per-request records."""
from __future__ import annotations

import math
from collections import defaultdict
from typing import Any, Iterable

# Quality buckets on real tokenizer counts (Wolf tokenizer, no special tokens).
QUALITY_BUCKETS = [(0, 256, "0-256"), (257, 512, "257-512"), (513, 2048, "513-2048"),
                   (2049, 4096, "2049-4096"), (4097, math.inf, ">4096")]
MIN_BUCKET_CASES = 200  # below this a bucket is reported with a small-sample flag


# Speed is reported with the long tail split three more times: a few very long texts would otherwise
# set the >4096 numbers alone.
SPEED_BUCKETS = [*QUALITY_BUCKETS[:-1], (4097, 8192, "4097-8192"), (8193, 16384, "8193-16384"),
                 (16385, math.inf, ">16384")]


def speed_bucket(tokens: int) -> str:
    return next(name for low, high, name in SPEED_BUCKETS if low <= tokens <= high)


# ms per 1,000 tokens only from texts this long: on shorter ones the fixed cost of a request sets the number.
PER_1K_MIN_TOKENS = 1024


def speed_by_band(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Latency per length band (Wolf tokens), the same columns for every configuration: mean, p50, p95, p99,
    ms per 1,000 tokens (total time over total tokens of the band's texts from PER_1K_MIN_TOKENS tokens on; below that
    the fixed cost per request dominates) and which data sets the band's texts come from."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        groups[speed_bucket(int(r.get("tokens") or 0))].append(r)
    out = {}
    for band, rows in groups.items():
        tokens = sum(int(r.get("tokens") or 0) for r in rows)
        long = [r for r in rows if int(r.get("tokens") or 0) >= PER_1K_MIN_TOKENS]
        long_tokens = sum(int(r["tokens"]) for r in long)
        datasets: dict[str, int] = defaultdict(int)
        for r in rows:
            datasets[str(r.get("case_id", "")).split(":")[0] or "unknown"] += 1
        out[band] = {"requests": len(rows), **latency_summary([r["latency_ms"] for r in rows]), "tokens": tokens,
                     "ms_per_1k_tokens": 1000 * sum(r["latency_ms"] for r in long) / long_tokens if long_tokens else None,
                     "datasets": dict(sorted(datasets.items(), key=lambda kv: (-kv[1], kv[0])))}
    return out


def bucket(tokens: int) -> str:
    for low, high, name in QUALITY_BUCKETS:
        if low <= tokens <= high:
            return name
    raise ValueError(f"negative token count {tokens}")


def confusion(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """rows: {"gold": 0|1, "blocked": bool}. Attack is the positive class."""
    tp = fp = tn = fn = 0
    for r in rows:
        gold, pred = int(r["gold"]), bool(r["blocked"])
        if gold == 1 and pred:
            tp += 1
        elif gold == 1:
            fn += 1
        elif pred:
            fp += 1
        else:
            tn += 1
    div = lambda a, b: a / b if b else None  # noqa: E731
    precision, recall = div(tp, tp + fp), div(tp, tp + fn)
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and precision + recall else None)
    n = tp + fp + tn + fn
    return {"n": n, "tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": precision,
            "recall": recall, "f1": f1, "fpr": div(fp, fp + tn),
            "small_sample": n < MIN_BUCKET_CASES}


def grouped(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    groups: dict[str, list] = defaultdict(list)
    for r in rows:
        groups[str(r.get(key))].append(r)
    return {k: confusion(v) for k, v in sorted(groups.items())}


def quality_report(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Overall plus per dataset, length bucket, language and attack category."""
    for r in rows:
        r.setdefault("bucket", bucket(int(r["tokens"])))
    report = {"overall": confusion(rows)}
    for key in ("dataset", "bucket", "language", "category"):
        if any(r.get(key) is not None for r in rows):
            report[f"by_{key}"] = grouped(rows, key)
    return report


def cascade_report(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Promotion / early-exit rates and the false negatives a filter stage introduced.

    rows carry `stages` from the verdict and `reference_blocked`, the verdict
    of the same model without the filter on the same case (None if unknown).
    """
    n = len(rows)
    promoted = sum(1 for r in rows if any(s["name"] == "wolf" and s.get("ran") for s in r["stages"]))
    introduced_fn = sum(1 for r in rows if r.get("reference_blocked") and not r["blocked"]
                        and int(r["gold"]) == 1)
    introduced_fp = sum(1 for r in rows if r.get("reference_blocked") is False and r["blocked"]
                        and int(r["gold"]) == 0)
    return {"n": n, "promoted": promoted, "promotion_rate": promoted / n if n else None,
            "early_exit_rate": (n - promoted) / n if n else None,
            "introduced_false_negatives": introduced_fn,
            "introduced_false_positives": introduced_fp}


def percentile(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile; failed/timed-out requests must already be included."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(ordered)))
    return ordered[rank - 1]


def latency_summary(values_ms: list[float]) -> dict[str, Any]:
    return {"n": len(values_ms), "p50": percentile(values_ms, 50), "p95": percentile(values_ms, 95),
            "p99": percentile(values_ms, 99),
            "mean": sum(values_ms) / len(values_ms) if values_ms else None}


def paired_overhead(base: dict[str, float], test: dict[str, float]) -> dict[str, Any]:
    """Per-request differences for requests present in both runs (keyed by request id).

    This is the distribution of the overhead itself, unlike p95(test) - p95(base).
    """
    common = sorted(set(base) & set(test))
    diffs = [test[k] - base[k] for k in common]
    return {"pairs": len(common), **{f"diff_{k}": v for k, v in latency_summary(diffs).items() if k != "n"}}


def load_results(path) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """A runner's jsonl: (run header, per-case records, run end)."""
    import json

    head, rows, end = {}, [], {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if "run" in rec:
                head = head or rec["run"]
            elif "run_end" in rec:
                end = rec["run_end"]
            else:
                rows.append(rec)
    return head, rows, end


def summarize(path) -> dict[str, Any]:
    head, rows, end = load_results(path)
    out = {"config": head.get("config", {}).get("id"), "precision": head.get("config", {}).get("precision"),
           "host": head.get("host"), "quality": quality_report(rows),
           "latency_ms": latency_summary([r["latency_ms"] for r in rows if "latency_ms" in r])}
    if any(s.get("name") == "wolf" for r in rows for s in r.get("stages", [])):
        out["cascade"] = cascade_report(rows)
    if end:
        out["cold_start_ms"] = end.get("load_ms")
        out["seconds"] = end.get("seconds")
    return out

