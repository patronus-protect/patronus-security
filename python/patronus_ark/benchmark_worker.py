# SPDX-License-Identifier: AGPL-3.0-only
"""Fresh-process worker for isolated Injection L2/L3 plus dynamic PII benchmarks."""

import json
import sys

from . import SecurityGateway
from .benchmark import (
    DYNAMIC_PII_LABELS,
    _benchmark_dynamic_config,
    _process_peak_rss_mb,
    _run_l2_l3_dynamic_pii_latency,
)


def main():
    payload = json.load(sys.stdin)
    config = payload["gateway"]
    process_start_peak_rss_mb = _process_peak_rss_mb()
    gateway = SecurityGateway(
        {
            **config,
            "categories": ["injection", "dynamic-pii"],
            "max_level": "l3",
            "download": "never",
            "dynamic_pii": _benchmark_dynamic_config(DYNAMIC_PII_LABELS[:30]),
        }
    )
    gateway.warmup()

    warmup_text = payload["samples"][0]["text"] + " isolated-memory-warmup"
    for _ in range(2):
        gateway.scan(warmup_text, categories=["injection", "dynamic-pii"])

    result = _run_l2_l3_dynamic_pii_latency(
        gateway,
        payload["samples"],
        process_start_peak_rss_mb,
    )
    result["memory"]["scope"] = ["injection", "dynamic-pii"]
    result["memory"]["fresh_process"] = True
    json.dump(result, sys.stdout)


if __name__ == "__main__":
    main()
