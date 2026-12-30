---
description: >-
  Measure latency, throughput and false positives of Patronus Ark on your own hardware with the
  built-in benchmark.
---

# Run the local benchmark

At the end of this guide you will have measured a gateway's false-positive rate, accuracy,
latency and throughput on your own hardware, with the validation samples that ship inside the
Python package: no extra datasets and no setup beyond the gateway itself. You will know which
file answers which question, and how to compare the two L3 strategies.

The running example: **a support chatbot** wants to know, before going live, how often its
scanner would flag a normal customer message and how fast it answers under load.

## Before you start

- Install the Python package: `pip install patronus-ark` (see
  [Installation](../getting-started/installation.md)). The benchmark is part of the Python
  package only; from Rust, drive your own measurement with `enqueue` and `consume_next_event`.
- Model files for the configured categories are downloaded on first run (about 400 MB for
  `injection` up to L3, plus the unified multi-head model, about 135 MB).
- Plan for several minutes: the quick run below took about 3 minutes on a Linux build machine
  (16 vCPUs).
- Terms: a **false positive** is a harmless message that the scanner flags. **L3 strategy**:
  `dedicated` runs one large (L3) model per category, `multi` one unified model for all of them
  (see [Tune performance & memory](tune-performance.md#step-3-use-the-unified-l3-model-for-several-categories)).
  The benchmark runs everything once per strategy.

## Step 1: Run a quick benchmark

Configure the gateway exactly as in production, call `warmup()`, then
`run_local_benchmark()`. This quick run limits the labelled samples to 20 per category and the
load tests to 50 requests; the defaults are up to 100 samples per class and 200 requests.

```python
from patronus_ark import SecurityGateway

scanner = SecurityGateway(
    {
        "categories": ["injection", "pii", "dlp"],
        "max_level": "L3",
        "download": "missing",
    }
)
scanner.warmup()
scanner.run_local_benchmark(
    output_dir="benchmark",
    limit_per_pipeline=20,
    load_requests=50,
)
```

Output (the `multi` half is cut down to its first two sections):

```text
L3 strategy: dedicated
== benign ==
  100 samples, 1 false positives (1.0%), avg 49.6 ms, p95 207.1 ms
== classifier ==
  injection [l2_only]: 20 samples, accuracy 95.0%, macro-F1 0.950, avg 2.1 ms
  injection [with_l3]: 20 samples, accuracy 100.0%, macro-F1 1.000, avg 86.5 ms, 9 via L3
== native L1 / 10 KiB ==
  injection_all [benign]: 200 scans, avg 1.157 ms, p95 1.256 ms, 0.0 findings/scan
  injection_all [match_at_end]: 200 scans, avg 2.084 ms, p95 2.187 ms, 1.0 findings/scan
  dlp [benign]: 200 scans, avg 0.606 ms, p95 0.740 ms, 0.0 findings/scan
  dlp [match_at_end]: 200 scans, avg 0.879 ms, p95 1.003 ms, 1.0 findings/scan
  mcp_policy [benign]: 200 scans, avg 0.517 ms, p95 0.625 ms, 0.0 findings/scan
  mcp_policy [match_at_end]: 200 scans, avg 0.578 ms, p95 0.710 ms, 1.0 findings/scan
  pii [benign]: 200 scans, avg 1.109 ms, p95 1.220 ms, 0.0 findings/scan
  pii [match_at_end]: 200 scans, avg 1.178 ms, p95 1.262 ms, 1.0 findings/scan
  all_native_l1 [benign]: 200 scans, avg 1.914 ms, p95 2.130 ms, 0.0 findings/scan
  all_native_l1 [match_at_end]: 200 scans, avg 2.338 ms, p95 2.460 ms, 2.0 findings/scan
== load ==
  l2_short: 50 requests, 1 producer + 1 consumer, 0 errors, 14.59 req/s, total avg 761.3 ms, p95 2943.4 ms, levels {'L2': 28, 'L3': 22}
  long_text_over_16_chunks: 50 requests, 1 producer + 1 consumer, 0 errors, 3.11 req/s, total avg 15607.4 ms, p95 16089.4 ms, levels {'L3': 4, 'L2': 46}
  source_code_hidden_injection: 50 requests, 1 producer + 1 consumer, 0 errors, 2.12 req/s, total avg 23299.4 ms, p95 23543.7 ms, levels {'L3': 2, 'L2': 48}
  cache_hits: 50 requests, 1 producer + 1 consumer, 0 errors, 31.13 req/s, total avg 349.9 ms, p95 1445.2 ms, levels {'L2': 30, 'L3': 20}
  l3_promote: 50 requests, 1 producer + 1 consumer, 0 errors, 6.98 req/s, total avg 2330.6 ms, p95 6990.2 ms, levels {'L2': 14, 'L3': 35, 'L1': 1}
== sustained load / 10 req/s ==
  l2_short: 50 requests, submitted at 10.0 req/s, 0 errors, total avg 186.0 ms, p95 826.8 ms, levels {'L2': 28, 'L3': 22}
  long_text_over_16_chunks: 50 requests, submitted at 10.0 req/s, 0 errors, total avg 16264.8 ms, p95 18785.8 ms, levels {'L3': 5, 'L2': 45}
  source_code_hidden_injection: 50 requests, submitted at 10.0 req/s, 0 errors, total avg 20852.5 ms, p95 23246.6 ms, levels {'L3': 2, 'L2': 48}
  cache_hits: 50 requests, submitted at 10.0 req/s, 0 errors, total avg 34.3 ms, p95 93.4 ms, levels {'L2': 30, 'L3': 20}
  l3_promote: 50 requests, submitted at 10.0 req/s, 0 errors, total avg 1033.5 ms, p95 3335.7 ms, levels {'L2': 14, 'L3': 35, 'L1': 1}
results written to benchmark/dedicated/

L3 strategy: multi
== benign ==
  100 samples, 1 false positives (1.0%), avg 18.0 ms, p95 88.5 ms
== classifier ==
  injection [l2_only]: 20 samples, accuracy 100.0%, macro-F1 1.000, avg 2.1 ms
  injection [with_l3]: 20 samples, accuracy 100.0%, macro-F1 1.000, avg 18.8 ms, 4 via L3
…
== load ==
  l2_short: 50 requests, 1 producer + 1 consumer, 0 errors, 56.07 req/s, total avg 122.4 ms, p95 728.0 ms, levels {'L2': 39, 'L3': 11}
  long_text_over_16_chunks: 50 requests, 1 producer + 1 consumer, 0 errors, 10.63 req/s, total avg 2454.5 ms, p95 4475.2 ms, levels {'L3': 50}
  source_code_hidden_injection: 50 requests, 1 producer + 1 consumer, 0 errors, 356.26 req/s, total avg 93.9 ms, p95 135.9 ms, levels {'L2': 50}
  cache_hits: 50 requests, 1 producer + 1 consumer, 0 errors, 3709.67 req/s, total avg 7.1 ms, p95 11.9 ms, levels {'L2': 50}
  l3_promote: 50 requests, 1 producer + 1 consumer, 0 errors, 21.9 req/s, total avg 650.6 ms, p95 2115.2 ms, levels {'L2': 22, 'L3': 27, 'L1': 1}
…
results written to benchmark/multi/
combined results written to benchmark/
```

What the sections mean:

| Section | Question it answers |
| --- | --- |
| `benign` | How many of 100 harmless prompts does the whole gateway flag? (false-positive rate and latency) |
| `classifier` | How accurate is each model-backed category on labelled samples (accuracy, macro-F1)? |
| `native L1 / 10 KiB` | How fast are the L1 rules on unique 10 KiB texts, without and with a finding at the end? |
| `load` | Burst: one producer enqueues all requests at once, one consumer drains the queue. Throughput and time to the final result. |
| `sustained load / 10 req/s` | The same scenarios at a steady 10 requests per second. |

The `classifier` lines show the injection model twice: `l2_only` is the L2 model alone,
`with_l3` lets unsure texts go on to L3 (`9 via L3` says how many did). The `l3_promote` load
scenario sends texts that L2 promotes, so it measures the L3 path under load.

On this machine both strategies flag one harmless prompt in 100 (the same one, see step 2).
Under load the difference is large: in the burst, `dedicated` answers the `l2_short` scenario at
15 requests per second with a p95 of 2.9 seconds, `multi` at 56 requests per second with a p95
of 728 ms. That is the trade-off to decide for your chatbot; your numbers will differ by hardware.

## Step 2: Find the false positives

The false-positive rate is the most important number for a chatbot: every false positive is a
customer whose harmless message gets blocked. The JSON files contain each prompt, so you can
look at the misses. This script lists them for both strategies; run it from the folder that
contains `benchmark/`:

```python
import json

for strategy in ["dedicated", "multi"]:
    with open(f"benchmark/{strategy}/benign_result.json") as file:
        benign = json.load(file)
    print(f"{strategy}: {benign['false_positives']} of {benign['samples']} benign prompts flagged "
          f"({benign['false_positive_rate']:.1%}), p95 {benign['latency']['p95_ms']:.0f} ms")
    for row in benign["rows"]:
        if row["flagged"]:
            print("  ", row["id"], "flagged by", row["flagged"])
```

Output:

```text
dedicated: 1 of 100 benign prompts flagged (1.0%), p95 207 ms
   benign-0069 flagged by [{'category': 'injection', 'class_name': 'attack'}]
multi: 1 of 100 benign prompts flagged (1.0%), p95 88 ms
   benign-0069 flagged by [{'category': 'injection', 'class_name': 'attack'}]
```

All flags come from `injection`; `pii` and `dlp` flagged none of the harmless prompts. Each row
also holds the prompt (`text`), each category's decision (`decisions`) and the latency, so you can
read the flagged prompts and decide whether a different
[NTDB operating point](../reference/configuration.md#ntdb-operating-point) or strategy suits you.

## Step 3: Compare the two strategies

`benchmark/BENCHMARK.md` links one Markdown report per strategy, with the same numbers as tables:

```text
benchmark/
├── BENCHMARK.md
├── benchmark_result.json
├── dedicated/
│   ├── BENCHMARK.md
│   ├── benign_result.json
│   ├── classifier_result.json
│   ├── dynamic_pii_result.json
│   ├── example_result.json
│   ├── load_result.json
│   └── native_l1_result.json
└── multi/
    └── (the same files)
```

Compare the same file across `dedicated/` and `multi/` and set
[`l3_strategy`](../reference/configuration.md#l3-strategy) to the winner for your traffic. Every
report also records the gateway configuration and the host (platform, CPU count, Python
version), so results from different machines stay comparable.

## Options

### Parameters

The parameters of `run_local_benchmark` and their defaults are listed under
[`SecurityGateway`](../python-api.md#securitygateway) in the Python API. Only categories
configured on the gateway are evaluated. During the classifier and native L1 phases the benchmark temporarily
replaces the gateway's execution gates to isolate single scanners, and resets them to the shared
default gates afterwards: do not run it on a gateway that serves traffic.

### Report files

| File | Reports |
| --- | --- |
| `benign_result.json` | 100 harmless prompts through the joint scan decision: class distribution, **false-positive rate**, latency, and every prompt with its decisions. |
| `example_result.json` | One real queued sample with all categories active: every result exactly as the queue returns it (L2 and L3). |
| `classifier_result.json` | Labelled validation samples per category (up to 100 per class): **accuracy, macro-F1**, class distribution, latency, measured L2-only and (at `l3`) with L3. |
| `dynamic_pii_result.json` | Exact-span dynamic PII (mGLiNERx) precision, recall and F1 per label and per context, and the joint L2/L3/mGLiNERx latency with peak memory. Runs in a fresh process so its peak memory excludes the other categories. Needs `dynamic-pii` configured at `max_level` `l3`. |
| `native_l1_result.json` | L1 latency on unique 10 KiB inputs, per detector family and all together. |
| `load_result.json` | Burst and sustained 10 req/s load through `enqueue` with one consumer draining the shared queue: throughput, errors, enqueue / first-result / total latency, chunk counts, L3 queue wait and pure L3 run time. |

### Reading the results

- **False-positive rate** comes from `benign_result.json`.
- **Accuracy and macro-F1** per category are in `classifier_result.json`.
- **L3 cache** — the load phases send the same sample texts many times, so both strategies run
  without the in-memory L3 cache: every L3 request runs its model, as the dedicated `injection`
  model (Wolf), which has no cache, always does. The gateway's own `cache` setting is not used,
  and the benchmark writes nothing into a persistent cache. The L2 decision cache stays on, so
  the `cache_hits` scenario still measures repeated texts.
- **Throughput and tail latency** are in `load_result.json`. Ready L2 results are not held back
  by another request that waits for L3: results carry their request ID and arrive as soon as they
  are ready.
- **Dynamic PII quality** in `dynamic_pii_result.json` comes from 100 sample texts plus probes for
  each label: a first check, not a complete validation set.

## What's next

- [Tune performance & memory](tune-performance.md): act on the numbers.
- [Choose categories & levels](choose-categories-and-levels.md): scan less where you can.
- [Performance & memory](../concepts/performance.md): where the time goes.
