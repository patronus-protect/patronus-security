---
description: >-
  Where the time and memory of a Patronus Ark scan go, how caching and threads change it, and how
  Smart Scan, the Runtime Engine and Adaptive Inference speed it up.
---

# Performance & memory

Patronus Ark is built to sit in the request path on ordinary hardware — a laptop CPU, no
GPU required. This page explains where the time goes. The model formats, the tokenizer and the
L3 strategies behind it are on [Models & the NTDB format](models-and-ntdb.md); step-by-step
tuning is in [Tune performance & memory](../how-to/tune-performance.md); measured numbers are on
[How Ark compares](../benchmarks/comparison.md#speed).

## Where the time goes

The layered design means cost is proportional to how far a scan escalates:

| Layer | Typical latency (batch 1) | Runs on |
| --- | --- | --- |
| L1 native | input-dependent; large PII/DLP inputs can take milliseconds | enabled categories with native detectors |
| L2 NTDB | ~1 ms | when configured & cached |
| L3 transformer | tens of ms | only promoted requests |

Because most traffic is resolved at L1/L2, the expensive transformer runs for only the
uncertain minority. This is the single most important performance property of the system.

- **L1** runs rules behind literal anchors and, where configured, small in-memory models; no
  model is loaded per request.
- **L2** shares one tokenizer and static encoder across its packages, and promotion hands the
  token IDs to L3, so text is not tokenized twice (see [NTDB](models-and-ntdb.md#ntdb-the-l2-format)).
- **L3** runs on a background worker, off the request path, scheduled by estimated and observed
  cost (see [Architecture](architecture.md#the-l3-background-worker)). With `l3_strategy="multi"`
  several categories share one inference (see
  [dedicated vs unified](models-and-ntdb.md#dedicated-vs-unified-l3)).

## Memory: sessions and weights

An L3 ONNX session is built the first time a scan reaches that model, then held resident in RAM
until its idle TTL evicts it (see [ONNX transformers](models-and-ntdb.md#onnx-transformers-the-l3-format)).
The one exception is `dynamic-pii`: its GLiNER session is warmed eagerly during `warmup()`, before
any request, then follows the same idle-TTL eviction.

Model weights are memory-mapped from the `model.onnx.data` file that asset preparation writes
next to each downloaded graph, so a resident session holds mostly its working memory, not a heap
copy of its weights. Clean mapped pages do not count towards the process footprint, and the
operating system can drop and re-read them under memory pressure. The cache needs about as much
space as before; keep both files together when you copy a cache.

## Repeats: the model-output cache

The optional [model-output cache](architecture.md#the-model-output-cache) is the largest latency
lever for repetitive traffic: an exact-chunk hit returns stored logits from RAM in microseconds
instead of running the transformer (tens of milliseconds), and a close L2-embedding match can
propagate a non-safe verdict without any L3 inference. The `dynamic-pii` GLiNER pipeline reuses
exact chunks the same way. To turn it on, see [Configure caching](../how-to/configure-caching.md).

## Execution backend and threading

The ONNX execution provider is configured with the
[`execution_backend`](../reference/configuration.md#execution-backend) key (CPU, CoreML, CUDA, …).
Threading and spin-wait behaviour are configured with the `onnx_runtime` key. Defaults target
constrained CPU execution.

**Ark Core scanners and threads.** A scanner holds one loaded session and serves one call at a
time. In Python, a second simultaneous call on the same scanner waits until the first one is
done; calls release the GIL while they wait and while they scan, so async hosts run them on a
worker thread. In Rust, `scan` takes `&mut self`. For parallel scans, keep a pool of scanners
(one per worker). `shell_verdict` and `tool_verdict` take `&self` in Rust.

No threads per call: ONNX deadlines share one process-wide timer thread. Hosts with their own
levels and queues (like full Ark) can drive the detectors through `native::NativeEngine` with the
`ScanGateMatrix` gates.

## Faster with a licence

Everything above is free under the open-source licenses (Ark Core: MIT or Apache-2.0, Ark: AGPL-3.0). A commercial license adds three speed-ups; each is measured on its own, against
the plain model on the same hardware. The Adaptive Inference engine is part of Ark's public source; the
NTDB model packages it runs come with the license. Setup:
[Run ark-api with a licence](../how-to/deploy-commercial.md). Contact:
[enterprise page](https://patronus.studio/en/enterprise).

### Patronus Runtime Engine

Runs the same models faster and with less memory than ONNX Runtime, above all on long inputs:
1.6× to 7.1× faster at 2,048 tokens, depending on the chip. The results are the same as with
ONNX Runtime.

| | ONNX Runtime | Patronus Runtime Engine |
| --- | --- | --- |
| Latency | 7,320 ms | **1,029 ms** |
| RAM | 853 MB | **237 MB** |

Wolf Defender Small · Apple M1 · 2,048 tokens · FP32 · batch 1 · median. Tested on Apple Silicon,
Intel Xeon, AMD EPYC, Ryzen and Threadripper, and AWS Graviton
([benchmarks by CPU](https://patronus.studio/en)).

### Smart Scan

For long tool outputs, web pages, e-mails and files. A CPU pre-pass leads Wolf Defender to the
most suspicious sections, so the model reads less text; short documents are still checked in
full.

Wolf Defender Small v2.2 with Smart Scan against Wolf alone, at the shipped operating point, on
the test half of the Wolf Defender evaluation views (143,770 cases):

| Speed-up, long documents | Speed-up, all traffic | F1 | False-positive rate | Recall |
| --- | --- | --- | --- | --- |
| **2.9×** | **1.37×** | −0.3 points | +0.07 points | −0.5 points |

### Adaptive Inference

Non-Transformer Decision Blocks (NTDBs) read the encoder's intermediate state at several layers.
As soon as that state is enough for a reliable verdict, the encoder skips its remaining layers;
unclear cases run on to the next exit or the last layer. Ark runs the first exit on the CPU and
the deeper exits inside Wolf Defender, in process or on NVIDIA Triton.

Wolf Defender Small with Adaptive Inference (latency profile) against the full encoder on the
same hardware:

| | Speed-up |
| --- | --- |
| NVIDIA L4 | **1.44×** (31.8 → 22.1 ms per document) |
| AWS c7i, 8 threads | **1.38×** (415.2 → 301.8 ms per document) |

| Data set | Cases | F1 (attack class) | False-positive rate | Recall |
| --- | --- | --- | --- | --- |
| Benchmark | 354,742 | +0.08 points | +0.62 points | +0.67 points |
| Validation | 24,289 | −0.93 points | +0.48 points | −0.90 points |

[How NTDBs decide](models-and-ntdb.md)

## Measuring on your hardware

Do not trust generic numbers — measure. Every gateway can benchmark itself on the shipped
validation samples, reporting latency, throughput, false-positive rate, and per-layer timing
for both L3 strategies; see [Run the local benchmark](../how-to/run-local-benchmark.md).
