---
description: >-
  Where the time and memory of a Patronus Ark scan go, how caching and threads change it, and how to
  measure it on your own hardware.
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
The one exception is `dynamic-pii`: its mGLiNERx sessions are warmed eagerly during `warmup()`, before
any request, then follows the same idle-TTL eviction.

Model weights are memory-mapped from the `model.onnx.data` file that asset preparation writes
next to each downloaded graph, so a resident session holds mostly its working memory, not a heap
copy of its weights. Clean mapped pages do not count towards the process footprint, and the
operating system can drop and re-read them under memory pressure. The cache needs about as much
space as before; keep both files together when you copy a cache.

A session keeps the working memory of the longest text it has read. On the CPU, Wolf, Tiger Guard and
mGLiNERx give it back when the model has not run for ten seconds: one new session, loaded in the
background, replaces all the model has loaded. `onnx_runtime.release_idle_memory` switches this off, as the
HTTP API does by default.

## Repeats: the model-output cache

The optional [model-output cache](architecture.md#the-model-output-cache) is the largest latency
lever for repetitive traffic: an exact-chunk hit returns stored logits from RAM in microseconds
instead of running the transformer (tens of milliseconds), and a close L2-embedding match can
propagate a non-safe verdict without any L3 inference. The `dynamic-pii` mGLiNERx pipeline reuses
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

## Measuring on your hardware

Do not trust generic numbers — measure. Every gateway can benchmark itself on the shipped
validation samples, reporting latency, throughput, false-positive rate, and per-layer timing
for both L3 strategies; see [Run the local benchmark](../how-to/run-local-benchmark.md).
