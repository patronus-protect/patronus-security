# How an ark-api worker uses its CPU cores

This page describes how one ark-api worker spreads its work over the CPU cores of its container,
why the defaults are what they are, and the measurements behind them. It applies to the HTTP API
worker only. Ark Core and Ark as libraries keep their own defaults (one L3 thread, one Wolf session
per document, one ONNX thread per model run), so their memory and behaviour do not change.

## What runs where

A request goes through two stages inside one worker:

1. **L1 and L2** run on the worker's queue workers (`queue_workers`). Each one handles one request
   at a time.
2. **L3 (Wolf)** runs on the worker's L3 threads (`l3_threads`). Wolf cuts a text into windows of
   2,048 tokens (overlap 64). Each window is one ONNX Runtime run on one Wolf session. A text of up
   to about 2,000 tokens is one window; a 20,000-token text is about ten.

The text length matters only because of the windows. Several windows (a long text, or many texts
at once) can run side by side on several sessions. A single window can only get faster from more
ONNX threads inside its own run (`onnx_runtime.intra_threads`).

## The defaults of a worker

All of them follow the CPU cores the worker's process may use (a container's CPU limit counts):

| Setting | Default in a worker | Library default |
|---|---|---|
| `queue_workers` (L1 and L2 in parallel) | one per core, at most 16 | 2 |
| `l3_threads` (documents in L3 at once) | one per core, at most 16 | 1 |
| `onnx_runtime.intra_threads` (threads of one model run) | 2 | 1 |
| Wolf sessions (`wolf.execution.max_sessions` caps them) | cores / `intra_threads` | cores / `intra_threads` |
| `wolf.execution.parallel_windows` (windows of one document side by side) | on | off |
| Gateway `max_inflight_per_worker` | the worker's `l3_threads` | – |

So on 8 vCPU one worker runs 8 L1/L2 workers, 8 L3 threads, and 4 Wolf sessions of 2 threads each.
One worker with all cores replaces several small workers on the same machine.

## Why two ONNX threads per session

The thread count of a session is fixed when the session is built. It trades a single text's speed
against how many texts run at once:

- more threads per session: one window finishes sooner, but there are fewer sessions, so fewer
  windows run at once;
- fewer threads per session: more windows run at once, but each one alone is slower.

ONNX Runtime can also run every session on one process-wide thread pool, which would let a lone
window use every core and many windows share them. We tried it: the worker started the pool with
one thread per core before loading any model, and its log confirmed the pool. A single window was
exactly as slow as with one thread per session, so the shared pool does not split one window over
the cores. The worker does not use it.

Measured on one AWS `c7i.4xlarge` (Intel Xeon), the worker pinned to 8 vCPU, Wolf Edge fp32 on the
CPU, Ark L1 (standard cuts) in front (benchmark configuration O6 of `evaluations/guardrail-benchmark`),
one worker with L1/L2 on all cores:

| ONNX threads per session (sessions) | 1 text, 257–512 tokens | 1 text, 513–2,048 | 1 text, over 16,384 | 16 clients, requests/s | Peak memory |
|---|---|---|---|---|---|
| 1 (8) | 28.0 ms | 59.0 ms | 335 ms | 72.3 | 2.3 GiB |
| **2 (4)** | **17.4 ms** | **34.4 ms** | **201 ms** | **79.2** | **1.6 GiB** |
| 4 (2) | 15.2 ms | 27.1 ms | 168 ms | 63.6 | 1.2 GiB |
| 8 (1) | 13.6 ms | 21.7 ms | 142 ms | 44.9 | 0.9 GiB |
| shared pool, 8 threads (8) | 27.7 ms | 57.3 ms | 329 ms | 72.7 | – |
| former layout: 3 workers of 2.5 CPUs, 3 threads each | 16.6 ms | 31.9 ms | 193 ms | 68.3 | 1.5 GiB |

The single-text columns are mean latencies of one client. With Wolf reading most of each text
(Ark L1 with the `wolf` cuts, configuration O5):

| ONNX threads per session | 1 text, 0–256 tokens | 1 text, 513–2,048 | 1 text, over 16,384 | 16 clients, requests/s | Peak memory |
|---|---|---|---|---|---|
| former layout (3 workers of 2.5 CPUs, 3 threads each) | 42 ms | 661 ms | 17.5 s | 2.6 | 1.9 GiB |
| 1 | 60 ms | 1,444 ms | 7.2 s | 3.3 | 5.9 GiB |
| **2** | **42 ms** | **762 ms** | **6.4 s** | **3.2** | **3.2 GiB** |
| 4 | 38 ms | 490 ms | 6.9 s | 2.8 | 1.6 GiB |

Two threads is the best balance of the counts measured. Against the former layout: single short
texts are as fast, texts over 16,384 tokens are about three times faster, and more requests are
served under load. Two things are worse: a single text of 513 to 2,048 tokens that Wolf reads
whole takes 15 % longer (762 against 661 ms), and the worker's peak memory is higher when Wolf reads
long texts (3.2 against 1.9 GiB). Against one thread per session it is faster everywhere and uses
less memory. Four or eight threads make a lone text faster but lose under load.

## mGLiNERx (dynamic PII)

mGLiNERx, the dynamic PII model, runs on the same L3 threads as Wolf but works differently:

- **One session set, one job at a time.** The worker holds one mGLiNERx runtime: the shared graph
  and the BIO and fusion graph of each loaded expert. A dynamic PII job holds it for its whole
  run, so a second dynamic PII job waits on its L3 thread until the first is done. Other L3 jobs
  (Wolf) keep running on the other threads.
- **Windows one after another.** mGLiNERx cuts a text into word windows (`chunk_size_words`,
  `chunk_overlap_words`) and runs them in order on that runtime; one long text does not spread
  over several cores. Its inference budget (`timeout_ms`, `timeout_per_chunk_ms`,
  `max_timeout_ms`) is checked between windows.
- **Its threads.** Each graph run uses the worker's `onnx_runtime.intra_threads` (2 in a worker)
  on the worker's `execution_backend`, like every other ONNX model.
- **Memory.** Only the experts the worker switches on (`experts`, `conditional_experts`, minus
  those its own `mglinerx:<id>: false` gates turn off) are downloaded and loaded, so its memory is
  the shared graph plus those experts' graphs. With `triton.mglinerx` the graphs run on the Triton
  server instead.

A pool of mGLiNERx sessions with windows side by side is not built.

## Why L1 and L2 on every core

L1 needs a few milliseconds per text, but a worker with one queue worker runs one text at a time
through it. With one worker per machine that single thread became the limit: Ark L1 alone (O3)
served 499 requests per second with 16 clients on 8 vCPU. With one queue worker per core it
served 992. A Wolf-heavy load hardly changes (72.3 against 70 requests per second), because there
L3 is the limit.

## Changing the balance

- Lower memory: cap Wolf's sessions with `wolf.execution.max_sessions` (or
  `PATRONUS_WOLF_MAX_SESSIONS`). Each busy session holds about 0.8 GiB of working memory.
- Faster single texts at low load: raise `onnx_runtime.intra_threads` (4 on 8 vCPU), at the cost of
  throughput under load.
- The old behaviour: `queue_workers: 1`, `onnx_runtime.intra_threads: 1`, `l3_threads: 1`, and
  `gateway.max_inflight_per_worker: 1`.

The steps are in the HTTP API guide, section "Use all cores of one machine"
(`docs/how-to/deploy-http-api.md`).
