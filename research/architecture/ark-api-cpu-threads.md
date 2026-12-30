# How an ark-api worker uses its CPU cores

This page describes how one ark-api worker spreads its work over the CPU cores of its container,
why the defaults are what they are, and the measurements behind them. It applies to the HTTP API
worker only. Ark Core and Ark as libraries keep their own defaults (one L3 thread, one session per
document, one ONNX thread per model run), so their memory and behaviour do not change.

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
| L3 places, shared by Wolf, Tiger Guard and mGLiNERx (`execution.max_sessions` of each model caps its sessions) | cores / `intra_threads` | cores / `intra_threads` |
| `execution.parallel_windows` of `wolf`, `tiger_guard` and `dynamic_pii` (windows of one document side by side) | on | off |
| Gateway `max_inflight_per_worker` | the worker's `l3_threads` | – |

So on 8 vCPU one worker runs 8 L1/L2 workers, 8 L3 threads, and 4 L3 places of 2 threads each.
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

## One L3 pool for Wolf, Tiger Guard and mGLiNERx

The L3 models in a worker share one budget of places: the cores divided by
`onnx_runtime.intra_threads`, so 4 on 8 vCPU. Each model run (a Wolf or Tiger Guard window batch,
an mGLiNERx window) holds one place, on a set of ONNX sessions of its own model:

- **Sessions per model, places shared.** A model loads one more set of sessions only when a run
  of it holds a place and none of its sets is free. Its weights are in memory once, prepacked, and
  its sets never outnumber the places. `execution.max_sessions` of `wolf`, `tiger_guard` or
  `dynamic_pii` caps one model further.
- **One model alone gets every place; several share them.** When only Wolf runs, its windows use
  all 4 places; when Wolf and mGLiNERx run at once, each gets places as they free up. Places go to
  waiting runs oldest first, among models still under their cap, so one model's long document
  does not starve the others.
- **Windows side by side.** With `parallel_windows` (on in a worker for `wolf`, `tiger_guard` and
  `dynamic_pii`) the windows of one text run on free places at once; the answer is exactly that of
  one window after another. L3 jobs of every model run from all `l3_threads` at once; a job that
  waits for a place stops at its inference budget.
- **mGLiNERx.** Its windows are word windows (`chunk_size_words`, `chunk_overlap_words`); its
  inference budget (`timeout_ms`, `timeout_per_chunk_ms`, `max_timeout_ms`) holds while it waits
  for a place and between windows. Only the experts the worker switches on (`experts`,
  `conditional_experts`, minus those its own `mglinerx:<id>: false` gates turn off) are downloaded
  and loaded, so a set of its sessions is the shared graph plus those experts' graphs.
- **Not on the CPU.** On a GPU each model keeps one place of its own; with `triton.mglinerx` or
  Wolf on Triton the server schedules the runs, and the pool does not apply.

## Why L1 and L2 on every core

L1 needs a few milliseconds per text, but a worker with one queue worker runs one text at a time
through it. With one worker per machine that single thread became the limit: Ark L1 alone (O3)
served 499 requests per second with 16 clients on 8 vCPU. With one queue worker per core it
served 992. A Wolf-heavy load hardly changes (72.3 against 70 requests per second), because there
L3 is the limit.

## Changing the balance

- Lower memory: cap the sessions of an L3 model with its `execution.max_sessions` (`wolf`,
  `tiger_guard` or `dynamic_pii`), or of every L3 model with `PATRONUS_L3_MAX_SESSIONS`; the old
  name `PATRONUS_WOLF_MAX_SESSIONS` is still read until 0.3.0. See
  [The L3 pool](../../docs/reference/configuration.md#the-l3-pool). Each busy Wolf session holds
  about 0.8 GiB of working memory.
- Faster single texts at low load: raise `onnx_runtime.intra_threads` (4 on 8 vCPU), at the cost of
  throughput under load.
- The old behaviour: `queue_workers: 1`, `onnx_runtime.intra_threads: 1`, `l3_threads: 1`, and
  `gateway.max_inflight_per_worker: 1`.

The steps are in the HTTP API guide, section "Use all cores of one machine"
(`docs/how-to/deploy-http-api.md`).
