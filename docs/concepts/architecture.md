---
description: >-
  How Patronus Ark is built: Ark Core, the Ark library, ark-api and the coordinator, the scan
  pipeline, the L3 background worker and the model-output cache.
---

# Architecture

This page explains what Patronus Ark is made of: the two packages, the components of the Ark
gateway, how it is deployed, and how the queue, the cache and the assets work. How the layers
decide is on [How a scan decides](layered-scanning.md).

## Ark Core and Ark

![Ark Core holds the detection logic: L1 rules and models, the cascade and gates, Wolf Defender and Tiger Guard, the arbiter and report. Ark adds L2, the NTDB engine, the older NTDB path, its own L3 models, L3 policies and backends, the queue, ark-api and the coordinator](../img/architecture/product-areas.svg)

| Part | Package | Licence |
| --- | --- | --- |
| Analysis modules (heuristics, L1 models, Cedar policies, facts), Wolf Defender and Tiger Guard runners, Cat and Husky | Ark Core (`patronus-ark-core`) | MIT OR Apache-2.0 |
| Execution logic: levels and gate schema, conditional gates, the cascade with escalation and early exit, L3 scheduling policy, generic chunk aggregation and arbitration | Ark Core | MIT OR Apache-2.0 |
| NTDB executor, L2 packages, threshold tables, the layered NTDB engine (its first exit is L2, its deeper exits run inside Wolf as part of L3) | Ark (`patronus-ark`) | AGPL-3.0-only or commercial |
| L3 models: unified multitask (Lion Warden), Orca Sonar, Panther Read, threat classifier, mGLiNERx | Ark | AGPL-3.0-only or commercial |
| L3 workers, model-output cache, async queue and streaming, HTTP API, coordinator | Ark | AGPL-3.0-only or commercial |

Ark Core never depends on Ark. Ark builds on Core and plugs its models into a set of traits that
Core defines; the one meant for users is the plug-in L1 detector, see
[Add external L1 signals](../how-to/external-l1-signals.md). Core's `Scanner` is synchronous and
runs L1 → L3 in place; the rest of this page is about the Ark gateway.

## The big picture

Ark is a **Rust core** with a thin **Python binding**. The core owns all scanning logic, model
execution, asset management, and the async worker; the Python layer is a typed convenience
wrapper over the same gateway object.

```mermaid
flowchart TB
    subgraph client["Your application"]
        Py["Python<br/>patronus_ark.SecurityGateway"]
        Rs["Rust<br/>patronus_ark::SecurityGateway"]
    end

    Py -->|PyO3| GW
    Rs --> GW

    subgraph core["Rust core (patronus-ark)"]
        GW["SecurityGateway<br/>(orchestrator + request registry)"]
        GW --> PIPE["Per-category Pipelines"]
        PIPE --> L1["L1 · rules and L1 models<br/>(PII / DLP / attack classes / shell_command / tool_call)"]
        PIPE --> L2["L2 · NTDB executor<br/>(shared tokenizer + static embedder + ONNX heads)"]
        L2 -.promote + token IDs.-> WORKER["L3 background worker<br/>(cost-scheduled queue)"]
        WORKER --> L3["L3 · ONNX transformers<br/>(RAM-resident, TTL-evicted)"]
        WORKER -.check.-> CACHE["Model-output cache<br/>(logits · similarity · PII)"]
        GW --> ASSETS["Asset manager<br/>(download · verify · cache)"]
        L2 --> ASSETS
        L3 --> ASSETS
    end

    ASSETS -->|first use only| HF["Hugging Face<br/>Patronus model repos"]
    WORKER -->|results| QUEUE[["Shared result queue"]]
    L1 --> QUEUE
    L2 --> QUEUE
    QUEUE --> Py
    QUEUE --> Rs
```

## Components

### SecurityGateway

The orchestrator and the only public entry point. It:

- holds the **configuration** (categories, `max_level`, L3 strategy, execution gates, backend);
- builds one **pipeline per category**;
- owns the **request registry** that tracks which scanners and promoted L3 jobs may still
  publish an event for a given request ID;
- exposes the primary **asynchronous** API (`enqueue` + `consume_next_event`) and, as a
  convenience for one-off scripts, blocking helpers (`scan_all`, `scan_category`).

Construction is layered so you can separate a network-capable *asset-sync* phase from a
strictly-local *runtime-start* phase — see [Asset & runtime lifecycle](#asset-and-runtime-lifecycle).

### Pipelines

Each category owns a pipeline that knows which of L1/L2/L3 it supports and how to combine their
outputs into a single [result](../reference/result-schema.md). Some categories are L1-only
(`pii`, `dlp`), one is L3-only (`dynamic-pii`); only `injection`, `unsafe_action`,
`sensitive_document` and `routing` have an L2. See [Categories](categories.md#the-categories) for
the per-category layer map.

A pipeline does not decide on its own which layer runs next or which layer's answer counts:
Ark Core's cascade does, the same code that runs inside Ark Core's `Scanner`. Ark runs its models
for the step Core names (its L1 producers, its L2 packages, its L3 worker) and hands the answers
back to Core.

### Queue workers

L1 and L2 run on a pool of **queue workers**: two by default (the config key `queue_workers`; an Ark API worker runs one per CPU core).
L3 runs in a **single separate background worker** so a heavy transformer never blocks a fast
L1/L2 answer.

### The L3 background worker

L3 is expensive, so it is decoupled from the request path:

- When L2 **promotes** a scan, the pipeline first publishes the L2 result to the shared queue,
  then enqueues an L3 job. Categories without L2 (`toxic_language` and `harmful_content` with
  Tiger Guard) send their L3 job straight from L1.
- The worker **schedules by estimated and observed compute cost** (an exponentially weighted
  moving average of real execution time) and applies a **max-wait guard** against starvation.
- With clustering enabled the worker infers only representatives of near-duplicate windows, and
  **early exit** stops a head once its aggregate can no longer change. See the
  [L3 worker policy](../reference/configuration.md#l3-worker-policy) (clustering is off by default).
- With progress reporting enabled the worker streams non-terminal **`progress`** / **`provisional`**
  events as chunks resolve (dedicated strategy only).
- When L3 errors or times out, the last layer that ran decides with its own cuts and the result is
  marked `degraded` (see the [degradation contract](layered-scanning.md#degradation-contract)).
- Sessions stay resident until their idle TTL evicts them; the worker never hot-swaps models per
  request (see [Models & the NTDB format](models-and-ntdb.md#onnx-transformers-the-l3-format)).

### The shared result queue

All results — L1/L2 or L3 — are published to one shared queue keyed by `request_id`. This is
what lets a ready L2 result for request B overtake request A that is still waiting for L3. You
drain this queue with `consume_next_event()`, which you should run on its own thread so it
never blocks your producer from calling `enqueue`. (The blocking `scan_*` helpers drain the
queue for you internally, which is why they only suit single-shot scripts.)

### The model-output cache

Separate from the asset download cache, an optional **model-output cache** remembers model
answers for texts and text pieces Ark has already seen, first in memory and optionally in a
[redb](https://github.com/cberner/redb) file, so the same text never pays for the same model
twice. It stores raw model outputs, not final decisions, so policy and thresholds are applied
again on every hit. To turn it on, see [Configure caching](../how-to/configure-caching.md).

| Cache | Hit condition | Stored value | Effect |
| --- | --- | --- | --- |
| L2 decision cache | Same text, same configuration | The L2 result | Skips L2 inference. In memory only, 100,000 entries / 128 MiB; entries live 1 hour for texts under 256 bytes, up to 48 hours for texts over 10 KiB. |
| Exact classifier cache | Same model version (SHA) and exact chunk bytes | Raw model outputs (logits) per head | Skips dedicated or unified L3 inference. Current policy and thresholds are applied again. |
| Historical similarity cache | Same L2 vector space and a close cosine match | Decision per logical head, plus the producing model's logits | Schedules chunks that resemble earlier non-safe ones first. Above cosine similarity 0.985, a non-safe head can be reused without L3 inference. |
| Dynamic PII cache | Exact mGLiNERx window input, labels and experts | Raw candidate entities | Exact windows skip mGLiNERx. |

Unified L3 also keeps each completed run for an hour, so a repeated text skips its whole run. Its
run results, the exact classifier entries and the similarity entries held in memory each keep at
most `cache.memory_max_entries` entries; `0` keeps none of them in memory. The dedicated
injection L3 model (Wolf) uses neither the exact nor the similarity cache: a repeated text runs it
again.

Dedicated and unified L3 share the similarity index. Raw logits stay specific to one model,
because tensor layouts differ; the stored per-head decision lets a finding from the dedicated
model prioritize or propagate for the unified one, and the other way round. The unified model may
compute other heads internally, but only the heads of the categories you configured are
published.

For the exact same L3 chunk:

```text
first scan:    memory miss → file miss → L3 inference → memory write → file write
second scan:   memory hit → decode stored logits → apply current policy
after restart: memory miss → file hit → copy into memory → apply current policy
```

For a near duplicate:

```text
exact miss → reuse the L2 embedding → cosine lookup
           → earlier non-safe match raises priority
           → if cosine > 0.985: reuse that head's decision
           → otherwise: run L3 normally
```

Safe and benign decisions never propagate, and a score of exactly 0.985 is not enough. The
bucket index is approximate, but every candidate is checked with exact cosine similarity, so a
missed bucket only causes normal L3 inference, never a false reused decision. There is no
text-to-token conversion in the similarity cache: L2 already produced the embedding; if an L3
window overlaps several L2 chunks, their vectors are averaged by byte overlap and normalized.
The similarity cache uses the same memory and file tiers; the file tier has no entry-count limit
and expires entries only by the shared TTL. Evicting a vector from memory never removes it from
the file.

Dynamic PII reuses exact chunks only; reuse of entities across different texts is intentionally
off, so stale context cannot become evidence. Because its entries hold the entity text found,
protect the cache file like other sensitive local data.

### The asset manager

L1 needs no download, except the Cat and Husky block files for `shell_command` and `tool_call`;
the built-in L1 models are compiled into the library. L2/L3 scanners download **Patronus-owned
model bundles** from the Hugging Face repositories listed in
[`rust/src/assets/specs.rs`](https://github.com/patronus-protect/patronus-security/blob/main/rust/src/assets/specs.rs).
The manager downloads on first use, verifies integrity by content/source hash, caches under
the platform cache directory (or a custom `cache_root`), and converts tokenizers into a compact
on-disk form once. See [Manage model assets](../how-to/manage-assets.md) and
[Assets](../assets.md).

## Deployment shape

![A client calls the coordinator, which spreads the work over several ark-api hosts; each runs L1, L2 and an L3 worker on the CPU, and only chunks that go on are sent to Wolf, the NTDB engine or Lion Warden on a Triton GPU](../img/architecture/deployment.svg)

- **In process:** your application builds a `SecurityGateway` (Python or Rust) and everything
  above runs in its process.
- **HTTP API:** `ark-api` wraps one gateway and its queue in a server (see
  [Deploy the HTTP API](../how-to/deploy-http-api.md)).
- **Several hosts:** the coordinator splits a text over several `ark-api` setups and merges
  their answers; it and `ark-api` only distribute work, they never decide (see
  [Spread scans over several hosts](../how-to/deploy-coordinator.md)).
- **GPU:** L3 models run in the worker's process by default. A deployment can serve Wolf, the
  layered NTDB engine and the unified model from an NVIDIA Triton server instead (mGLiNERx
  always runs on the worker's CPU); the
  worker then keeps tokenizing, windowing and deciding, and only the model runs on Triton (see
  the [L3 Triton deployment](https://github.com/patronus-protect/patronus-security/blob/main/ark-api/deploy/l3-triton/README.md)).

## How a scan flows

An `enqueue(text)` for a category that supports all three layers. The app enqueues on one
thread and consumes on another:

```mermaid
sequenceDiagram
    participant App
    participant GW as SecurityGateway
    participant L1
    participant L2
    participant W as L3 worker
    participant Q as Result queue

    App->>GW: enqueue(text) → request_id
    GW->>L1: rules and L1 models
    L1-->>GW: L1 verdict (decided → early exit)
    GW->>L2: NTDB classifiers on undecided input (if assets ready)
    L2-->>GW: L2 verdict (+ promote?)
    alt L2 promotes to L3
        GW->>Q: publish L2 result (result event)
        GW->>W: enqueue L3 job + compatible L2 token IDs
        W->>W: schedule by cost, reuse tokens / window when needed
        W-->>Q: publish final L3 result event
    else no promotion
        GW->>Q: publish L2 result event
    end
    Q-->>App: consume_next_event() → result / finished
```

## Asset and runtime lifecycle

For deployments that must not download during a delivery window, the lifecycle splits into
two phases:

1. **Asset-sync (network allowed).** `prepare_assets()` downloads and verifies everything the
   configured categories need.
2. **Runtime-start (strictly local).** `warmup_from_local_assets()` initializes pipelines
   from the local cache only, never touching the network.

`warmup()` remains a combined convenience call that does both. `asset_readiness()` /
`runtime_readiness()` inspect the local cache and initialized state **without** downloading or
loading models into memory. This is the recommended pattern for air-gapped and installer-based
deployments — see [Offline & air-gapped scanning](../how-to/offline-airgapped.md).

## Design principles

- **On-device first.** No scan content leaves the machine. The only network activity is the
  optional, one-time asset download from Hugging Face.
- **Pay for detection only when needed.** L1 runs rules and small in-memory models; each later
  layer runs only on what the earlier ones left undecided, and a transformer only for the
  uncertain minority.
- **Rust core, thin bindings.** All logic lives once in Rust; Python (and any future binding)
  is a wrapper, so behavior cannot drift between languages.
- **Graceful degradation.** A missing asset, an L3 timeout, or an inference error leaves the
  answer of the last layer that ran instead of failing the scan.
- **Reproducible assets.** Content/source hashes and converter versions invalidate stale
  generated files; local model overrides are never rewritten.
