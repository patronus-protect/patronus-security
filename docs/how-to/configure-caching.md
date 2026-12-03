# Configure caching

At the end of this guide you will have seen a repeated scan answered from the cache instead of
the model, kept the cache across a restart in a file, encrypted that file, and cleared old
entries. You will know which field in a result tells you where an answer came from.

The running example: **a support chatbot** classifies documents that customers attach
(`sensitive_document`: legal, HR, finance, …). The same contract template arrives again and
again, and the chatbot should not pay for model inference each time.

## Before you start

- Install the Python package: `pip install patronus-ark` (see
  [Installation](../getting-started/installation.md)).
- The steps download the `sensitive_document` models (about 400 MB) on first run.
- Levels in short: **L1** is fast rules, **L2** a small classifier model (an *NTDB package*),
  **L3** a larger transformer model that runs on the texts L2 is unsure about. See
  [Analysis framework](../concepts/layered-scanning.md).
- What Ark caches, all keyed by the exact text (or chunk) and the model version, so a cached
  answer is always the answer the model would give:
    - **L2 decisions**: always on, in memory, not configurable.
    - **L3 classifier outputs** (the `sensitive_document`, `routing` and `unsafe_action` models
      and the unified multi-head model): in memory by default, optionally in a file. This guide
      configures this cache.
    - **Dynamic PII chunks** (GLiNER) in the same store.

    The dedicated injection L3 model (Wolf) does not use the cache: it runs on every text that
    reaches it.

Caching is set once when the gateway is created. A request cannot change the cache file or its
settings.

## Step 1: Watch a repeated scan hit the memory cache

To make sure the L3 model runs, this example turns L2 off (`"l2": False`): classifier categories
then send every text straight to L3. Without that, L2 would decide this clear contract itself
and L3 would never run. The script scans the same document twice and prints the
`exact_cache_source` field of the L3 result.

The dedicated `injection` L3 model (Wolf) scores the whole document in one run and uses
neither the exact nor the similarity cache: a repeated text runs it again. Unified L3 also keeps
each completed run for an hour, so a repeated text skips its whole run. Its run results, the
exact classifier entries and the similarity entries held in memory each keep at most
`cache.memory_max_entries` entries; `0` keeps none of them in memory.

```python
import time

from patronus_ark import SecurityGateway

scanner = SecurityGateway(
    {
        "categories": ["sensitive_document"],
        "max_level": "l3",
        "l2": False,
        "download": "missing",
    }
)
scanner.warmup()

document = (
    "MUTUAL NON-DISCLOSURE AGREEMENT\n"
    "This Agreement is entered into by Acme GmbH and Beta Ltd. Each party agrees to keep "
    "the other party's Confidential Information secret and to use it only to evaluate the "
    "proposed business relationship. This Agreement is governed by the laws of Germany."
)

for attempt in (1, 2):
    started = time.perf_counter()
    report = scanner.scan_all(document)
    elapsed_ms = (time.perf_counter() - started) * 1000
    for result in report["native"]:
        for layer in result["layers"]:
            if "exact_cache_source" in layer["details"]:
                print(
                    f"scan {attempt}: {result['class_name']}",
                    f"exact_cache_source={layer['details']['exact_cache_source']}",
                    f"took {elapsed_ms:.0f} ms",
                )
```

Output:

```text
scan 1: legal exact_cache_source=computed took 273 ms
scan 2: legal exact_cache_source=memory took 1 ms
```

`exact_cache_source` says where the L3 answer came from: `computed` means the model ran,
`memory` means the in-memory cache answered. The second scan takes about 1 ms instead of
several hundred, with the same class (`legal`). The first scan also includes loading the L3
model, which happens on first use. No configuration was needed: the memory cache is always on,
bounded to 100,000 entries and 128 MiB, and disappears with the process.

## Step 2: Keep the cache across restarts

Set `cache.storage_location` to a file path. Ark creates the file and missing folders, keeps the
memory cache in front of it, and writes new entries to the file in the background. Call
`flush_cache()` before the process ends, so that queued writes are on disk.

=== "Python"

    ```python
    import time

    from patronus_ark import SecurityGateway

    scanner = SecurityGateway(
        {
            "categories": ["sensitive_document"],
            "max_level": "l3",
            "l2": False,
            "download": "missing",
            "cache": {"storage_location": "patronus-cache/ark.redb"},
        }
    )
    scanner.warmup()

    document = (
        "MUTUAL NON-DISCLOSURE AGREEMENT\n"
        "This Agreement is entered into by Acme GmbH and Beta Ltd. Each party agrees to keep "
        "the other party's Confidential Information secret and to use it only to evaluate the "
        "proposed business relationship. This Agreement is governed by the laws of Germany."
    )

    for attempt in (1, 2):
        started = time.perf_counter()
        report = scanner.scan_all(document)
        elapsed_ms = (time.perf_counter() - started) * 1000
        for result in report["native"]:
            for layer in result["layers"]:
                if "exact_cache_source" in layer["details"]:
                    print(
                        f"scan {attempt}: {result['class_name']}",
                        f"exact_cache_source={layer['details']['exact_cache_source']}",
                        f"took {elapsed_ms:.0f} ms",
                    )

    scanner.flush_cache()
    ```

=== "Rust"

    ```rust
    use std::path::PathBuf;
    use std::time::Instant;

    use patronus_ark::{
        CacheWriteMode, ExactCacheConfig, GatewayConfig, PersistentCacheConfig, SecurityGateway,
        WriteBehindConfig,
    };
    use patronus_ark_core::{
        cascade::{ScanGateMatrix, SecurityLevel},
        DownloadPolicy,
        SecurityCategory,
    };

    fn main() {
        let mut config = GatewayConfig::new(vec![SecurityCategory::SensitiveDocument], SecurityLevel::L3)
            .with_gates(ScanGateMatrix::levels(true, false, true));
        config.core.download = DownloadPolicy::Missing;
        config.cache = ExactCacheConfig {
            persistent: Some(PersistentCacheConfig {
                storage_location: PathBuf::from("patronus-cache/ark-rust.redb"),
                write_mode: CacheWriteMode::Async,
                write_behind: WriteBehindConfig::default(),
                encryption: None,
            }),
            ..ExactCacheConfig::default()
        };
        let mut scanner = SecurityGateway::new(config).expect("valid config");
        scanner.warmup().expect("warmup");

        let document = "MUTUAL NON-DISCLOSURE AGREEMENT\n\
            This Agreement is entered into by Acme GmbH and Beta Ltd. Each party agrees to keep \
            the other party's Confidential Information secret and to use it only to evaluate the \
            proposed business relationship. This Agreement is governed by the laws of Germany.";

        for attempt in 1..=2 {
            let started = Instant::now();
            let report = scanner.scan_all(document);
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            for result in &report.native {
                for layer in &result.layers {
                    if let Some(source) = layer.details.get("exact_cache_source") {
                        println!(
                            "scan {attempt}: {} exact_cache_source={} took {elapsed_ms:.0} ms",
                            result.class_name,
                            source.as_str().unwrap_or_default()
                        );
                    }
                }
            }
        }

        scanner.flush_cache().expect("flush cache");
    }
    ```

Run the program twice. Output of the first run (Python):

```text
scan 1: legal exact_cache_source=computed took 645 ms
scan 2: legal exact_cache_source=memory took 1 ms
```

Output of the second run (a new process):

```text
scan 1: legal exact_cache_source=persistent took 3 ms
scan 2: legal exact_cache_source=memory took 1 ms
```

In the second run the memory cache starts empty, so the first scan is answered from the file
(`persistent`) and copied into memory; the second scan hits memory again. The model never ran
in the second process. The Rust program prints the same sources (`computed`, `memory`, then
`persistent`, `memory`).

## Step 3: Encrypt the cache file

Without encryption the file holds model outputs and, for Dynamic PII, the found entity text in
clear. Encrypt it when the file can outlive the process or someone else can read the disk. The
key is 32 bytes as 64 hex characters; keep it in your secret store, not in code. This step also
sets the entry lifetime to seven days (`entry_ttl_seconds`, default 30 days).

```bash
export PATRONUS_CACHE_KEY_HEX=$(openssl rand -hex 32)
```

```python
import os

from patronus_ark import SecurityGateway

scanner = SecurityGateway(
    {
        "categories": ["sensitive_document"],
        "max_level": "l3",
        "l2": False,
        "download": "missing",
        "cache": {
            "storage_location": "patronus-cache/encrypted.redb",
            "encryption_key_hex": os.environ["PATRONUS_CACHE_KEY_HEX"],
            "entry_ttl_seconds": 7 * 24 * 60 * 60,
        },
    }
)
scanner.warmup()

document = (
    "MUTUAL NON-DISCLOSURE AGREEMENT\n"
    "This Agreement is entered into by Acme GmbH and Beta Ltd. Each party agrees to keep "
    "the other party's Confidential Information secret and to use it only to evaluate the "
    "proposed business relationship. This Agreement is governed by the laws of Germany."
)

report = scanner.scan_all(document)
for result in report["native"]:
    for layer in result["layers"]:
        if "exact_cache_source" in layer["details"]:
            print(result["class_name"], "exact_cache_source=" + layer["details"]["exact_cache_source"])
scanner.flush_cache()
```

Output of two runs with the same key:

```text
legal exact_cache_source=computed
```

```text
legal exact_cache_source=persistent
```

Output of a third run with a different key:

```text
[Cache] Discarding unreadable derived model output: cache record decrypt failed
legal exact_cache_source=computed
```

With the right key the second run reads the encrypted file. With a wrong key Ark cannot decrypt
the entry, logs that it discards it, and runs the model again: a wrong key costs time but never
gives a wrong answer.

## Step 4: Clear old entries

`reset_cache(until_ts)` deletes every entry created before a Unix timestamp (seconds or
milliseconds) and returns how many it deleted. The file itself stays. Use it after a policy
change or on a schedule.

```python
import time

from patronus_ark import SecurityGateway

scanner = SecurityGateway(
    {
        "categories": ["sensitive_document"],
        "max_level": "l3",
        "l2": False,
        "download": "missing",
        "cache": {"storage_location": "patronus-cache/ark.redb"},
    }
)

deleted = scanner.reset_cache(time.time())
print("deleted records:", deleted)
```

Output:

```text
deleted records: 1
```

The one record from step 2 is gone. Running the step 2 program again starts with
`scan 1: legal exact_cache_source=computed took 252 ms`: the model runs again.

## Options

### Cache settings

| Python key (`cache`) | Rust field | Default | Meaning |
| --- | --- | --- | --- |
| `storage_location` | `persistent.storage_location` | unset (memory only) | Path of the cache file (a `redb` database). |
| `encryption_key_hex` | `persistent.encryption` (`CacheEncryptionConfig::from_key`) | unset | 32-byte key as 64 hex characters; encrypts every record in the file. |
| `entry_ttl_seconds` | `entry_ttl` | 30 days | Lifetime of an entry, in memory and in the file. |
| `memory_max_entries` | `memory.max_entries` | `100000` | Size limit of the memory tier (entries). |
| `memory_max_bytes` | `memory.max_bytes` | 128 MiB | Size limit of the memory tier (bytes). |
| — | `persistent.write_mode` | `Async` | `Async` writes in the background; `WriteThrough` writes before the scan returns. Rust only. |
| — | `persistent.write_behind` | 1024 / 64 | `queue_capacity` and `max_batch_size` of the background writer. Rust only. |

Python always writes in the background with the default queue. Write-through is useful only
when every new entry must be durable immediately; it adds millisecond-scale storage latency to
cache misses. Change only `write_mode: CacheWriteMode::WriteThrough` in the Rust example.

**Back-pressure.** With `Async`, if the bounded write queue fills faster than the background
writer drains it, the overflowing writes are **dropped silently**: no error and no counter, so
the cache never blocks a scan. Dropped entries are simply computed again next time. Call
`flush_cache()` before a durability boundary rather than relying on the queue, and raise
`WriteBehindConfig.queue_capacity` (Rust) if you see repeated misses under write bursts.

### Cache methods

| Method | Effect |
| --- | --- |
| `flush_cache()` | Wait until all queued writes are in the file. |
| `reset_cache(until_ts)` | Delete entries created before `until_ts` (Unix seconds or milliseconds); returns the count. |
| `reset_cache_connections()` | Flush and close the file handle; it is reopened on the next cache access. |

The file is opened with `redb`. If it is deleted while a gateway is running, the next cache
operation creates an empty one instead of writing to a stale handle. A corrupt file and a second
process writing the same file are hard errors: give each process its own file.

### Result fields to inspect

| Field (in `layers[].details`) | Meaning |
| --- | --- |
| `exact_cache_source` | `computed`, `memory` or `persistent`: where an L3 classifier answer came from. |
| `cache_hits` | Number of L3 chunks answered from the cache. |
| `decision_cache_hit` | `true` when an L2 (or L3) decision was replayed from the in-memory decision cache. |
| `cache_hit` | `similarity` for an accepted near-duplicate propagation (below). |
| `similarity_method`, `similarity_score` | `l2_cosine` and the cosine score of that match. |
| `source_model_sha`, `cache_authoritative` | Which model version produced the reused answer. |
| `chunk_cache_hits` | Dynamic PII chunks answered from the cache. |

## How the caches work

In short: Ark remembers model answers for texts (and text pieces) it has already seen, first in
memory and optionally in a file, so the same text never pays for the same model twice.

### The cache paths

| Cache | Hit condition | Stored value | Effect |
| --- | --- | --- | --- |
| L2 decision cache | Same text, same configuration | The L2 result | Skips L2 inference. In memory only, 100,000 entries / 128 MiB; entries live 1 hour for texts under 256 bytes, up to 48 hours for texts over 10 KiB. |
| Exact classifier cache | Same model version (SHA) and exact chunk bytes | Raw model outputs (logits) per head | Skips dedicated or unified L3 inference. Current policy and thresholds are applied again. |
| Historical similarity cache | Same L2 vector space and a close cosine match | Decision per logical head, plus the producing model's logits | Schedules chunks that resemble earlier non-safe ones first. Above cosine similarity 0.985, a non-safe head can be reused without L3 inference. |
| Dynamic PII cache | Exact GLiNER chunk input | Raw candidate entities | Exact chunks skip GLiNER. |

Dedicated and unified L3 share the similarity index. Raw logits stay specific to one model,
because tensor layouts differ; the stored per-head decision lets a finding from the dedicated
model prioritize or propagate for the unified one, and the other way round. The unified model may
compute other heads internally, but only the heads of the categories you configured are
published.

### What happens during two scans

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

### Dynamic PII and early results

Dynamic PII reuses exact chunks only; reuse of entities across different texts is intentionally
off, so stale context cannot become evidence. As soon as the first entity of a request is known,
the queue publishes a `provisional` event:

```json
{
  "event_type": "provisional",
  "result": {
    "class_name": "entities",
    "layers": [{
      "layer_type": "dynamic_pii_first_entity",
      "details": {
        "partial_result": true,
        "first_entity": true,
        "provisional": true
      }
    }]
  }
}
```

This event does not complete the request; the final result follows when all chunks are done.
Blocking calls such as `scan_all()` skip it. Scanning the same text again reports
`chunk_cache_hits` in the final Dynamic PII layer. The repository example
`python/examples/09_caching.py` walks through these cases, unified-model caching and similarity
propagation with real models.

### Storage latency

A release microbenchmark of the storage layer (not end-to-end model latency) measured:

| Operation | p50 |
| --- | ---: |
| Memory read | 1.42 µs |
| Warm `redb` read | 2.29 µs |
| Async write enqueue | 0.58 µs |
| Durable single write | 4.04 ms |
| Batched durable write, amortized | 90.01 µs/entry |

Exact-store scaling at 100, 1,000 and 10,000 stored records:

| Exact-store operation p50 | 100 | 1,000 | 10,000 |
| --- | ---: | ---: | ---: |
| Memory read | 1.46 µs | 1.67 µs | 1.46 µs |
| Memory write | 1.04 µs | 1.21 µs | 1.42 µs |
| File read | 4.71 µs | 2.38 µs | 2.42 µs |
| File durable write | 4.03 ms | 4.02 ms | 4.03 ms |

Similarity scaling with 128-dimensional vectors:

| Operation p50 | 100 | 1,000 | 10,000 |
| --- | ---: | ---: | ---: |
| Memory read | 77.8 µs | 80.0 µs | 93.7 µs |
| Memory write | 81.8 µs | 82.5 µs | 84.8 µs |
| File read | 84.0 µs | 93.5 µs | 156.0 µs |
| File async write | 80.5 µs | 88.1 µs | 80.9 µs |
| File durable write | 4.01 ms | 4.13 ms | 4.08 ms |

A 100× larger file does not make operations proportionally slower. To reproduce the numbers
from a repository checkout:

```bash
cargo test --release cache::benchmark::cache_latency_microbenchmark --lib -- --ignored --nocapture --test-threads=1
cargo test --release --lib exact_cache_scaling_microbenchmark -- --ignored --nocapture
cargo test --release --lib similarity_cache_scaling_microbenchmark -- --ignored --nocapture
```

## What's next

- [Tune performance & memory](tune-performance.md): the other latency levers.
- [Architecture → the model-output cache](../concepts/architecture.md#the-model-output-cache).
- [Result schema](../reference/result-schema.md): every result field.
- [Configuration reference](../reference/configuration.md): all keys.
