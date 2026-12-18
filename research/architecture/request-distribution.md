# Request distribution: how requests reach CPU and GPU

How ark-api requests are spread over machines today, what the ideal split looks like, and which
existing parts get us there with little code of our own. The detection layers themselves are in
[detection-layers.md](detection-layers.md).

## 1. Production today

![Client to CDN edge to a round-robin load balancer, four cubes with an entrypoint and three workers each, L3 on Triton; the coordinator is a separate path used only on request](img/request-distribution-today.svg)

- **Edge:** the CDN forwards straight to the backend (`ARK_BACKEND=direct`). Its request limit is
  12 MB, so large documents fit.
- **Load balancer:** round robin over four equally weighted cubes. It does not know how busy a
  cube is.
- **Cube:** an entrypoint and three workers (2.5 vCPU, 4 GB each). The entrypoint gives each
  request, whole, to the worker that becomes free first
  (`ark-api/src/entrypoint/worker_pool.rs`). If all are busy, the request waits up to
  `worker_wait_secs` (15 s), then gets 503; a full queue gets 429.
- **Worker:** one thread runs L1 and L2 on the CPU, Rayon spreads the L1 categories over the
  cores. A second thread sends the L3 jobs. It does not wait for L3 itself, but the entrypoint
  gives the worker no new request until every job of the current one is finished, L3 included
  (`max_inflight_per_worker: 1`).
- **L3:** Triton on a GPU (L4). Wolf uses dynamic batching (batches up to 16, 5 ms wait);
  GLiNER has none (`ark-api/deploy/l3-triton/*.pbtxt`). If Triton fails, the scan fails; there is
  no CPU fallback.
- **Coordinator:** a separate path, used only when asked for. It splits texts into 4 KB chunks
  and spreads them over free cubes (`ark-coordinator/src/orchestrator.rs`).

**What this means:**

| Effect | Why |
|---|---|
| One document uses at most one worker, 2.5 vCPU, however long it is | Round robin and the entrypoint move whole requests |
| A worker waiting for L3 takes no new request | `max_inflight_per_worker: 1` |
| One busy cube keeps getting requests | round robin ignores load |
| GPU batches only fill up under load | each worker sends its own L3 calls; only Wolf batches on Triton |

## 2. The problem

N requests of very different sizes have to be spread over two kinds of capacity:

- **X: CPU workers for L1 + L2.** Every text needs them.
- **Y: L3 slots.** Only the uncertain windows need them, often a small part of a text.

The ideal split:

1. **X and Y scale separately.** CPU work should never wait for the GPU, and the GPU should get
   full batches from all workers.
2. **Long documents use every idle worker,** not just one.
3. **Load decides where work goes,** not a fixed rotation.
4. **As little code of our own as possible.** Use parts that already do this.

## 3. Target

![Load balancer with least connection, an intake that splits long texts into chunks, a shared work queue that CPU workers pull from, Triton as the L3 slots with its own queue and batching, and a merge of chunk results](img/request-distribution-target.svg)

| Goal | Part that already does it | Our own work |
|---|---|---|
| Load decides | Load balancer algorithm `LEAST_CONNECTION` (supported by the IONOS network load balancer) | change one setting |
| CPU does not wait for L3 | Ark's queue already hands L3 jobs to a separate thread | allow a second request per worker (`max_inflight_per_worker: 2`), later more if measurements show it helps |
| X and Y separate, GPU batches full | Triton: own queue, dynamic batching across all callers, `instance_group` sets Y | turn on batching for GLiNER; size Y by Triton's queue time |
| Long documents on every idle worker | a pull queue: idle workers take the next chunk. Redis Streams with consumer groups, Redis already runs for the event stream | split into chunks (the coordinator does this today), read and write the queue, merge chunk results (Core's document decision) |

**Not chosen:** Ray Serve, KServe and similar platforms would also solve the distribution, but
bring their own runtime, cluster and operations. That is more overhead than the problem needs.

## 4. Steps

1. **Settings only:** load balancer to least connection; `max_inflight_per_worker` from 1 to 2;
   measure both values before and after. GLiNER batching in its Triton config.
2. **Long documents:** route requests above a size threshold through the coordinator, which
   already splits and spreads them. No new service.
3. **Pull queue, only if step 2 is not enough:** the entrypoint or coordinator writes chunks to a
   Redis stream, all workers pull. This replaces the per-cube worker choice.

Each step is measured with the same benchmark before it ships: throughput, p95 latency, and how
busy the CPUs and the GPU are.

## 5. Open questions

- The threshold above which a request counts as long (step 2).
- Whether L3 calls from one worker should run in parallel (more than one L3 thread or async
  calls). Today one worker sends at most one L3 call at a time, so the GPU queue only fills when
  many workers are busy.
