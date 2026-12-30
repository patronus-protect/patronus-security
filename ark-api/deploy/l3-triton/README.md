# L3 models on Triton (NVIDIA GPU)

An Ark worker can leave its L3 models to an NVIDIA Triton server. The worker
still tokenizes, cuts windows, applies thresholds and decides; only the models
run on Triton. This directory deploys four of them:

| Model | Worker setting | Section |
|---|---|---|
| Wolf Defender Small (L3 of `injection`) | `PATRONUS_WOLF_TRITON_URL` | [Dedicated Wolf Small](#dedicated-wolf-small-alongside-lion) |
| The layered NTDB engine (L3 of a layered-exit injection package) | `PATRONUS_WOLF_TRITON_URL` | [Layered NTDB engine](#layered-ntdb-engine) |
| mGLiNERx (`dynamic-pii`) | `PATRONUS_MGLINERX_TRITON_URL` | [Dynamic PII mGLiNERx](#dynamic-pii-mglinerx-on-the-same-l4) |
| Lion Warden (the unified model) | `PATRONUS_UNIFIED_TRITON_URL` | [Ark workers](#ark-workers) |

Updating from an earlier release: see
[Upgrade an existing deployment](#upgrade-an-existing-deployment).

## Dedicated Wolf Small alongside Lion

Ark's dedicated Injection L3 uses Wolf Small, not the Unified Lion adapter below.
The pinned Wolf Small revision `e3749b44a0f85268347cdfb6818f4ef39e8ff203`
has a separate TensorRT plan and Triton model name
`wolf_defender_small_e3749b44a0f85268347cdfb6818f4ef39e8ff203_fp32_2048`.
The plan serves the model card's windows: up to 2048 tokens, batches of 1–16,
each batch as wide as its longest window. It is built from Wolf's fp32 export:
on a GPU the fp16 export gives non-finite logits for some windows longer than
about 1024 tokens, and the fp32 export does not. On the GPU host,
`prepare_wolf.sh` builds the plan in `wolf-models/` without changing the live
Lion repository. Run `verify_wolf.py` against a test Triton endpoint before
copying the verified model into the live `models/` repository. Set
`TRITON_VERIFY_URL` to the private test endpoint and `LION_VERIFY_URL` to the
private live endpoint when running `verify_wolf.py`. After a controlled Triton
restart, verify that **all** model names report ready.

A worker asks Triton for the model of its configured Wolf model and precision,
`wolf_defender_<size>_<revision>_<precision>_2048`; the worker template sets
`wolf.precision: fp32`. Another size or precision runs when Triton serves its
model under that name.

Set `PATRONUS_WOLF_TRITON_URL=http://<triton-wireguard-address>:8090` on Ark
workers to send dedicated Wolf logits over WireGuard. The worker image contains
Wolf's tokenizer and configuration metadata and its fp32 ONNX graph, which on a
Triton worker only exit 0 of a layered NTDB package reads (see below); Wolf
itself never runs on the worker. (The image also keeps Wolf's fp16 graph, for
workers that run Wolf on their own CPU without Triton.) The Worker retains local tokenization, document windows,
thresholds and verdict assembly. The remote
response must name the requested model and version 1 and contain finite FP32
`logits` with shape `[batch, 2]`; an invalid or unavailable response fails the
scan instead of falling back to CPU. The IONOS Compose deployment requires the
URL. The library still supports local Wolf when used outside this deployment.
Each request waits at most `PATRONUS_WOLF_TRITON_TIMEOUT_MS` (default 10000 ms;
when to raise it: [configuration reference](../../../docs/reference/configuration.md#wolf-on-triton-timeout)).
Every model here that queues requests (Wolf, the engine and Lion) holds a
request in its queue for up to 30 s, the longest any of Ark's Triton clients may
wait (each `PATRONUS_*_TRITON_TIMEOUT_MS` takes 1 to 30000), so Triton never
rejects a request whose client is still waiting. A full batch of 2048-token
windows takes about 1.5 s on an NVIDIA L4, so requests of several workers queue
behind each other. A client that waits for less stops waiting itself; Triton
still runs the request it gave up on. mGLiNERx's models have no queue of their own.
After a Triton restart the next request opens a new connection; requests fail
while a model is not ready yet and answer again once it is, with no worker
restart. Keep the Triton endpoint private because the HTTP service has no application
authentication.

## Layered NTDB engine

With a layered-exit NTDB package for injection, the package's L3 (its exits at
Wolf layers 4, 10 and 16 and the rest of Wolf) runs on the same Triton server as
one model; exit 0 (Ark's L2) runs on the worker's CPU. The model is Wolf's
published graph with the package's exit models, probes and promoters inside it, in the
engine's order. One request carries one batch of the chunks exit 0 kept (1–16
rows) and the promoter thresholds of the request's operating point per row;
inside the model the rows a promoter lets go leave the batch, so the deeper
layers run only on the others. Each row comes back with its exit layer
(`exit_layer`, INT64 `[batch, 1]`) and its class values there (`class_logits`,
FP32 `[batch, 2]`). The model runs on Triton's ONNX Runtime backend.

The model name is the Wolf model's id and a digest of what the model is built
from, e.g. `ntdb_engine_wolf_defender_small_<digest>`: the Wolf model, its pinned
revision and export, the package's manifest and files, and the version of the
model builder (the graph and its `config.pbtxt`). A copy of the package whose
`manifest.json` differs only in its formatting gets the same name. A worker
computes the name without building the graph and refuses to start unless Triton
serves that model. Build it on a Linux build host with the Wolf bundle and the
package, at the worker's Wolf precision. The bundle must hold Wolf's pinned
revision, as Ark's model cache does after a download; the tool refuses a local
export or an earlier revision, since the name states the pinned one:

```sh
cargo run --release -p patronus-ark --example layered_triton_export -- \
  <wolf-bundle-dir> fp32 <package-dir> layered-models/ gpu
```

This writes `layered-models/<name>/1/model.onnx` (and `model.onnx.data`, the
weights of Wolf's graph, when Core's model cache keeps them there) and its
`config.pbtxt`
(instance kind GPU; pass `cpu` for a CPU check). It only packages the published
files; nothing is fitted. Before copying the model into the live repository,
serve it on a test Triton endpoint and compare it with the in-process engine:

```sh
PATRONUS_WOLF_TRITON_URL=http://<test-endpoint>:8090 \
cargo run --release -p patronus-ark --example layered_triton_parity -- \
  <wolf-bundle-dir> fp32 <package-dir> <texts.jsonl> best_f1
```

It runs exit 0 on the CPU once per text and the chunks it keeps both in process
and on Triton, and prints per chunk whether the exit layer matches, the largest
difference of the class values, and the documents whose verdict flips.

Measured parity (Wolf Small fp32, the injection layered package, 300 benchmark
texts and 8 long multi-window documents; 289 of the 308 documents reach L3, with
301 chunks):

| Server | Same exit layer | Same verdict | Max class-value difference | Max document probability difference |
|---|---|---|---|---|
| Triton on a CPU | 301/301 | 289/289 | 1.0e-4 | 4.8e-7 |
| Triton on an NVIDIA L4 | 301/301 | 289/289 | 0.12 | 0.0009 |

Both points measured (`best_f1`, `best_latency_in_f1`) give these numbers. On
the CPU the Triton model matches the in-process engine to float32 rounding; on
the GPU the differences are those of the GPU's arithmetic.

## Dynamic PII mGLiNERx on the same L4

The dynamic PII L3 model is mGLiNERx at its pinned revision
`af3188e387b8eb69c2414e1a16256224b73ae1d6` (FP16). It has several graphs: one
shared graph and, for each of its ten experts (A to K), a BIO graph and a fusion
graph. Run `prepare_mglinerx.sh` on the GPU host to download all 21 graphs,
check each against its SHA-256 and stage each as its own model in
`mglinerx-models/`:

| Graph | Triton model |
|---|---|
| shared graph (`onnx/fp16/model.onnx`) | `mglinerx_<revision>_shared` |
| BIO graph of expert X (`onnx/fp16/X.onnx`) | `mglinerx_<revision>_bio_X` |
| fusion graph of expert X (`onnx/fusion/X.onnx`) | `mglinerx_<revision>_fusion_X` |

They run on Triton's ONNX Runtime backend, without batching: a worker sends
one window per request. The shared and BIO graphs use `mglinerx-config.pbtxt`;
the fusion graphs use `mglinerx-fusion-config.pbtxt`, which lists their tensors,
because Triton would otherwise take their first dimension (the candidates) for a
batch dimension. The worker still splits the text into words, tokenizes
it once, plans the windows and decodes the spans; it calls the shared graph for
each window and the BIO and fusion graphs of each expert a label is routed to.

Set `PATRONUS_MGLINERX_TRITON_URL=http://<triton-wireguard-address>:8090` on
the worker (or `triton.mglinerx.url` in its config). At start the worker loads
only the experts its `dynamic_pii` config switches on (`experts` and
`conditional_experts`) and checks that the shared graph and both graphs of each
of them are ready. Responses must come from the model and version 1 asked for
and carry finite FP32 values of the expected count.
`PATRONUS_MGLINERX_TRITON_TIMEOUT_MS` defaults to 3000 ms. Without a URL,
mGLiNERx runs in process on the worker's CPU.

Updating from GLiNER: remove `gliner-models/` and the `gliner` repository from
the Triton host, stage `mglinerx-models/` and rename the workers'
`PATRONUS_GLINER_TRITON_*` variables to `PATRONUS_MGLINERX_TRITON_*` (a config
with `triton.gliner` is refused with that migration).

Lion Warden uses the same pinned revision and seven heads already configured by
Ark: `77888f617584758f904faefd6f38d4cf926f6d5d`. The remote adapter changes model
execution while local L1/L2, Unified scheduling, head decoding, caches,
and gateway admission retain their existing behavior. Tool-property projection
preserves independent per-property promotion, aggregation, and arbitration.

## GPU host

Requirements: Docker with NVIDIA GPU support, Python 3 with venv, curl, and a
private WireGuard address. From this directory:

```sh
bash prepare.sh
export TRITON_BIND_ADDRESS="<triton-wireguard-address>"
docker compose up -d
.venv/bin/pip install numpy==2.5.5 tokenizers==0.23.3 onnxruntime==1.32.0
.venv/bin/python verify.py
```

`TRITON_BIND_ADDRESS` is required and must be the GPU host's WireGuard address.
Triton's HTTP endpoint has no application authentication. Do not bind it to a
public or wildcard address, and do not expose port 8090 through the cloud
security group. Every WireGuard peer that can route to this address is inside the
service trust boundary. Metrics bind to loopback and gRPC is disabled.

`prepare.sh` downloads Lion's pinned FP16 graph and builds its TensorRT engine on
the target GPU. TensorRT uses the explicit precision of that graph. Only final
logit tensors are cast to FP32 because Triton's JSON API cannot serialize FP16
outputs.

The Lion engine accepts `[batch, 256]` INT64 input IDs and attention masks for batch
sizes 1–16. Triton waits at most 5 ms to collect a partial batch. Its queue is
limited to 256 requests and holds a request for up to 30 s, as long as a client
may wait (see above). One model instance runs on GPU 0.

### Network

Reach Triton through a private WireGuard network. Treat the GPU host and every WireGuard peer
that can route to the service as trusted, and restrict WireGuard peers and host firewall rules to
the hosts that run Ark workers. Route only the GPU host's WireGuard address through the tunnel;
no provider-private LAN route is needed.

Give worker containers a dedicated egress network whose forwarding rules allow only TCP to the
Triton WireGuard address and port, and keep the normal application network attached as well.
The worker URLs must be HTTP(S) origins without credentials, path, query or fragment.

Before a rollout:

1. Verify the WireGuard handshake.
2. Confirm that the Triton port is unreachable through public interfaces.
3. Confirm that worker-container egress to any other destination is rejected.
4. Run `verify.py` (see [Checks](#checks)), then exercise the normal L1/L2/L3 path on one worker
   before rolling out workers one by one.

To roll back, restore the previous worker image and configuration one worker at a time, and keep
the egress network and WireGuard route until no worker depends on the remote service.

## Ark workers

Use an Ark binary containing the remote Unified adapter and set:

```sh
PATRONUS_UNIFIED_TRITON_URL=http://<triton-wireguard-address>:8090
PATRONUS_UNIFIED_TRITON_TIMEOUT_MS=1000
```

The client pins the model revision and Triton model version 1. Startup checks
readiness and a real inference response. Every response must contain all seven
expected finite logit tensors with their expected names and shapes. Invalid
responses, network failures, server rejection, and timeout enter Ark's existing
degraded-result path; there is no silent local fallback.

The client uses the existing tokenizer and 256-token input contract. Local model
files remain present for asset validation and rollback. Worker containers should
use the restricted egress network described under [Network](#network).

## Checks

`verify.py` compares all seven TensorRT heads against the pinned ONNX graph,
checks single-row and batch outputs, runs a synthetic concurrent load, and
verifies that Triton forms full batches. It writes `verification.json` locally.
These service checks do not replace application quality evaluation.

Run the Rust transport tests with:

```sh
cargo test --locked -p patronus-ark --lib remote_unified
```

Also test the Linux build and normal L1/L2-to-Unified-L3 application path before
fleet activation. Tool tags use three independent sigmoid probabilities, projected
onto their individual L2 property pipelines before aggregation and arbitration.

To restore local inference, unset `PATRONUS_UNIFIED_TRITON_URL`, restore the
worker image if it was overridden, and recreate workers incrementally.

The 5 ms default batching window comes from a study of the latency/throughput trade-off on
an NVIDIA L4 GPU: [`research/l3/l4-batching-latency.md`](../../../research/l3/l4-batching-latency.md).

## Upgrade an existing deployment

Workers of this release ask Triton for other model names than earlier ones:
Wolf as `wolf_defender_small_<revision>_fp32_2048` (before: `_fp16_256`), Lion
under the revision Ark pins, and, with a layered-exit package, the layered
engine under its digest name. Every model's `config.pbtxt` now holds a request
in its queue for up to 30 s. A worker does not start while Triton lacks its
model, so update Triton first:

1. On the GPU host, in this directory, rebuild Lion and Wolf:

   ```sh
   bash prepare.sh
   bash prepare_wolf.sh
   ```

   `prepare.sh` writes Lion into the live `models/` repository;
   `prepare_wolf.sh` writes Wolf into `wolf-models/`.
2. Check Wolf against a test Triton endpoint, as in
   [Dedicated Wolf Small](#dedicated-wolf-small-alongside-lion):

   ```sh
   TRITON_VERIFY_URL=http://<test-endpoint>:8090 \
   LION_VERIFY_URL=http://<triton-wireguard-address>:8090 \
   .venv/bin/python verify_wolf.py
   ```

3. If the workers use a layered-exit package, export the engine model on a
   Linux build host and compare it, as in
   [Layered NTDB engine](#layered-ntdb-engine) (`layered_triton_export`, then
   `layered_triton_parity`).
4. Copy the checked models into `models/` (Wolf from `wolf-models/`, the
   engine from `layered-models/`) and remove the model directories of the
   earlier release.
5. Restart Triton (`docker compose up -d --force-recreate`) and check that
   **all** model names report ready.
6. Update the workers. The worker template sets `wolf.precision: fp32`, and
   `PATRONUS_WOLF_TRITON_TIMEOUT_MS` defaults to 10000 ms.

## End-to-end tests against a real Triton server

`e2e.sh` checks every Triton path of Ark against a real Triton server: Wolf
alone, the layered NTDB engine (exit 0 on the CPU, the rest on Triton), mGLiNERx
and Lion. Each must give the answers Ark gives in process on the CPU, and a
model that is not ready, a timeout, an oversize batch and a wrong model name
must fail with a clear error and recover. An ark-api worker whose mGLiNERx runs
on the server then answers a dynamic PII request with the labels and their
routing, and an API key with `mglinerx:A: false` keeps expert A off
(`smoke.py --dynamic-pii-l3`). The tests
(`rust/tests/triton_e2e.rs`) run on demand only: they skip unless
`ARK_TRITON_E2E_URL` is set, and CI never selects them.

1. Use a Linux host with Docker, a Rust toolchain, Python 3 with venv and
   curl. For the GPU run, the host also needs an NVIDIA GPU and the NVIDIA
   container toolkit. On CPUs, Triton held four models (GLiNER in place of
   mGLiNERx's graphs then) and peaked at about
   18 GB, next to the test process; a 32 GB host is enough.
2. Have the layered-exit NTDB package whose engine you want to test in a
   directory, for example `~/package` (with its `manifest.json`).
3. From the repository root, run:

   ```sh
   bash ark-api/deploy/l3-triton/e2e.sh ~/package ~/triton-e2e
   ```

   With a visible NVIDIA GPU, the script builds the TensorRT plans and runs
   Triton on the GPU. Without one, it uses Triton's ONNX Runtime backend on
   CPUs. Set `TRITON_DEVICE=cpu` or `TRITON_DEVICE=gpu` to choose yourself.
4. The script:
   1. builds the tests and `layered_triton_export`;
   2. downloads Wolf (fp32), mGLiNERx and Lion into Ark's model cache;
   3. runs `prepare.sh`, `prepare_wolf.sh` and `prepare_mglinerx.sh`
      (with `TRITON_DEVICE=cpu` they stage the same pinned ONNX graphs for
      ONNX Runtime instead of building plans), and exports the engine model;
   4. starts the pinned Triton image on `127.0.0.1:8090`, with the repository
      API on (`--model-control-mode=explicit`) so the tests can unload and load
      models;
   5. runs the tests one by one;
   6. runs `verify_wolf.py` against Wolf's model;
   7. stops and removes the Triton container, also when a step fails.
5. When it ends with `== passed`, every check held. The results directory
   holds `tests.log`, one JSON line per test in `results.jsonl`,
   `verify_wolf.jsonl`, Triton's model list (`models.json`) and its log
   (`triton.log`). A CPU run on a 16-core build host, made while the tests
   covered GLiNER in place of mGLiNERx (so its line is left out), printed:

   ```text
   test lion_on_triton_answers_as_in_process ... {"test":"lion","texts":34,"triton_requests":3,"max_label_score_diff":0.0013567209243774414}
   test the_layered_engine_on_triton_answers_as_in_process ... {"test":"layered_engine","point":"best_f1","texts":52,"escalated":47,"chunk_exit_layers":{"4":8,"10":3,"16":66},"triton_requests":48,"max_class_value_diff":0.0000476837158203125,"max_document_probability_diff":4.841148371070858e-7,"verdict_flips_near_threshold":0}
   test wolf_alone_on_triton_answers_as_in_process ... {"test":"wolf_alone","texts":52,"windows":82,"triton_requests":53,"max_document_logit_diff":0.00002193450927734375,"max_probability_diff":1.7965558263277615e-8,"verdict_flips_near_threshold":0}
   test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 541.65s
   ```

   On an NVIDIA L4 (TensorRT plans for Wolf and Lion) the same run passed in
   456 s. The largest differences there were 2.8e-5 in Wolf's probability, 0.061
   in an engine class value (every chunk at the same exit layer) and 7.3e-3 in a
   Lion label score.

   A not-ready model fails like this until it is loaded again:

   ```text
   Triton model wolf_defender_small_e3749b44a0f85268347cdfb6818f4ef39e8ff203_fp32_2048: HTTP 503: Request for unknown model: 'wolf_defender_small_e3749b44a0f85268347cdfb6818f4ef39e8ff203_fp32_2048' version 1 is not at ready state
   ```

6. To run the tests against a Triton server that is already up (started with
   the repository API, as in step 4):

   ```sh
   ARK_TRITON_E2E_URL=http://127.0.0.1:8090 ARK_TRITON_E2E_PACKAGE=~/package \
   ARK_TRITON_E2E_DEVICE=cpu \
   cargo test --release --locked -p patronus-ark --test triton_e2e -- \
     --test-threads=1 --nocapture
   ```

What the tests require:

| Path | Equal to the in-process run | Tolerance, CPU / GPU |
|---|---|---|
| Wolf alone | windows per text; verdict; one request per batch of 16 windows | probability 5e-3 / 1e-2; logit 0.02 / 0.25 |
| Layered engine (`best_f1`, `best_latency_in_f1`) | exit layer of every chunk; document verdict; one request per batch | class value 0.02 / 0.25; probability 5e-3 / 1e-2 |
| mGLiNERx (experts A and K) | mentions (label and bytes); one shared-graph request per window | score 5e-3 / 1e-2 |
| Lion | class of every head; one request per 16 texts | label score 5e-3 / 1e-2 |

A verdict, class or candidate may differ only where the in-process value lies
within the tolerance of its threshold. On CPUs the difference is float
rounding (the fp16 graphs of mGLiNERx and Lion move in steps of about 1e-3). On a
GPU, TensorRT and the CUDA kernels round differently.

A chunk may leave the engine at another exit only where its in-process promoter
score lies within the probability tolerance of that exit's threshold. The test
checks this by running the chunk in process with only that threshold moved up
and down by the tolerance, counts such chunks
(`exit_layer_differs_near_threshold`) and does not compare their documents.

## External inference monitoring

Run `healthcheck.py` on a separate host with private access to Triton. It submits
fresh synthetic tokens and validates all seven output tensors; a readiness HTTP
200 alone cannot detect a failed GPU. The supplied systemd timer checks every
minute. Three consecutive failures trigger one email, followed by one recovery
email. Failed mail delivery is retried on subsequent checks.

Install the script at `/opt/patronus/l3-healthcheck/healthcheck.py`, and install
the supplied service and timer in `/etc/systemd/system/`. Create a root-owned,
mode-0600 `/etc/ark-l3-healthcheck.json` containing `triton_url` and `model`.
For email, add a `mail` object with `host`, `from`, `to` (exactly one recipient), and optionally
`username` and `password`. TLS defaults to `starttls` on port 587; `tls: "ssl"`
defaults to port 465. `port` can override either default. Keep credentials out
of the repository. systemd passes this configuration through `LoadCredential`.

Enable with `systemctl daemon-reload` and
`systemctl enable --now ark-l3-healthcheck.timer`. Inspect
`/var/lib/ark-l3-healthcheck/state.json` and the service journal. Without a mail
configuration the inference check still runs, but `mail_configured` is false
and no notification is delivered. Verify SMTP delivery before relying on alerts.
This check covers the private inference path; it does not cover the public API,
and cannot alert if its monitoring host itself is unavailable.
