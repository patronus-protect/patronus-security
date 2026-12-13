# Unified L3 on an NVIDIA GPU

## Dedicated Wolf Small alongside Lion

Ark's dedicated Injection L3 uses Wolf Small, not the Unified Lion adapter below.
The pinned Wolf Small revision `e3749b44a0f85268347cdfb6818f4ef39e8ff203`
has a separate TensorRT plan and Triton model name
`wolf_defender_small_e3749b44a0f85268347cdfb6818f4ef39e8ff203_fp16_2048`.
The plan serves the model card's windows: up to 2048 tokens, batches of 1–16,
each batch as wide as its longest window. On the GPU host, `prepare_wolf.sh`
builds it in `wolf-models/` without changing the live Lion repository. Run
`verify_wolf.py` against a test Triton endpoint before copying the verified
model into the live `models/` repository. Set `TRITON_VERIFY_URL` to the private
test endpoint and `LION_VERIFY_URL` to the private live endpoint when running
`verify_wolf.py`. After a controlled Triton restart, verify that **all** model
names report ready.

Set `PATRONUS_WOLF_TRITON_URL=http://<triton-wireguard-address>:8090` on Ark
workers to send dedicated Wolf logits over WireGuard. The worker image contains
Wolf's tokenizer and configuration metadata and its fp16 ONNX graph, which only
exit 0 of a layered NTDB package reads (see below); Wolf itself never runs on
the worker. The Worker retains local tokenization, document windows,
thresholds and verdict assembly. The remote
response must name the pinned model and version 1 and contain finite FP32
`logits` with shape `[batch, 2]`; an invalid or unavailable response fails the
scan instead of falling back to CPU. The IONOS Compose deployment requires the
URL. The library still supports local Wolf when used outside this deployment.
`PATRONUS_WOLF_TRITON_TIMEOUT_MS` defaults to 1000 ms; raise it for batches of
long windows. Keep the Triton endpoint private because the HTTP service has no
application authentication.

## Layered NTDB engine

With a layered-exit NTDB package for injection, the package's L3 (its exits at
Wolf layers 4, 10 and 16 and the rest of Wolf) runs on the same Triton server as
one model; exit 0 (Ark's L2) runs on the worker's CPU. The model is Wolf's
published graph with the package's heads, probes and promoters inside it, in the
engine's order. One request carries one batch of the chunks exit 0 kept (1–16
rows) and the promoter thresholds of the request's operating point per row;
inside the model the rows a promoter lets go leave the batch, so the deeper
layers run only on the others. Each row comes back with its exit layer
(`exit_layer`, INT64 `[batch, 1]`) and its class values there (`class_logits`,
FP32 `[batch, 2]`). The model runs on Triton's ONNX Runtime backend.

The model name pins Wolf's export and the package's files, e.g.
`ntdb_engine_wolf_defender_small_d58785cad66b54bb`; a worker refuses to start
unless Triton serves the model built from its own Wolf graph and package. Build
it on a Linux build host with the Wolf bundle and the package:

```sh
cargo run --release -p patronus-ark --example layered_triton_export -- \
  <wolf-bundle-dir> fp16 <package-dir> layered-models/ gpu
```

This writes `layered-models/<name>/1/model.onnx` and its `config.pbtxt`
(instance kind GPU; pass `cpu` for a CPU check). It only packages the published
files; nothing is fitted. Before copying the model into the live repository,
serve it on a test Triton endpoint and compare it with the in-process engine:

```sh
PATRONUS_WOLF_TRITON_URL=http://<test-endpoint>:8090 PATRONUS_WOLF_TRITON_TIMEOUT_MS=30000 \
cargo run --release -p patronus-ark --example layered_triton_parity -- \
  <wolf-bundle-dir> fp16 <package-dir> <texts.jsonl> best_f1
```

It runs exit 0 on the CPU once per text and the chunks it keeps both in process
and on Triton, and prints per chunk whether the exit layer matches, the largest
difference of the class values, and the documents whose verdict flips.

Measured parity (Wolf Small fp16, the injection layered package, 300 benchmark
texts and 8 long multi-window documents, 301 L3 chunks):

| Server | Same exit layer | Same verdict | Max class-value difference | Max document probability difference |
|---|---|---|---|---|
| Triton CPU, fp16 export | 301/301 | 289/289 | 0.076 | 0.001 |
| Triton CPU, fp32 export (120 texts) | 105/105 | 105/105 | 1.0e-4 | 4.8e-7 |
| Triton on an NVIDIA L4, fp32 export | 301/301 | 289/289 | 0.12 | 0.0009 |
| Triton on an NVIDIA L4, fp16 export (300 short texts) | 281/281 | 281/281 | 0.20 | 0.0013 |

Both points measured (`best_f1`, `best_latency_in_f1`) give these numbers. The
CPU differences come from fp16 arithmetic in another kernel order, not from the
engine: the fp32 export matches to float32 rounding. On the GPU, fp32 runs with
TF32 matrix products.

**Known issue: the fp16 export at long windows on a GPU.** On an NVIDIA L4, Wolf
Small's fp16 export gives non-finite logits for some windows longer than about
1024 tokens. Of 8 long texts it gave NaN for 0 at 1024 tokens, 2 at 1536 and 4 at
2048. This happens with the TensorRT plan and on ONNX Runtime CUDA alike, and
for the engine model's rows that run the whole model. The fp32 export stays
finite at every length. Ark refuses non-finite responses, so such a scan fails
instead of giving a wrong answer. `verify_wolf.py` also reports a probability
error of 0.018 (above its bound of 0.01) for a short row padded to 2048 tokens
on the fp16 plan. Which export Triton serves at 2048 tokens is open.

## Dynamic PII GLiNER on the same L4

The dedicated dynamic PII L3 model is the pinned GLiNER small v2.5 edge export
`6cfcbd93d7fc6f5e1658f80afa38f73891b91693`. Run `prepare_gliner.sh` on
the GPU host to stage its FP16 graph in `gliner-models/`. It runs through
Triton's ONNX Runtime CUDA backend. Verify its logits and entity spans against
the pinned ONNX source before adding it to the live model repository. The
Worker keeps only GLiNER tokenizer/configuration files for text preparation
and span decoding; the image excludes its ONNX graph.

Set `PATRONUS_GLINER_TRITON_URL=http://<triton-wireguard-address>:8090` on the
Worker. Startup performs real dynamic PII warmup inference on Triton. Remote
responses must identify the pinned model and version 1 and return finite FP32
logits of the expected shape. There is no local CPU fallback in the IONOS image.
`PATRONUS_GLINER_TRITON_TIMEOUT_MS` defaults to 3000 ms.

Lion Warden uses the same pinned revision and seven heads already configured by
Ark: `30ea449339d1075a31fcffa9199ebee4f2cfaf9a`. The remote adapter changes model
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
.venv/bin/pip install numpy tokenizers onnxruntime
.venv/bin/python verify.py
```

`TRITON_BIND_ADDRESS` is required and must be the GPU host's WireGuard address.
Triton's HTTP endpoint has no application authentication. Do not bind it to a
public or wildcard address, and do not expose port 8090 through the cloud
security group. Every WireGuard peer that can route to this address is inside the
service trust boundary. Metrics bind to loopback and gRPC is disabled.

`prepare.sh` downloads the pinned FP16 graph and builds the TensorRT engine on
the target GPU. TensorRT uses the explicit precision of that graph. Only final
logit tensors are cast to FP32 because Triton's JSON API cannot serialize FP16
outputs.

The Lion engine accepts `[batch, 256]` INT64 input IDs and attention masks for batch
sizes 1–16. Triton waits at most 5 ms to collect a partial batch. Its queue is
limited to 256 requests and rejects requests waiting more than 250 ms. One model
instance runs on GPU 0.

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
use the restricted egress network described in the
[AWS network guide](../../../docs/how-to/aws-l3-network-deployment.md).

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

The [batching-delay study](../../../docs/benchmarks/l4-batching-latency.md)
records the measured latency/throughput tradeoff behind the 5 ms default.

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
