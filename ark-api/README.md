# ark-api

Authenticated HTTP deployment around the `patronus-ark` security pipeline.
The reference stack exposes `ark-api-entrypoint`: submit text and/or files,
receive a global `job_id`, and poll the job independently of which worker ran
it. Redis retains completed jobs for the configured TTL; workers keep their
own optional decision caches (`pipeline.cache.storage_location` in the config).

## Running

```bash
cp config.example.yaml config.yaml
# config.yaml: hash an internal gateway-to-worker token
#   printf '%s' '<internal-worker-token>' | sha256sum
cp entrypoint.example.yaml entrypoint.yaml
# entrypoint.yaml: set the raw internal token above, then hash a separate
# public client token for auth.keys[].key_hash (bare digest or sha256:<digest>)
docker compose -f docker-compose.yml build
docker compose -f docker-compose.yml up -d
```

The reference deployment runs two FP16 workers with separate decision caches,
a 2.5-CPU quota each, and `PATRONUS_L3_TTL_SECS=-1` so loaded L3 sessions remain
resident. Redis and `ark-api-entrypoint` provide the global job API on port
8080. On the benchmarked six-vCPU OVH host this topology reached
7.728 requests/s with 168 ms p50 HTTP latency, compared with 6.761 requests/s
and 440 ms for three workers limited to two CPUs each. The remaining CPU is
left to the gateway, Redis, reverse proxy, and operating system.

## API

All endpoints except `/healthz` and `/readyz` require
`Authorization: Bearer <token>` matching a public `key_hash` in
`entrypoint.yaml`.

- `POST /v1/scan` — `multipart/form-data` with an optional `text` or `content`
  field and/or one or more text-decodable files. An optional `config` field
  contains JSON with `categories`, `max_level`, `gates`, `metadata`, an
  optional request-local `ntdb_operating_point`, and `chunk_overlap_tokens`.
  Chunk overlap defaults to `0` and accepts token counts from `0` through `64`. An optional
  `dynamic_pii` block (`labels`, `threshold`, `label_thresholds`, `conditional_labels`, the
  shapes of `pipeline.dynamic_pii`) replaces the worker's dynamic PII labels and thresholds for
  this request only (a conditional gate on `dynamic-pii` in `gates` decides whether it runs); `labels` is required, at most 30 unique
  labels of up to 64 bytes are accepted, and the worker's input limits, chunking and timeouts
  still apply. It needs `dynamic-pii` among the request's categories; an invalid block returns
  `422`. The config is snapshotted into every queued job. Missing config uses the existing
  defaults.
  `gates.rules` is a map from stable L1 rule IDs to booleans; absent IDs inherit
  shared Rust/Python/API defaults. PII IDs are the `pii_*` names in `PII_PATTERNS`, DLP IDs are the
  `dlp_*` names in `DLP_PATTERNS` plus `dlp_sensitive_material`,
  `dlp_secret_transfer`, `dlp_mcp_runtime_risk`, `dlp_mcp_policy`, and
  `dlp_destructive_operation` (these keep their `dlp_` prefix but report under
  `unsafe_action` or `exfiltration`). Attack-class IDs are the `ark.injection.*` and
  `ark.threat.*` IDs returned in evidence spans and candidate metadata.
  Across Rust, Python, and the API, DLP L1 defaults to credential, key,
  token, password, hash, private-key, and sensitive-transfer detection. Business
  identifiers, internal metrics, source/SQL/dump/log content, MCP/runtime risk,
  and destructive operations require explicit `gates.rules`
  opt-ins. PII and attack-class rules remain enabled unless configured otherwise.
  Returns `202` with `{"jobs": [{"job_id", "source", "status_url"}, ...]}`.
- `GET /v1/scan/{job_id}` — durable job status plus accumulated progress,
  compact category results, `decision_evidence`, and the overall decision. Only the API key that
  submitted the job can retrieve it.
- `GET /healthz` — liveness, no auth.
- `GET /readyz` — gateway readiness requires Redis and at least one healthy worker.
  Redis connections reconnect automatically; workers are monitored continuously and
  interrupted workers must pass an authenticated idle recovery check before reuse.

Through the gateway, a compact category result keeps its `layers`, `label_scores`, the classifier
`decision` envelope and, when the `cascade` gate key is set, `module_decision`; the job's `decision` then follows that answer, also
when `class_name` stays `safe`.

When `ark-api` is run directly instead of through the reference gateway, it serves:

- `POST /v1/scan/sync` — scan and wait; `200` with `jobs[].results`, the report fields
  `input_bytes`, `wolf` and (with the `cascade` gate key) `decision`, `completion` and `total_ms`.
- `POST /v1/scan` — returns worker-local `request_id` values at once.
- `GET /v1/scan/{request_id}/events` — their native SSE stream.
- `POST /admin/reload` — keys with `admin: true` only: reload the `shell_command` and `tool_call`
  policies from the config file without a restart (`SIGHUP` does the same); a policy that fails
  to parse keeps the loaded ones and answers `422` with the error.

A category the worker is not configured for returns `422`. Besides the text categories, the
worker answers `shell_command` and `tool_call` verdicts (`pipeline.shell`, `pipeline.tool`).
The full endpoint table and the configuration keys are in the
[HTTP API guide](../docs/how-to/deploy-http-api.md).

Result payloads match [`docs/reference/result-schema.md`](../docs/reference/result-schema.md).

The deployment gateway always uses the shared Unified model for regular L3
heads and the separate Dynamic-PII GLiNER model. The Docker build warms and
bakes both bundles into `/data/models`; production runs with downloads disabled.

## x86_64 production: use FP16 L3 models

For Linux `x86_64` production deployments, the image defaults to the pinned FP16
graphs and the Compose deployment retains the same setting at runtime:

```bash
docker build -f Dockerfile -t patronus/ark-api:fp16 ..
docker run -e PATRONUS_L3_PRECISION=fp16 patronus/ark-api:fp16
```

The container default also sets `PATRONUS_L3_TTL_SECS=-1`, and so do
`docker-compose.yml`, `deploy/compose.yaml` and `config.example.yaml`. This disables idle
session eviction and avoids a multi-second model reload on the first promoted
request after an idle period. Override it with a non-negative number of seconds
only when reclaiming model RAM is more important than stable request latency.

This selects `onnx/onnx_fp16/model_fp16.onnx` for the regular L3 classifiers and
`onnx/fp16/model_fp16.onnx` for Dynamic PII's GLiNER model. Wolf does not follow
it: the image keeps only Wolf's fp32 graph, and `config.example.yaml`, the worker
template and the build config set `wolf.precision: fp32`, so Wolf loads from the
image with or without a Triton server. The FP16 graph is
larger and may add CPU latency, but it is the validated production choice for
x86_64: the default quantized graphs produced architecture-dependent results in
the verified Injection and Dynamic-PII person-span cases.

For ARM64 or another execution provider, benchmark and validate the selected
graph on the target before changing this setting.

## Licensing

This container conveys `patronus-ark` under AGPL-3.0-only (see
[`LICENSE`](LICENSE), [`NOTICE`](NOTICE)). Self-hosting, offering it to users
over a network and distributing this image are subject to those terms; see
[`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md) if you need rights beyond
the AGPL (e.g. embedding in a closed-source product, or a modified version as a
hosted service without offering its source).
