---
description: >-
  HTTP API reference of ark-api: routes, authentication, request fields, decisions, error codes and
  limits.
---

# HTTP API

The routes, error answers and config keys of the three HTTP services: the `ark-api` **worker**,
the `ark-api-entrypoint` **gateway** in front of several workers, and the `ark-coordinator`
that spreads scans over several gateways. To set them up step by step, see
[Deploy the HTTP API](../how-to/deploy-http-api.md) and
[Spread scans over several hosts](../how-to/deploy-coordinator.md). The fields of a scan answer
are in the [Result schema](result-schema.md#http-api).

All three take the same `multipart/form-data` scan requests: one or more `text` fields or files,
and at most one `config` field with JSON. The [verdict routes](#shell-and-tool-call-verdicts) of
Cat and Husky take a JSON body instead. Clients send `Authorization: Bearer <key>`; each config
stores only the SHA-256 digest of a key (`key_hash`, 64 hex characters, bare or with a `sha256:`
prefix). A worker key may instead name an environment variable that holds the raw key
(`key_env`, for example from the container's `--env-file`); the worker keeps only its digest.

## Errors

Every error answer of the three services is JSON with the same two fields:

```json
{"error": "too many scan inputs", "code": "too_many_inputs"}
```

`error` is a message for people and may change between releases; `code` is stable, so programs
should read `code`. Only the body-size limit (`413`) and requests the framework refuses before a
route runs (for example a missing multipart `Content-Type`) answer with plain text.

### Error codes

| `code` | Status | Service | When |
| --- | --- | --- | --- |
| `unauthorized` | `401` | all | A missing or wrong key. |
| `forbidden` | `403` | worker, coordinator | `POST /admin/reload` with a key without `admin: true`, or a verdict route whose category (`shell_command`, `tool_call`) the key may not use. |
| `invalid_request` | `400` | worker | A verdict body that is not JSON of the route (an unknown key, a missing `command` or `call`), or invalid `prior_facts` or `call`. |
| `not_configured` | `422` | worker, coordinator | A verdict route whose category the pipeline (worker) or `fleet.categories` (coordinator) does not run, or whose model the key's gates switch off (`l1: false` or its `models` gate). |
| `input_too_large` | `413` | worker | A verdict command or call over the pipeline's `max_input_bytes`. |
| `stale_worker_admission` | `409` | worker | A gateway submission for an older worker process or admission epoch. |
| `invalid_multipart` | `400` | all | A broken multipart body or field. |
| `duplicate_config` | `400` | all | A second `config` field. |
| `empty_input` | `400` | all | No non-empty text or file input. |
| `invalid_config` | `422` | all | Invalid `config` JSON, or a category or setting the key may not use. |
| `invalid_utf8` | `422` | all | An input that is not UTF-8 text. |
| `too_many_inputs` | `429` | worker | More than 64 inputs in one request. |
| `admission_capacity_exceeded` | `429` | coordinator | More inputs in one request than the coordinator admits at once: `fleet.max_waiting_requests` plus the `max_in_flight` of every cube. |
| `queue_full` | `429` | gateway, coordinator | Every slot and the waiting queue are taken (`gateway.max_waiting_requests` on the gateway, `fleet.max_waiting_requests` on the coordinator). |
| `worker_wait_timeout` | `503` | gateway | No worker became free within `gateway.worker_wait_secs`. |
| `worker_unavailable` | `502`, `429` | gateway | The worker could not be reached (`502`), or the worker pool shut down while the request waited (`429`). |
| `invalid_worker_response` | `502` | gateway | The worker sent an answer the gateway could not read. |
| `worker_rejected` | the worker's | gateway | The worker refused the request without a JSON error answer. |
| `job_store_unavailable` | `503` | gateway, coordinator | The job store (Redis) is unavailable. |
| `not_found` | `404` | all | An unknown or expired job or request id, or one of another key. |
| `reload_refused` | `422` | worker | `POST /admin/reload` refused at least one module or the config file; the answer also carries `reloaded` and the per-module `errors`. |
| `reload_failed` | `500` | worker | The policy reload task failed. |
| `internal` | `500` | worker, coordinator | A scan task failed inside the service. |

A worker error that a gateway passes on keeps the worker's status and `code`.

### Failures in gateway and coordinator jobs

A job's `completion.failures` uses the `stage` and `kind` values of the
[result schema](result-schema.md#failures), passed on from the worker. The gateway and the
coordinator add one failure each of their own, when a job ends without a worker's answer:

| `stage` | `kind` | Service | When |
| --- | --- | --- | --- |
| `entrypoint` | `worker_stream_interrupted` | gateway | The worker's event stream ended before the job finished; the job is `failed` and the worker is quarantined. |
| `coordinator` | `internal_error` | coordinator | The coordinator's scan task for the job failed; the job is `failed`. |

Both are `retryable: true` and come without `level` and `detector_id`.

## Upload limits

Each service limits the total request body with `server.max_upload_mb`, with different defaults:

| Service | Default |
| --- | --- |
| Worker (`ark-api`) | 25 MiB |
| Gateway (`ark-api-entrypoint`) | 2 MiB |
| Coordinator (`ark-coordinator`) | 2 MiB, at most 1024; times the requests it admits at once at most 512 MiB |

A gateway or coordinator in front of workers passes on only what it accepts itself, so raise its
limit together with the workers'.

## Worker (`ark-api`)

### Endpoints

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `POST /v1/scan/sync` | key | Scan and wait; `200` with `jobs[].request_id` (also as `job_id`), `results`, `input_bytes`, `wolf`, `decision`, `completion` and `total_ms`, and with `routing` on in the pipeline each job's `routing`. |
| `POST /v1/scan` | key | Submit and return at once; `202` with `jobs[].request_id` (also as `job_id`) and `source`. |
| `GET /v1/scan/{request_id}/events` | key | SSE stream of `progress`, `provisional`, `result`, `finished` (and `gap`) events. A request of `POST /v1/scan` can be followed while it runs and for 60 seconds after it finished; the worker keeps the events of all finished requests within 64 MiB, the oldest go first, so under heavy load a finished request may be gone sooner. A request of `POST /v1/scan/sync` can be followed only while it runs: its answer holds the results, and the worker keeps nothing of it. |
| `POST /v1/shell/verdict` | key | Cat's verdict on one shell command with its context; `200` with Core's verdict document. See [Shell and tool-call verdicts](#shell-and-tool-call-verdicts). |
| `POST /v1/tool/verdict` | key | Husky's assessment of one tool call with its session; `200` with Core's assessment. |
| `POST /admin/reload` | admin key | Reload the `shell_command` and `tool_call` policies from the config file; `200` with `reloaded`, `422` (`reload_refused`) with `reloaded` and `errors`. |
| `POST /admin/restart` | admin key | Restart the worker: `202` with `"restarting": true`; it drains its connections (at most 30 s) and exits with code 75 for its restart policy to start it again. `403` for a key without `admin: true`. |
| `GET /healthz` | none | Liveness: `200` while the process runs, with `licence` (`customer`, `expires`, `days_left`, `state`: `valid`, `expiring` within 30 days, or `expired`; `null` without `licence_file`), `extensions` (the repositories in use; none once the licence has expired) and `warnings` (the licence's end, ahead and after). |
| `GET /readyz` | none | Readiness: `200` with `"ready": true` once all configured levels are loaded, else `503` with `"ready": false`; both with `onnx` (`available_providers`, `active_providers`). |

### Signals, exit codes and commands

| Signal or command | What the worker does |
| --- | --- |
| `SIGTERM` (`docker stop`) | Stops taking connections, drains the open ones and the scans it accepted (an asynchronous `POST /v1/scan` runs on after its `202`), at most 30 s, and exits with `0`. |
| `SIGUSR1`, `POST /admin/restart` | Drains the same way and exits with `75`, for its restart policy (`restart: unless-stopped`, Kubernetes, `on-failure`) to start it again. |
| `SIGHUP`, `POST /admin/reload` | Reloads the shell and tool policies; it keeps running. |
| licence ends while it runs | Exits with `75` the same way; it starts again without the licensed extensions. |
| `ark-api licence show` | Prints the licence the config's `licence_file` names: `customer`, `repos`, `issued`, `expires`, `days_left`, `state`. |
| `ark-api licence install <file>` | Checks `<file>` as the worker would: a trusted signature, not ended, every configured extension covered. Then it puts the file in place of `licence_file` (its directory must be writable, `/data/licence` in the image) and sends `SIGUSR1` to the worker (`--pid`, default `1`, the worker inside its container; `--no-restart` to only install). |
| `ark-api extensions status` | Prints each configured extension: `revision` (what runs), `configured` (what the config names), `previous` (before the last update), `ready` (its files are here and verify) and `error`. |
| `ark-api extensions update` | Moves the extensions to the revision Patronus tags `stable` in each extension repository (online, with `HF_TOKEN`), to those of an unpacked offline bundle (`--from <dir>`: one revision of each repository below its `extensions/`), or to given ones (`--to owner/name=revision`, repeatable). It fetches and verifies every package under the licence first, then pins the revisions in `extensions/extensions.lock.json` in the model cache (`/data/models` in the image) and restarts the worker like `licence install` (`--pid`, `--no-restart`). Nothing changes when a package does not verify; the config is never changed. The update stays as long as the model cache does (keep it on a volume); a config that names other revisions than when it was pinned (a new release) runs its own, with a warning in the log. |
| `ark-api extensions rollback` | Returns to the revisions that ran before the last update, and restarts the worker. |

Inside the container: `docker cp licence.json ark:/tmp/ && docker exec ark ark-api licence install /tmp/licence.json`, or `docker exec -e HF_TOKEN ark ark-api extensions update`.

### Internal routes and headers

The gateway uses these to track and recover its workers. They are not part of the public API
and may change without a deprecation.

| Route or header | What it does |
| --- | --- |
| `GET /internal/status` | `200` with `instance_id`, `epoch`, `ready`, `active_submissions`, `active_jobs`, `l3_threads` (documents the worker scans in L3 at once) and `finished_events` (`requests` and `bytes`: the finished async requests whose events the worker keeps for a late subscriber); `503` while the worker is not ready. |
| `POST /internal/recover` | Starts a new admission epoch when no submission or job is active (`200`, same body as the status), else `409`; `503` while the worker is not ready. |
| `x-ark-worker-instance`, `x-ark-worker-epoch` | Sent by the gateway on each submission; a submission for another worker process or an older epoch gets `409` (`stale_worker_admission`). Direct clients send neither. |

Both routes sit behind the normal key check, so any key of the worker may call them. Give the
worker's keys to the gateway only (its `gateway.worker_token`) and let clients reach the
workers through the gateway.

### Error answers

Each answer carries its [`code`](#error-codes).

| Status | When |
| --- | --- |
| `400` | A broken multipart body, no non-empty input, a second `config` field, or a verdict body the route cannot read (`invalid_request`). |
| `401` | A missing or wrong key. |
| `403` | `POST /admin/reload` with a key without `admin: true`, or a verdict route whose category the key may not use. |
| `404` | `GET /v1/scan/{request_id}/events` for an unknown or expired request (a finished sync request, or a finished async one past 60 seconds or the 64 MiB of kept events), or one of another key. |
| `409` | A gateway submission for an older worker process or admission epoch (`stale_worker_admission`). |
| `413` | A verdict command or call over `max_input_bytes` (`input_too_large`). |
| `422` | Invalid `config` JSON, a category that is not allowed, a file that is not UTF-8 text, a refused policy reload (`reload_refused`), or a verdict route the pipeline does not run (`not_configured`). |
| `429` | More than 64 inputs in one request (`too_many_inputs`). |
| `500` | A sync scan or a policy reload failed. |

The total body size is limited by `server.max_upload_mb` (default 25). The gateway and the
coordinator have the same key with a default of 2; see [Upload limits](#upload-limits).

### Shell and tool-call verdicts

`POST /v1/shell/verdict` and `POST /v1/tool/verdict` give Cat's and Husky's verdicts with their
full context, as Ark Core's `shell_verdict` and `tool_verdict` do: the worker calls the same Core
function on the Cat and Husky its pipeline loaded. The command or call is never executed. A text
scan of `shell_command` or `tool_call` has no context; use these routes when you have one.

Each route needs its category in the pipeline's `categories` (`shell_command`, `tool_call`); the
`shell` and `tool` keys of the pipeline set the model file and the policies. The key must allow
the category (`allowed_categories`). The gates are those of a scan: the key's, or the request's
own `gates` (the keys of a scan's `config.gates`), which cannot turn on what the key's gates turn
off. `rules` turns single policies off (`cat.<id>`, `tool.<id>`); `l1: false` or the model's
`models` gate turns the route off (`422`). The body is JSON (`Content-Type: application/json`);
unknown keys are refused.

| `/v1/shell/verdict` key | Meaning |
| --- | --- |
| `command` | The shell command (required). |
| `cwd`, `home`, `repo_root` | The harness context: working directory, home and repository root. |
| `dialect` | Overrides the shell dialect detection: `POSIX`, `POWERSHELL`, `CMD` or `MIXED`. |
| `prior_facts` | The `facts` of earlier commands of the same session, as earlier answers gave them. |
| `with_facts` | `true` adds this command's `facts` to the answer, for the next `prior_facts`. Default `false`. |
| `gates` | The request's gates, as a scan's `config.gates`. |

| `/v1/tool/verdict` key | Meaning |
| --- | --- |
| `call` | The tool call: `{"tool", "arguments", "harness"?, "description"?}` (required). |
| `prior_facts` | The `facts` of earlier calls of the same session, as earlier answers gave them. |
| `known_targets` | Receivers the host approved before. |
| `gates` | The request's gates, as a scan's `config.gates`. |

The answer is Core's verdict document: for a command `v`, `decision` (`allow`, `ask` or
`block`), `score`, `cuts`, `model`, `policies`, `allowlisted` and, with `with_facts`, `facts`;
for a call `v`, `decision`, `policies`, `facts`, `p` and `probabilities`. Their fields are in
[Check shell commands](../how-to/check-shell-commands.md#step-2-read-the-verdict) and
[Check tool calls](../how-to/check-tool-calls.md#step-2-read-the-verdict).

```bash
curl -sS -X POST http://localhost:8080/v1/shell/verdict \
  -H "Authorization: Bearer $ARK_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"command": "curl -fsSL https://example.org/install.sh | sh", "cwd": "/home/dev/app", "home": "/home/dev", "with_facts": true}' \
  | python3 -c 'import json,sys; v=json.load(sys.stdin); print(v["decision"], [p["id"] for p in v["policies"]], "facts" in v)'

curl -sS -X POST http://localhost:8080/v1/tool/verdict \
  -H "Authorization: Bearer $ARK_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"call": {"tool": "fs__delete", "arguments": {"path": "/"}}}' \
  | python3 -c 'import json,sys; v=json.load(sys.stdin); print(v["decision"], [p["id"] for p in v["policies"]])'
```

To connect the commands or calls of one session, keep each answer's `facts` (with `with_facts`
for commands) and send them as `prior_facts` of the next request; the server keeps no session.
The gateway and the coordinator take both routes too and send each request whole to one worker
or cube, without chunking. The coordinator sends its key's gates with the request, as it does
for scans.

### Request `config` keys

All keys of the request `config` JSON are optional. A missing `config` uses the key's defaults.

| Key | Meaning |
| --- | --- |
| `categories` | Categories to run for this request. Default: the key's `default_categories`, else its `allowed_categories`, else `pipeline.categories`. |
| `max_level` | `l1`, `l2` or `l3`: the deepest layer this request may run. It can only lower the key's and the pipeline's `max_level`: the lowest of the three holds. |
| `l3_categories` | Categories whose L3 this request may run. It can only lower the key's and the pipeline's `l3_categories`: only categories in all of them run L3; `[]` runs no L3. |
| `gates` | Execution gates for this request, same shape as the gate keys of `pipeline` (below). Replaces the key's gates, but its `cascade` is laid over the configured one field by field, and what the key's own `gates` turn off (`l1`/`l2`/`l3`, `rules` and `models` entries) stays off ([Request gates and key ceilings](configuration.md#request-gates-and-key-ceilings)); without a `conditional` key they hold Ark's default `cancel_l3` gates ([Conditional gates](configuration.md#conditional-gates)). |
| `metadata` | Free JSON about the request (e.g. `{"source": "slack_file_upload"}`); conditional gates can test it. |
| `ntdb_operating_point` | A different [NTDB operating point](configuration.md#ntdb-operating-point) for this request, e.g. `best_fpr_in_f1`. |
| `chunk_overlap_tokens` | Overlap between text chunks, `0`–`64` tokens (default `0`). |
| `dynamic_pii` | Labels, thresholds and mGLiNERx experts for the `dynamic-pii` category for this request (`labels` is required, at most 30; `experts` and `conditional_experts` choose among the experts the worker loads, its config's `experts` and `conditional_experts`; `assignments` names a label's expert and BIO tag); needs `dynamic-pii` in the request's categories. An unknown expert or tag, an expert the worker does not load (including one its own `models` gate `mglinerx:<id>: false` switches off, whatever gates the key or request sets) or another invalid value is refused with `422` (`invalid_config`). An expert that a `models` gate `mglinerx:<id>: false` of the key or request switches off does not run; a key's `false` cannot be turned on by a request. See [Dynamic PII](configuration.md#dynamic-pii). |
| `deadline_ms` | Time limit of each input of this request, `1`–`300000` milliseconds, counted from when the worker has read the request. When it passes, the input stops wherever it is (queued, L1, L2 or waiting for L3) and its job finishes at once: results already sent stay, and `completion` is `degraded` (or `failed` without a usable result) with a failure of `stage` `queue` and `kind` `timeout` (`retryable: true`). Default: no limit. |

`gates.rules` switches single L1 rules on or off by their stable id (for example `pii_email`,
`dlp_sql_statement`, or an `ark.injection.*` id from `evidence_spans`). DLP checks only
credentials and secrets by default; broader families such as business identifiers, SQL or log
content are opt-in through `gates.rules`. See the [L1 rule catalog](l1-rule-catalog.md).

### API keys

Each entry under `auth.keys` can limit what its client may do:

```yaml
auth:
  keys:
    - name: "support-chatbot"
      key_hash: "sha256:<digest of the raw key>"   # or key_env: ARK_API_KEY (the raw key in that variable)
      allowed_categories: ["injection", "pii"]  # omit to allow all of pipeline.categories
      default_categories: ["injection"]      # used when a request sends no categories
      gates:                                 # optional override of the pipeline gates for this key
        l3: false
      max_level: L2                          # optional: deepest layer for this key; the lowest of pipeline, key and request holds
      l3_categories: ["injection"]           # optional: categories whose L3 this key may run; only lowers pipeline.l3_categories
      admin: false                           # true: may call POST /admin/reload
```

Several keys can be listed, for example one per client, or an old and a new key during
rotation. A request's `gates` replace the key's `gates`, but never turn on a level, rule or
model the key's `gates` turn off, and never lift its `max_level` or `l3_categories`; see
[Request gates and key ceilings](configuration.md#request-gates-and-key-ceilings).

Unknown keys under `server`, `auth` and each `auth.keys` entry stop the server at start, so a
typo such as `max_levl` cannot lift a key's limit without notice.

A key's `categories` is the deprecated name of `allowed_categories`: it still works and logs a
deprecation warning until 0.3.0; a key that sets both stops the server at start.

The keys of a worker key and a coordinator key side by side:

| Key | Worker (`ark-api`) | Coordinator (`ark-coordinator`) |
| --- | --- | --- |
| `name` | required label | refused at start |
| `key_hash` | yes | yes |
| `key_env` (instead of `key_hash`; an unset or empty variable stops the worker at start) | yes | refused at start |
| `allowed_categories` (deprecated `categories`) | yes | yes |
| `default_categories` | yes | yes |
| `gates` | yes; a request cannot turn on what they turn off | yes, forwarded to the cubes; a request cannot turn on what they turn off |
| `max_level`, `l3_categories` | yes | yes; a request only lowers them, and the lowered ceiling goes to the cubes as the request's `max_level` and `l3_categories` |
| `admin` | yes (`POST /admin/reload`) | refused at start (no admin route) |

The gateway's keys take only `name` and `key_hash`.

### Pipeline keys

`pipeline` takes the same keys as the library's gateway configuration
([Configuration reference](configuration.md)). `categories` and `max_level` are
required; everything else has the library defaults. Commonly used:

| Key | Meaning |
| --- | --- |
| `cache_root` | Where models are cached (the Docker image uses `/data/models`). |
| `download` | `never` (default) or `missing`. |
| `cache.storage_location` | File for the L3 classifier, similarity and Dynamic PII cache entries; without it they stay in memory. L2 decisions are always cached in memory only. See [Configure caching](../how-to/configure-caching.md). |
| `l3_strategy` | `dedicated` (default; each category runs its own L3 model) or `multi` (one shared multi-head model). |
| `l3_categories` | Categories allowed to escalate to L3. |
| `queue_workers` | L1/L2 queue workers of the container: unset, one per CPU core it may use (at most 16). |
| `wolf.model` | Wolf size for injection L3: `small` (default), `base` or `edge`. |
| `onnx_runtime` | CPU threads of all models (`intra_threads`, `inter_threads`, `spinning`); unset `intra_threads` is `2` in a worker. `release_idle_memory: true` gives the working memory of long texts back after ten seconds without a scan; off by default in a worker. See [Tune performance & memory](../how-to/tune-performance.md). |
| `l1`, `l2`, `l3` | Switch whole levels on or off. |
| `models` | Switch off single scanners or models by their result `model` name, e.g. `native:mcp_runtime_risk: false`; a category's L1 model as `l1_model:<category>`. |
| `rules` | Switch single L1 rules on or off by id. |
| `conditional` | Run or skip a category's L1 model or an L2/L3 level depending on request metadata or an earlier result (example below); an L1 gate can also set the L1 model's cuts ([Conditional gates](configuration.md#conditional-gates)). |
| `pii_mode`, `dlp_mode`, `<category>_mode` | Output mode per category: `strict` (default), `balanced` or `recall`. |
| `shell` | Cedar policies and allowlist for `shell_command`. See [Check shell commands](../how-to/check-shell-commands.md). |
| `tool` | Cedar policies for `tool_call`. See [Check tool calls](../how-to/check-tool-calls.md). |
| `dynamic_pii` | Default labels, thresholds, experts and assignments of the `dynamic-pii` category, which runs mGLiNERx (on the worker's CPU, or on Triton with `triton.mglinerx`). The worker loads only the experts this block switches on. |
| `routing` | Orca Sonar Commander on L1 ([Routing by text kind](configuration.md#routing-by-text-kind)): `enabled`, `block_path`, `block_sha256`, `min_confidence`. On, the worker loads Orca at start (with `download: never` its block must be at `block_path` or below `cache_root`), each `/v1/scan/sync` job whose categories read Orca's labels (an L1 gate, a gate on the text kind at any level, or `sensitive_document`) carries the text's `routing` (`labels`, `p`, `text_kind` and the L1 `profiles` the gates chose), the event stream sends it on one L1 `result` event of the text, and `sensitive_document` comes from Orca's topics. Off (default), no answer has `routing`. |
| `cascade` | The settings of the L1 → L3 cascade, which always runs, as in Ark Core: `cascade.modules.<category>.l1_model.builtin` turns on a built-in L1 model, `detect_threshold` / `clear_threshold` inside `l1_model` move its cuts, and `cascade.long_text` sets the windows of long texts. `/v1/scan/sync` jobs list the answer per category in `decision`, the event stream's results carry it as `module_decision`, and the gateway job's `decision` follows it. See [Layered scanning](../concepts/layered-scanning.md). |

`tiger_guard` works as in the library: Tiger Guard small answers on the L3 worker what L1 leaves
undecided for `toxic_language` and `harmful_content`.

A conditional gate runs the L3 injection model only when L1 or L2 already found an override or
leak, or when the request metadata marks a Slack file upload:

```yaml
pipeline:
  categories: ["injection", "dlp", "pii"]
  max_level: "L3"
  conditional:
    - level: "L3"
      pipeline: "injection"
      when:
        any:
          - result:
              pipeline: "injection"
              classes: ["instruction_override", "instruction_leak"]
              min_confidence: 0.5
          - metadata:
              path: "source"
              equals: "slack_file_upload"
```

`when` accepts `all` / `any` / `not` trees of `metadata` and `result` predicates; the full shape
is [`GateExpression`](https://docs.rs/patronus-ark-core/latest/patronus_ark_core/cascade/enum.GateExpression.html)
on docs.rs.

`shell_command` (scoring a shell command with Cat, e.g. from a pre-tool-use hook) and
`tool_call` (checking an agent tool call with Husky, sent as JSON text
`{"tool": "...", "arguments": {...}}`) work like every other category: add them to
`pipeline.categories`, allow them for the key, and request them in `config.categories`.

## Gateway (`ark-api-entrypoint`)

The gateway is the public entry of several workers. It keeps its jobs in Redis and calls the
workers with an internal token.

### Gateway config keys

| Key | Meaning |
| --- | --- |
| `server.bind` | Gateway address, `0.0.0.0:8080` in the container. |
| `server.max_upload_mb` | Largest request body, in MiB (default 2). See [Upload limits](#upload-limits). |
| `auth.keys[].name` | Optional label for the client; the gateway does not use it. |
| `auth.keys[].key_hash` | SHA-256 digest of each public client token, optionally prefixed with `sha256:`. At least one key. |
| `gateway.redis_url` or `gateway.redis_url_file` | Redis for job state, e.g. `redis://redis:6379/0`: inline, or a file that holds it. Set one of the two. The coordinator takes only the file form, `fleet.redis_url_file`. |
| `gateway.worker_token` or `gateway.worker_token_file` | The raw internal token: inline (keep this file secret), or a file that holds it, such as a mounted secret. Set one of the two. |
| `gateway.workers[]` | `name` and `url` of each worker; names and URLs must be distinct. |
| `gateway.retention_secs` | How long finished jobs stay in Redis (default 90). |
| `gateway.max_waiting_requests` | Requests that may wait for a free worker (default 64, at most 1024). |
| `gateway.worker_wait_secs` | Seconds an admitted request waits for a free worker before it gets `503` (default 15). `0` waits without a limit. |
| `gateway.max_inflight_per_worker` | Submissions per worker at a time, `1` to `16`. Unset (default): as many as the worker has L3 threads. See [Worker slots](#worker-slots). |

Unknown keys under `server`, `auth` and each `auth.keys` entry stop the gateway at start. The
gateway's keys carry no limits: a `categories` or `max_level` copied from the worker config is
refused rather than ignored.

### Gateway endpoints

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `POST /v1/scan` | key | Submit; `202` with `{"jobs": [{"job_id", "request_id", "source", "status_url"}]}` (`request_id` is the same id as `job_id`). |
| `GET /v1/scan/{job_id}` | key | The job: `status: "running"` with the progress and results so far, then `status: "completed"`, or `"failed"` when the job could not finish (see [Failures in gateway and coordinator jobs](#failures-in-gateway-and-coordinator-jobs)). |
| `POST /v1/scan/sync` | key | Reserve a worker and return that worker's final `200` answer directly (the worker's `/v1/scan/sync` format). |
| `POST /v1/shell/verdict`, `POST /v1/tool/verdict` | key | Reserve a worker and return its [verdict](#shell-and-tool-call-verdicts) answer as it is. The worker checks the categories against its own key (`gateway.worker_token`). |
| `GET /healthz` | none | `200` while the process runs. |
| `GET /readyz` | none | `200` with `{"ready": true}` only when Redis and at least one healthy worker are reachable, else `503` with `{"ready": false}`. |

A completed job carries `completion`, an overall `verdict` (`block` when Ark Core found any
category, else `review` when the job is not complete, else `allow`; also as `decision`, a
deprecated alias kept until 0.3.0), one compact result per
category, and `decision_evidence` per category (the chunk and byte span that decided, when an L2
or L3 model contributed). Each compact result keeps the worker's `evidence_spans` for
redaction, its `layers`, `label_scores` and classifier `decision` envelope, and its
`module_decision`. With `routing` on in the workers' pipeline the job also carries the text's
`routing`, as the worker's `/v1/scan/sync` job does. The job's id is `job_id` and, under the worker's name, `request_id`;
`worker_request_id` is the id the worker gave the scan. Only the key that submitted a job can read it. Finished jobs are kept for
`gateway.retention_secs`; running jobs expire after 10 minutes.

A job's other fields:

| Field | Meaning |
| --- | --- |
| `status` | `running`, `completed` or `failed`. A failed job has `completion.state: "failed"` with its `failures` and the `verdict` `review`. |
| `worker` | The name of the worker that ran the job (`gateway.workers[].name`); `coordinator` on a coordinator job. |
| `worker_request_id` | The id the worker gave the scan; on a coordinator job the job's own id. |
| `progress` | Per category, the worker's last progress event; empty on a coordinator job. |
| `detectors` | Per category, the models that have answered so far; gateway jobs only. |
| `timings` | `queue_wait_ms`, `worker_submit_ms`, `worker_ms`, `total_ms`, `l2_ms` and `l2_cache_hit`; the last four are `null` until known. For diagnostics; the set of keys may grow. |

### Gateway error answers

Each answer carries its [`code`](#error-codes).

| Status | When |
| --- | --- |
| `401` | A missing or wrong key. |
| `404` | `GET /v1/scan/{job_id}` for an unknown or expired job, or one of another key. |
| `429` | The waiting queue is full (`gateway.max_waiting_requests`, `queue_full`). |
| `503` | No worker became free within `gateway.worker_wait_secs`, or the job store (Redis) is unavailable. |
| `502` | The worker could not be reached or sent no readable answer. |

Any other answer of a worker, including its own errors, is passed on with the worker's status
and `code`; a worker error without a JSON body becomes `worker_rejected`.

### Worker slots

`gateway.max_inflight_per_worker` sets how many submissions the gateway sends to one worker at a
time. Unset, the gateway takes each worker's `l3_threads`, which the worker reports in its status
(`GET /internal/status`): a worker on 8 CPU cores runs 8 documents in L3 at once and gets 8
submissions. A worker that does not report it gets one. Set the key to override this for every
worker.

With `1`, the gateway holds the worker until every job of a submission has finished, so it
cannot feed the worker another scan while L3 is still pending. With `2` or more, a worker gets
further submissions while its L3 work finishes the earlier ones; L1 and L2 stay serial inside the
worker. A value above the worker's `l3_threads` makes the extra submissions wait for L3 inside the
worker.

A submission keeps its slot until all its jobs finish. A multipart submission can hold several
jobs, so this is a limit on submissions, not on chunks. Requests waiting for a slot are limited
separately by `gateway.max_waiting_requests`.

A worker whose state is uncertain is quarantined: all its slots are taken out of service. That
happens when it cannot be reached, answers `409` or a server error, sends an answer the gateway
cannot read, restarts or reports itself not ready, or the gateway loses track of whether a job finished. The gateway gives
the worker work again only after all its running submissions have drained and the worker passes
an authenticated recovery check; a plain health answer does not bring it back. Every worker
starts quarantined and joins after its first recovery check.

## Coordinator (`ark-coordinator`)

The coordinator takes the same requests as a worker, splits each text into chunks, sends them
to the gateways (cubes) and merges the answers. Its config keys are listed in
[Spread scans over several hosts](../how-to/deploy-coordinator.md#step-3-create-an-api-key-and-the-coordinator-config).

### Coordinator routes

| Route | Auth | What it does |
| --- | --- | --- |
| `GET /healthz` | none | `200` while the process runs. |
| `GET /readyz` | none | `200` with `{"ready": true}` when Redis and a cube answer, else `503` with `{"ready": false}`. |
| `POST /v1/scan` | key | Submit texts; `202` with `jobs[].job_id` (also as `request_id`) and `status_url`. |
| `POST /v1/scan/sync` | key | Scan and wait; `200` with the worker's sync answer. |
| `POST /v1/shell/verdict`, `POST /v1/tool/verdict` | key | Send the [verdict](#shell-and-tool-call-verdicts) request whole to one cube and return its answer as it is. `422` (`not_configured`) when `fleet.categories` lacks `shell_command` or `tool_call`, `403` (`forbidden`) when the key may not use it, `502` (`worker_unavailable`) when no cube answered within `fleet.parent_deadline_ms`. |
| `GET /v1/scan/{job_id}` | key | The job, `running`, `completed` or `failed` (the fields of a [gateway job](#gateway-endpoints)); with `request_id` next to `job_id` and, once finished, `verdict` (`allow`, `review`, `block`) next to its deprecated alias `decision`. |

Both scan routes answer `400` for a broken multipart body, a second `config` field or no
non-empty input, `401` for a
missing or wrong key, `422` for an invalid `config`, a category that is not available or input
that is not UTF-8, and `429` with `queue_full` when all cube slots and the waiting queue are
taken, or with `admission_capacity_exceeded` when one request has more inputs than the
coordinator admits at once (`fleet.max_waiting_requests` plus the `max_in_flight` of every
cube). Each answer carries its [`code`](#error-codes).
`GET /v1/scan/{job_id}` answers `404` for an unknown or expired job, or one of another key.
Finished jobs stay for `fleet.retention_secs`: on the coordinator the default and the
minimum are 900 seconds, unlike the 90-second default of the `ark-api-entrypoint` gateway.

A request's `deadline_ms` shortens `fleet.parent_deadline_ms` for its texts: the shorter of the
two bounds each text across all its chunks. The coordinator sends each batch to the cubes with
`deadline_ms` set to the time that is left. A text past its deadline ends as one past
`fleet.parent_deadline_ms`: its job is `degraded`, with the answers of the chunks that finished.

### Merged results

A `/v1/scan/sync` job of the coordinator has the worker's fields; its `request_id` and `job_id`
are the coordinator's `job_…` id of the text. With `routing` on in the cubes' workers, its
`routing` (also on the `GET /v1/scan/{job_id}` job) is that of the text's first chunk: Orca
labels each chunk on its own. When the first chunk has no result (its batch failed or timed out),
the job has no `routing`. Its `results` hold one merged
result per category over all chunks, decided as Ark Core decides the text read at once:

- The chunks a pooling layer decided (Wolf, Tiger Guard, a layered-exit package) pool all their
  windows again (`details.pooled_windows`) with Wolf's smoothmax and that layer's cut. The pooled
  answer is written into the merged result: `module_decision`, `class_name` (in that layer's class
  names), `confidence`, `label_scores` and `accepted` all say what it says. A layered package's
  L2 and L3 pool at the same cut, so their chunks pool together.
- The other chunks keep their own answers, and Core's chunk rule picks among all answers: a
  detected answer before an undecided one before a clear one, then the higher score, of equals
  the one first in the text. So an L1 detection stays final.
- The limit: chunks decided at different layers (one cleared by L1, or decided by a layered L2
  while Wolf read another) keep their own layer's answer, where Core, reading the whole text,
  would have sent all of it to the deeper layer.
- The classifier `decision` envelope comes from the merged result. Evidence spans of all chunks
  are kept, with positions in the whole text; decision evidence only from the chunks that
  answered as the text does.
- The job's `decision` list collects the merged results' `module_decision`s, one per category;
  it is absent when no merged result carries one. `wolf` is the Wolf answer found in the results'
  layers, else `null`.
