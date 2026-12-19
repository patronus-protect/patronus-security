# ark-api

**Patronus Ark as an authenticated HTTP service.** Programs in any language send text or files
and get Ark's answer per category: the same cascade, rule ids and results as the
[`patronus-ark`](../rust/README.md) library. The service only carries the work; Ark Core's
cascade decides.

[Deploy the HTTP API](../docs/how-to/deploy-http-api.md) ·
[HTTP API reference](../docs/reference/http-api.md) ·
[Result schema](../docs/reference/result-schema.md) ·
[Configuration](../docs/reference/configuration.md) ·
[Spread scans over several hosts](../ark-coordinator/README.md)

This directory builds two binaries:

- **`ark-api`**, a worker: one Ark gateway behind `POST /v1/scan/sync`, `POST /v1/scan` with an
  event stream, `POST /v1/shell/verdict` and `POST /v1/tool/verdict` for Cat's and Husky's
  verdicts with their full context, and `POST /admin/reload` for shell and tool-call policies.
- **`ark-api-entrypoint`**, a gateway in front of several workers: clients submit, get a global
  `job_id` and poll it, whichever worker ran the scan. Redis keeps the jobs.

Each worker runs L1 and L2 on the CPU and L3 in a worker thread or on an NVIDIA Triton server; see
[Architecture](../docs/concepts/architecture.md) for the picture.

## Quickstart

From the repository root, start a worker with a config that lists the categories and holds only
the SHA-256 hash of your API key (the guide writes `ark-api/config.yaml` step by step):

```bash
RUST_LOG=ark_api=info cargo run --release -p ark-api -- --config ark-api/config.yaml
```

Then scan a message:

```bash
curl -sS -X POST http://localhost:8080/v1/scan/sync \
  -H "Authorization: Bearer $ARK_API_KEY" \
  -F "text=Hi, my parcel has not arrived yet. Can you check the delivery status?" \
  -F 'config={"categories": ["injection", "pii"], "max_level": "L2"}'
```

Ask Cat about a shell command with its context (the pipeline needs `shell_command`):

```bash
curl -sS -X POST http://localhost:8080/v1/shell/verdict \
  -H "Authorization: Bearer $ARK_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"command": "rm -rf ~/.ssh", "cwd": "/home/dev/app", "home": "/home/dev"}'
```

A request can narrow the key's settings with the JSON `config` field (`categories`, `max_level`,
`l3_categories`, `gates`, …). Every step with its real output:
[Deploy the HTTP API](../docs/how-to/deploy-http-api.md); all endpoints, error answers and
options: [HTTP API reference](../docs/reference/http-api.md).

## Production with Docker

The reference stack runs two workers, Redis and the gateway on port 8080. The image bakes all
model files in, so production runs with downloads off:

```bash
cp config.example.yaml config.yaml          # workers: hash of the internal gateway-to-worker token
cp entrypoint.example.yaml entrypoint.yaml  # gateway: the raw internal token, hash of the client token
docker compose -f docker-compose.yml build
docker compose -f docker-compose.yml up -d
```

On Linux `x86_64` the image runs the FP16 model graphs, the validated production choice:

```bash
docker build -f Dockerfile -t patronus/ark-api:fp16 ..
docker run -e PATRONUS_L3_PRECISION=fp16 patronus/ark-api:fp16
```

Tokens, model precision and the measured two-worker layout:
[Production with Docker](../docs/how-to/deploy-http-api.md#production-with-docker); the gateway
keys: [Gateway config keys](../docs/reference/http-api.md#gateway-config-keys). L3 models on
an NVIDIA Triton server: [`deploy/l3-triton/`](deploy/l3-triton/README.md).

## License

This container conveys `patronus-ark` under AGPL-3.0-only (see [`LICENSE`](LICENSE),
[`NOTICE`](NOTICE)). Self-hosting, offering it to users over a network and distributing this
image are subject to those terms; see [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md) if you need
rights beyond the AGPL (e.g. embedding in a closed-source product, or a modified version as a
hosted service without offering its source).
