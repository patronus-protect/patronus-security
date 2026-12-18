# ark-coordinator

**Spread Patronus Ark scans over a fleet of hosts.** The coordinator splits each text into
chunks, sends the chunks to free **cubes** (one [`ark-api`](../ark-api/README.md) gateway with its
workers each) and merges the chunk answers into one answer per text. Clients talk to it exactly
as they talk to a single worker: the same `multipart/form-data` requests, the same API key header,
the same answers.

[Step-by-step guide](../docs/how-to/deploy-coordinator.md) ·
[Deploy the HTTP API](../docs/how-to/deploy-http-api.md) ·
[Result schema](../docs/reference/result-schema.md)

Its API keys take the worker's limits: allowed and default categories, gates, and the ceiling
`max_level` and `l3_categories`, which a request can only lower. A level, rule or model a key's
`gates` turn off (`l3: false`, `rules: {pii_email: false}`) stays off whatever gates the request
sends; a request can turn more off. The coordinator sends the
lowered ceiling with every chunk, so the cubes never run deeper than the client's key allows.

The coordinator only distributes and merges; it never decides. Each chunk is decided by Ark Core's
cascade on a cube, and the merge follows Core's chunk rule, so an L1 detection stays final.

![A client calls the coordinator, which spreads the work over several ark-api hosts; each runs L1, L2 and an L3 worker on the CPU, and only chunks that go on are sent to Wolf, the NTDB engine, GLiNER or Lion Warden on a Triton GPU](../docs/img/architecture/deployment.svg)

## Quickstart

You need Redis and at least one cube; the [guide](../docs/how-to/deploy-coordinator.md) starts
both on one machine. Build and start the coordinator from the repository root:

```bash
cargo build --release -p ark-coordinator -p ark-api
RUST_LOG=info ./target/release/ark-coordinator --config /tmp/ark-coordinator/config.yaml
```

Then scan through it with your client key:

```bash
curl -sS -X POST http://127.0.0.1:8090/v1/scan/sync \
  -H "Authorization: Bearer $ARK_API_KEY" \
  -F 'config={"categories":["pii"]}' \
  -F "text=Please call me back at +49 170 1234567." \
  | python3 -c 'import json,sys; job=json.load(sys.stdin)["jobs"][0]; print([(r["category"], r["class_name"]) for r in job["results"]])'
```

Output:

```text
[('pii', 'PHONE')]
```

Cat's and Husky's verdicts (`POST /v1/shell/verdict`, `POST /v1/tool/verdict`) go whole to one
cube, without chunking, when `fleet.categories` has `shell_command` or `tool_call`.

## Reference

The routes, error answers and merged result fields are in the
[HTTP API reference](../docs/reference/http-api.md#coordinator-ark-coordinator).

The config keys and production setup (`deploy/`, [`config.example.yaml`](config.example.yaml))
are in the [guide](../docs/how-to/deploy-coordinator.md).

## License

AGPL-3.0-only or commercial; see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE) and
[`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md).
