# Fleet scripts for ark-api hosts

The scripts in this directory deploy and scale a fleet of IONOS Cloud Cubes. Each Cube runs one
ark-api gateway with three workers; a coordinator in front of them spreads the work (see
[Spread scans over several hosts](../../docs/how-to/deploy-coordinator.md)). They use the
official IONOS Cloud API and reject redirects.

| Script | What it does |
| --- | --- |
| `fleet.py` | Inventories the data center and plans a fleet size from a fleet configuration. |
| `fleet_roundtrip.py` | Adds one Cube to a baseline fleet and removes it again: create and bootstrap from a healthy Cube, add its L3 peer, verify workers, stage a replacement coordinator, hand over load-balancer traffic, drain accepted work, verify a retained async result, then remove the peer and the Cube. |
| `fleet_scale.py` | Scales the fleet to a target number of Cubes, removing the least active ones. |
| `bootstrap.sh`, `bootstrap_config.py`, `compose.yaml`, `*.template.yaml` | Bring up one Cube. |
| `smoke.py` | Smoke test of a running gateway; `--l1-only` checks the L1-only test stack. |
| `e2e/compose.yaml`, `e2e/run.sh` | End-to-end test: `compose.yaml` with an entrypoint, two workers that scan with the rule layer only, Redis, and a coordinator with the entrypoint as its only Cube, checked by `smoke.py --l1-only`, the coordinator's `smoke.py` (including a request above a key's limits), Docker-side security checks, a Redis outage and a killed worker. `run.sh IMAGE COORDINATOR_IMAGE` takes images already in the local Docker daemon. |
| `e2e/triton_outage.py` | Triton outage test: a worker with Wolf on a stub Triton server that reports ready and then drops or refuses (503) every inference, behind the entrypoint and Redis. Each job must end `review` or `failed` with an L3 failure, never `allow`, with its L1 and L2 results, and `/readyz` must keep answering. Takes the `ark-api` and `ark-api-entrypoint` binaries and a Redis URL. |

## Credentials

Keep credentials and deployment configuration out of tracked files. The `.private/` directory at
the repository root is ignored by Git. The API token must be a regular file owned by the invoking
user with mode `0600`, for example `.private/ionos-api-token.txt`. SSH private keys stay at their
usual local paths.

## Plan a fleet

```sh
umask 077
python3 ark-api/deploy/fleet.py inventory \
  --datacenter "$IONOS_DATACENTER_ID" \
  --token-file "$IONOS_TOKEN_FILE" > "$FLEET_INVENTORY_FILE"
python3 ark-api/deploy/fleet.py plan \
  --config "$FLEET_CONFIG_FILE" \
  --inventory "$FLEET_INVENTORY_FILE" --target 2
```

The fleet configuration (JSON, kept private) contains:

- `datacenter_id`: data center UUID.
- `private_lan_id`: positive integer LAN ID used for private address ownership. Addresses on
  unrelated isolated LANs do not claim a fleet slot.
- `minimum_cores` and `minimum_ram_mb`: positive integer resource requirements for each Cube,
  sized for all three workers plus host and gateway overhead. Inventory must meet both before
  capacity is reported.
- `minimum_cubes`: minimum retained count, at least one, chosen from availability requirements
  and measured workload.
- `protected_server_ids`: UUIDs of shared infrastructure such as the coordinator, Redis and VPN
  hosts; these are never fleet members.
- `worker_security_group_ids`: optional nonempty list of required server-level security group
  UUIDs. A declared group must be attached before a managed Cube passes planning. Creation can
  first assign the provider's default group, which does not grant worker access.
- `slots`: ordered objects with `name`, `private_ip` and `server_id`. Use `null` for an empty
  slot. Lower-index slots are retained first. Adopt existing Cubes by verified UUID; names alone
  do not establish ownership.

Planning rejects identity mismatches, duplicate identities, occupied addresses, missing managed
resources, non-Cube servers and pending provider operations. Retained Cubes must be running;
running does not prove the application is ready. Refresh the inventory before every plan; a local
plan is not a transaction.

## Scale a fleet

[`fleet-profile.example.json`](fleet-profile.example.json) shows the profile. Copy it to
`.private/` and fill in the resource names, LAN IDs, origin hostname and local SSH paths; the
values in the example are placeholders. The scripts find the data center, servers, image,
NAT gateway, load balancer and target groups by these names.

```sh
python3 ark-api/deploy/fleet_roundtrip.py plan --config .private/fleet-profile.json
python3 ark-api/deploy/fleet_roundtrip.py check --config .private/fleet-profile.json
python3 ark-api/deploy/fleet_scale.py plan --config .private/fleet-profile.json --target-cubes 8
python3 ark-api/deploy/fleet_scale.py apply --config .private/fleet-profile.json --target-cubes 8
python3 ark-api/deploy/fleet_roundtrip.py up --config .private/fleet-profile.json
python3 ark-api/deploy/fleet_roundtrip.py down --config .private/fleet-profile.json
```

- `plan` reads the inventory and changes nothing.
- `check` also verifies SSH through the coordinator, the worker security group, NAT, load
  balancer, coordinator origins and the GPU host's WireGuard peer, without changing resources.
- `up` repeats the checks, then adds one Cube to the baseline and writes its journal to
  `.private/fleet-roundtrip/journal.json`.
- `down` stops dispatch to that Cube, returns coordinator traffic to the baseline, waits until
  active worker submissions and jobs reach zero, restores the load-balancer targets, removes the
  WireGuard peer and deletes the journaled Cube. It then checks that an accepted async result
  still resolves.
- `fleet_scale.py plan` chooses the least active Cubes and keeps the configured runtime source;
  `apply` moves the coordinator to a ready configuration with fewer origins, drains the selected
  workers, checks an accepted result, removes their WireGuard peers and deletes only the planned
  Cubes. Its journal is stored under `.private/fleet-scale/`.

## Coordinator for a different fleet size

The coordinator accepts a nonempty list of Cube origins, within its admission and upload-memory
limits. Its deployment renderer and bootstrap take `--cube-count N` next to the origins file. The
default is twelve, so an incomplete origins file still fails validation; for another size pass
`--cube-count` explicitly. Origins must be unique HTTP(S) origins, and each Cube keeps three
coordinator slots.

Rendering a file does not change a running coordinator: membership is loaded at start. A live
change needs a ready replacement process, a routing handover, the previous process finishing its
accepted work, and a shared result store. Restarting the only routed coordinator is not a
seamless change.

References: [Cube API](https://docs.ionos.com/cloud/compute-services/cubes/api-how-tos),
[Cloud-init](https://docs.ionos.com/cloud/compute-services/compute-engine/how-tos/boot-cloud-init).
