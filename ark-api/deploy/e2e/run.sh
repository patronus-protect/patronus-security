#!/usr/bin/env bash
# Start ../compose.yaml with this L1-only overlay (entrypoint, two workers, Redis, a coordinator
# in front) and run smoke.py --l1-only, the coordinator's smoke.py, the checks that need Docker,
# and a Redis and a worker outage against it.
# Usage: run.sh IMAGE COORDINATOR_IMAGE   (images in the local Docker daemon, e.g. built with load: true)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DEPLOY=$(dirname "$HERE")
E2E_DIR=$(mktemp -d)
ORCA_BLOCK=$(cd "$DEPLOY/../.." && pwd)/ark-core/tests/fixtures/orca_synthetic.safetensors
export E2E_DIR ORCA_BLOCK ARK_IMAGE=$1 COORDINATOR_IMAGE=$2 REDIS_IMAGE=${REDIS_IMAGE:-redis:7.4-alpine}
# compose.yaml requires these; the overlay publishes only loopback and runs no L3.
export CUBE_IP=127.0.0.1 PATRONUS_WOLF_TRITON_URL=http://l3.invalid PATRONUS_MGLINERX_TRITON_URL=http://l3.invalid
compose=(docker compose -p ark-e2e -f "$DEPLOY/compose.yaml" -f "$HERE/compose.yaml" --profile local-redis)
cleanup() {
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$E2E_DIR"
}
trap cleanup EXIT
fail() { echo "e2e: $*" >&2; "${compose[@]}" ps >&2 || true; exit 1; }

secret() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }
digest() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
key_a=$(secret) key_b=$(secret) key_c=$(secret) cube_token=$(secret) worker_token=$(secret)
printf '%s\n' "$key_a" > "$E2E_DIR/a.key"
printf '%s\n' "$key_b" > "$E2E_DIR/b.key"
printf '%s\n' "$key_c" > "$E2E_DIR/c.key"
printf '%s\n' "$cube_token" > "$E2E_DIR/cube.token"
echo "redis://redis:6379/1" > "$E2E_DIR/redis.url"
cat > "$E2E_DIR/worker.yaml" <<YAML
server: {bind: "0.0.0.0:8080", max_upload_mb: 2}
auth:
  keys:
    - {name: gateway-internal, key_hash: "sha256:$(digest "$worker_token")"}
    # Key A without admin: true, for the /admin/reload check.
    - {name: e2e-non-admin, key_hash: "sha256:$(digest "$key_a")"}
pipeline:
  # dynamic-pii is L3-only: at max_level l1 its request blocks are checked, and mGLiNERx not loaded.
  categories: [pii, dlp, injection, jailbreak, prompt_extraction, tool_poisoning, exfiltration, dynamic-pii]
  max_level: l1
  # The experts a request may choose: A, and K on an injection attack. B is configured but its
  # gate switches it off, so it is not loaded.
  models: {"mglinerx:B": false}
  dynamic_pii:
    labels: [person]
    experts: [A, B]
    conditional_experts: [{experts: [K], when: {pipeline: injection, classes: [attack]}}]
  # An empty model directory: a model the L1-only pipeline wanted would fail the start.
  cache_root: /tmp/no-models
  download: never
  # Orca Sonar Commander with Core's synthetic block: every text routes as \`general\`. Orca runs
  # only for a category whose L1 gates read the text kind: here injection's.
  routing: {enabled: true, block_path: /etc/ark-api/orca.safetensors, block_sha256: "$(sha256sum < "$ORCA_BLOCK" | cut -d' ' -f1)"}
  conditional: [{level: l1, pipeline: injection, when: {text_kind: [general]}}]
YAML
cat > "$E2E_DIR/entrypoint.yaml" <<YAML
server: {bind: "0.0.0.0:8080", max_upload_mb: 1}
auth:
  keys:
    - {name: key-a, key_hash: "sha256:$(digest "$key_a")"}
    - {name: key-b, key_hash: "sha256:$(digest "$key_b")"}
    - {name: coordinator, key_hash: "sha256:$(digest "$cube_token")"}
gateway:
  redis_url: "redis://redis:6379/0"
  worker_token: "$worker_token"
  workers:
    - {name: worker-1, url: "http://worker-1:8080"}
    - {name: worker-2, url: "http://worker-2:8080"}
  # One submission per worker: a queue of jobs keeps each worker busy, so the worker outage
  # below interrupts a running job.
  max_inflight_per_worker: 1
YAML
cat > "$E2E_DIR/coordinator.yaml" <<YAML
server: {bind: "0.0.0.0:8090", max_upload_mb: 1}
auth:
  keys:
    # Key C's ceiling: injection only, at most L1. smoke.py asks for dlp and expects a refusal.
    - {key_hash: "$(digest "$key_c")", allowed_categories: [injection], max_level: l1}
fleet:
  categories: [injection, dlp]
  redis_url_file: /run/ark-coordinator/redis.url
  cube_token_file: /run/ark-coordinator/cube.token
  cubes:
    - {name: entrypoint, url: "http://entrypoint:8080", max_in_flight: 3}
YAML
# The containers run as an unprivileged user; the key files stay private to the runner.
# The coordinator reads the Cube token, a throwaway secret of this run.
chmod 755 "$E2E_DIR" && chmod 644 "$E2E_DIR"/{worker,entrypoint,coordinator}.yaml "$E2E_DIR"/{redis.url,cube.token}

started=$(date +%s)
"${compose[@]}" up -d --wait --wait-timeout 300 || fail "the stack did not become healthy"
echo "e2e: stack healthy after $(($(date +%s) - started)) s"

smoke=(python3 "$DEPLOY/smoke.py" --url http://127.0.0.1:8080 --key-file "$E2E_DIR/a.key"
       --other-key-file "$E2E_DIR/b.key" --routing general)
"${smoke[@]}" --l1-only --max-upload-mb 1 || fail "smoke.py --l1-only failed"
python3 "$DEPLOY/../../ark-coordinator/deploy/smoke.py" --url http://127.0.0.1:8090 \
  --key-file "$E2E_DIR/c.key" --refused-category dlp --routing general || fail "the coordinator's smoke.py failed"

# Workers publish no port, and a client on the entrypoint's public network reaches neither
# their names nor their addresses.
targets=(worker-1 worker-2)
for worker in worker-1 worker-2; do
  id=$("${compose[@]}" ps -q "$worker")
  [ "$(docker inspect -f '{{len .HostConfig.PortBindings}}' "$id")" = 0 ] || fail "$worker publishes a port"
  read -ra ips <<< "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$id")"
  targets+=("${ips[@]}")
done
reached=$(docker run --rm --network ark-e2e_edge "$REDIS_IMAGE" sh -c \
  'for target; do nc -z -w 2 "$target" 8080 2>/dev/null && echo "$target"; done; true' sh "${targets[@]}")
[ -z "$reached" ] || fail "worker port reachable from the public network: $reached"

# Workers are internal: ask from inside worker-1, with key A on stdin, not on a command line.
# shellcheck disable=SC2016 # $(cat) must expand inside the container, not here.
admin=$("${compose[@]}" exec -T worker-1 sh -c 'wget -S -O /dev/null --header "Authorization: Bearer $(cat)" \
  --post-data "" http://127.0.0.1:8080/admin/reload 2>&1 | sed -n "s/^ *HTTP\/[0-9.]* \([0-9]*\).*/\1/p" | tail -n 1' \
  < "$E2E_DIR/a.key" || true)
[ "$admin" = 403 ] || fail "a non-admin key got HTTP ${admin:-none} from /admin/reload, expected 403"

# Events of finished requests: a worker keeps the async ones the entrypoint follows, within
# 64 MiB, and nothing of a sync scan once it answered. Asked from inside worker-1 with the
# worker token on stdin. The stack is idle here, so only the sync scans below could add any.
worker_status() {
  # shellcheck disable=SC2016 # $(cat) must expand inside the container, not here.
  "${compose[@]}" exec -T worker-1 sh -c 'wget -q -O - --header "Authorization: Bearer $(cat)" \
    http://127.0.0.1:8080/internal/status' <<< "$worker_token"
}
finished() { python3 -c 'import json, sys; f = json.load(sys.stdin)["finished_events"]
assert 0 <= f["bytes"] <= 64 * 1024 * 1024, f
print(f["requests"])'; }
before_sync=$(worker_status | finished) || fail "worker-1 reports no bounded finished_events"
# shellcheck disable=SC2016 # $(cat) must expand inside the container, not here.
"${compose[@]}" exec -T worker-1 sh -c 'token=$(cat); for i in 1 2 3 4 5; do
  printf -- "--b\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\nsync scan %s\r\n--b--\r\n" "$i" > /tmp/sync.body
  wget -q -O /dev/null --header "Authorization: Bearer $token" \
    --header "Content-Type: multipart/form-data; boundary=b" --post-file /tmp/sync.body \
    http://127.0.0.1:8080/v1/scan/sync || exit 1
done' <<< "$worker_token" || fail "sync scans on worker-1 failed"
after_sync=$(worker_status | finished) || fail "worker-1 reports no bounded finished_events"
[ "$after_sync" -le "$before_sync" ] || fail "worker-1 kept events of answered sync scans ($before_sync -> $after_sync)"

# Outages. A worker killed under a queue of jobs: its running job fails as review, the rest
# finish on the other. First, while both workers are in the pool. worker-1 runs on a tenth of a
# CPU meanwhile: an L1-only job then stays running for seconds, so the kill lands during one.
worker_1=$("${compose[@]}" ps -q worker-1)
docker update --cpus 0.1 "$worker_1" >/dev/null
"${smoke[@]}" --outage worker --kill-worker "${compose[*]} kill worker-1" || fail "worker outage check failed"
docker update --cpus 0 "$worker_1" >/dev/null
"${compose[@]}" start worker-1 >/dev/null
# Redis: both services turn not ready and refuse scans, and recover without a restart.
starts() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$("${compose[@]}" ps -q entrypoint)" "$("${compose[@]}" ps -q coordinator)"; }
before=$(starts)
"${compose[@]}" stop redis >/dev/null
"${smoke[@]}" --outage redis-down --also-ready-url http://127.0.0.1:8090 || fail "Redis outage check failed"
"${compose[@]}" start redis >/dev/null
"${smoke[@]}" --outage redis-up --also-ready-url http://127.0.0.1:8090 || fail "no recovery after Redis returned"
[ "$(starts)" = "$before" ] || fail "the entrypoint or the coordinator restarted during the Redis outage"

"${compose[@]}" logs --no-color > "$E2E_DIR/compose.log" 2>&1
"${smoke[@]}" --check-log "$E2E_DIR/compose.log" || fail "a container log holds a test text or key"
for secret in "$worker_token" "$cube_token" "$key_c"; do
  ! grep -qF "$secret" "$E2E_DIR/compose.log" || fail "a container log holds the worker token, the Cube token or key C"
done
echo "e2e: all checks passed in $(($(date +%s) - started)) s"
