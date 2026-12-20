#!/usr/bin/env bash
# Start ../compose.yaml with this L1-only overlay (entrypoint, two workers, Redis) and run
# smoke.py --l1-only plus the checks that need Docker against it.
# Usage: run.sh IMAGE   (an ark-api image in the local Docker daemon, e.g. built with load: true)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DEPLOY=$(dirname "$HERE")
E2E_DIR=$(mktemp -d)
export E2E_DIR ARK_IMAGE=$1 REDIS_IMAGE=${REDIS_IMAGE:-redis:7.4-alpine}
# compose.yaml requires these; the overlay publishes only loopback and runs no L3.
export CUBE_IP=127.0.0.1 PATRONUS_WOLF_TRITON_URL=http://l3.invalid PATRONUS_GLINER_TRITON_URL=http://l3.invalid
compose=(docker compose -p ark-e2e -f "$DEPLOY/compose.yaml" -f "$HERE/compose.yaml" --profile local-redis)
cleanup() {
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$E2E_DIR"
}
trap cleanup EXIT
fail() { echo "e2e: $*" >&2; "${compose[@]}" ps >&2 || true; exit 1; }

secret() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }
digest() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
key_a=$(secret) key_b=$(secret) worker_token=$(secret)
printf '%s\n' "$key_a" > "$E2E_DIR/a.key"
printf '%s\n' "$key_b" > "$E2E_DIR/b.key"
cat > "$E2E_DIR/worker.yaml" <<YAML
server: {bind: "0.0.0.0:8080", max_upload_mb: 2}
auth:
  keys:
    - {name: gateway-internal, key_hash: "sha256:$(digest "$worker_token")"}
    # Key A without admin: true, for the /admin/reload check.
    - {name: e2e-non-admin, key_hash: "sha256:$(digest "$key_a")"}
pipeline:
  categories: [pii, dlp, injection, jailbreak, prompt_extraction, tool_poisoning, exfiltration]
  max_level: l1
  # An empty model directory: a model the L1-only pipeline wanted would fail the start.
  cache_root: /tmp/no-models
  download: never
YAML
cat > "$E2E_DIR/entrypoint.yaml" <<YAML
server: {bind: "0.0.0.0:8080", max_upload_mb: 1}
auth:
  keys:
    - {name: key-a, key_hash: "sha256:$(digest "$key_a")"}
    - {name: key-b, key_hash: "sha256:$(digest "$key_b")"}
gateway:
  redis_url: "redis://redis:6379/0"
  worker_token: "$worker_token"
  workers:
    - {name: worker-1, url: "http://worker-1:8080"}
    - {name: worker-2, url: "http://worker-2:8080"}
YAML
# The containers run as an unprivileged user; the key files stay private to the runner.
chmod 755 "$E2E_DIR" && chmod 644 "$E2E_DIR/worker.yaml" "$E2E_DIR/entrypoint.yaml"

started=$(date +%s)
"${compose[@]}" up -d --wait --wait-timeout 300 || fail "the stack did not become healthy"
echo "e2e: stack healthy after $(($(date +%s) - started)) s"

smoke=(python3 "$DEPLOY/smoke.py" --url http://127.0.0.1:8080 --key-file "$E2E_DIR/a.key"
       --other-key-file "$E2E_DIR/b.key")
"${smoke[@]}" --l1-only --max-upload-mb 1 || fail "smoke.py --l1-only failed"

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

"${compose[@]}" logs --no-color > "$E2E_DIR/compose.log" 2>&1
"${smoke[@]}" --check-log "$E2E_DIR/compose.log" || fail "a container log holds a test text or key"
! grep -qF "$worker_token" "$E2E_DIR/compose.log" || fail "a container log holds the worker token"
echo "e2e: all checks passed in $(($(date +%s) - started)) s"
