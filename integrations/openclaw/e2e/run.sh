#!/usr/bin/env bash
# Packs the packages, installs them with `openclaw plugins install` into a fresh OpenClaw folder, starts a
# gateway and the fake model, and runs e2e.test.mjs. Needs OpenClaw on PATH (npm i -g openclaw).
set -euo pipefail
export E2E_PORT=${E2E_PORT:-9099}
HERE=$(cd "$(dirname "$0")" && pwd)
export OPENCLAW_STATE_DIR=$(mktemp -d) WORKSPACE=$(mktemp -d)
trap 'jobs -p | xargs -r kill' EXIT
cat > "$OPENCLAW_STATE_DIR/openclaw.json" <<JSON
{ "gateway": { "mode": "local", "port": $((E2E_PORT + 1000)), "bind": "loopback", "auth": { "mode": "token", "token": "e2e" } },
  "agents": { "defaults": { "workspace": "$WORKSPACE", "model": { "primary": "fake/fake" } } },
  "models": { "providers": { "fake": { "baseUrl": "http://127.0.0.1:$E2E_PORT/v1", "apiKey": "e2e", "api": "openai-completions",
    "models": [{ "id": "fake", "name": "fake", "contextWindow": 200000, "maxTokens": 1000 }] } } } }
JSON
cd "$HERE/.."
for package in */openclaw.plugin.json; do
  package=$(dirname "$package")
  tarball=$(cd "$package" && npm pack -q --pack-destination "$OPENCLAW_STATE_DIR" | tail -n 1)
  openclaw plugins install "$OPENCLAW_STATE_DIR/$tarball" --force --accept-capabilities
  openclaw config set "plugins.entries.patronus-$package.hooks" '{ "allowConversationAccess": true, "allowModelRequest": true }' --json
done
node "$HERE/../../common/e2e/fake-openai.mjs" "$E2E_PORT" &
openclaw gateway run > "$OPENCLAW_STATE_DIR/gateway.log" 2>&1 &
for _ in $(seq 60); do curl -sf -m 1 "127.0.0.1:$((E2E_PORT + 1000))/healthz" > /dev/null && break; sleep 0.5; done
node --test "$@" "$HERE/e2e.test.mjs"
