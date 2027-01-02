#!/usr/bin/env bash
# Packs the plugin, installs it from a marketplace folder into a fresh Claude Code folder, starts the fake
# model and runs e2e.test.mjs. Needs Claude Code on PATH (npm i -g @anthropic-ai/claude-code).
set -euo pipefail
export E2E_PORT=${E2E_PORT:-9099}
HERE=$(cd "$(dirname "$0")" && pwd)
export CLAUDE_CONFIG_DIR=$(mktemp -d) WORKSPACE=$(mktemp -d)
export ANTHROPIC_BASE_URL=http://127.0.0.1:$E2E_PORT ANTHROPIC_API_KEY=e2e DISABLE_AUTOUPDATER=1
trap 'jobs -p | xargs -r kill' EXIT
cd "$HERE/.."
MARKET=$(mktemp -d)
mkdir "$MARKET/.claude-plugin"
echo '{ "name": "e2e", "owner": { "name": "e2e" }, "plugins": [{ "name": "patronus", "source": "./package" }] }' > "$MARKET/.claude-plugin/marketplace.json"
tar -xzf "$(npm pack -q --pack-destination "$MARKET" | tail -n 1 | sed "s|^|$MARKET/|")" -C "$MARKET"
# As Claude Code does for a plugin from npm; one from a folder runs where it is.
(cd "$MARKET/package" && npm ci --omit=dev --no-audit --no-fund)
claude plugin validate "$MARKET/package"
claude plugin marketplace add "$MARKET"
claude plugin install patronus@e2e
node "$HERE/../../common/e2e/fake-openai.mjs" "$E2E_PORT" &
node --test --test-concurrency=1 "$@" "$HERE/e2e.test.mjs"
