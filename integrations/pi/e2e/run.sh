#!/usr/bin/env bash
# Packs the three packages, installs them with `pi install` into a fresh Pi folder, starts the fake
# model and runs e2e.test.mjs. Needs Pi on PATH (npm i -g @earendil-works/pi-coding-agent).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export PI_CODING_AGENT_DIR=$(mktemp -d)
cd "$HERE/.."
npm run -s bundle --workspaces  # npm pack skips prepack under --ignore-scripts
for package in privacy security moderation; do
  tarball=$(cd "$package" && npm pack -q --pack-destination "$PI_CODING_AGENT_DIR" | tail -n 1)  # npm may print the prepack script first
  pi install "npm:@patronus-protect/pi-$package@file:$PI_CODING_AGENT_DIR/$tarball"
done
cat > "$PI_CODING_AGENT_DIR/models.json" <<JSON
{"providers": {"fake": {"baseUrl": "http://127.0.0.1:9099/v1", "api": "openai-completions", "apiKey": "e2e",
  "models": [{"id": "fake", "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0}}]}}}
JSON
node "$HERE/../../common/e2e/fake-openai.mjs" 9099 &
trap 'kill $!' EXIT
sleep 1
node --test "$HERE/e2e.test.mjs"
