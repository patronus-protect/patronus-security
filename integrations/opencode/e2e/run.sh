#!/usr/bin/env bash
# Packs the packages, installs them into a fresh folder, starts the fake model and runs e2e.test.mjs with
# OpenCode 1 and 2. Needs both: npm i --prefix DIR opencode-ai@1 and @opencode/cli@2 into two folders, then
# OPENCODE_1=DIR/node_modules/.bin/opencode OPENCODE_2=... e2e/run.sh
set -euo pipefail
export E2E_PORT=${E2E_PORT:-9099}
HERE=$(cd "$(dirname "$0")" && pwd)
export PLUGINS=$(mktemp -d)
cd "$HERE/.."
npm run -s bundle --workspaces  # npm pack skips prepack under --ignore-scripts
for package in */package.json; do
  case $package in node_modules/*) continue ;; esac
  (cd "$(dirname "$package")" && npm pack -q --pack-destination "$PLUGINS" > /dev/null)
done
(cd "$PLUGINS" && npm init -y > /dev/null && npm install --no-audit --no-fund ./*.tgz > /dev/null)
node "$HERE/../../common/e2e/fake-openai.mjs" "$E2E_PORT" &
trap 'kill $!' EXIT
sleep 1
node --test "$@" "$HERE/e2e.test.mjs"
