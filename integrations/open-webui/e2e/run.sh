#!/usr/bin/env bash
# Start Open WebUI with the Patronus filters and a fake model, then run the end-to-end tests.
# Usage: run.sh WHEEL_DIR [IMAGE]
#   PATRONUS_TEST_MODELS set to anything: with Wolf Defender Edge, Tiger Guard and mGLiNERx, which are downloaded.
#   WHEEL_DIR holds a Linux patronus-ark-core wheel; IMAGE defaults to the oldest supported version.
set -euo pipefail
WHEELS=$(cd "$1" && pwd)
IMAGE=${2:-ghcr.io/open-webui/open-webui:v0.14.0}
HERE=$(cd "$(dirname "$0")" && pwd)
NAME=patronus-owui-e2e

python3 "$HERE/fake_openai.py" 9099 &
FAKE_PID=$!
cleanup() {
  kill "$FAKE_PID" 2>/dev/null || true
  docker logs "$NAME" > "${E2E_LOG:-/dev/null}" 2>&1 || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "$NAME" -p 3000:8080 --add-host host.docker.internal:host-gateway \
  -e OPENAI_API_BASE_URL=http://host.docker.internal:9099/v1 -e OPENAI_API_KEY=e2e \
  -e ENABLE_OLLAMA_API=False -e BYPASS_EMBEDDING_AND_RETRIEVAL=True \
  -e OFFLINE_MODE="$([ -n "${PATRONUS_TEST_MODELS:-}" ] && echo false || echo true)" \
  -e ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS=False -e WEBUI_SECRET_KEY=e2e \
  -v "$WHEELS:/wheels:ro" "$IMAGE" >/dev/null
# The filters import patronus_ark_core when Open WebUI loads them; install the wheel under test
# instead of the PyPI release their front matter names.
docker exec "$NAME" sh -c 'pip install -q --no-index --find-links /wheels patronus-ark-core'

OWUI_URL=http://localhost:3000 FAKE_URL=http://localhost:9099 \
  python3 -m pytest "$HERE" -q -p no:cacheprovider
