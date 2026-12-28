#!/usr/bin/env bash
# End-to-end tests of Ark against a real Triton server, on demand (CI never runs them):
# prepares the model repository as the README describes, starts the pinned Triton image on
# loopback, runs rust/tests/triton_e2e.rs, a dynamic PII request through an ark-api worker whose
# mGLiNERx runs on it (smoke.py --dynamic-pii-l3) and verify_wolf.py, and stops Triton.
# Usage: e2e.sh <layered-exit-package-dir> [results-dir]
# TRITON_DEVICE=gpu|cpu picks the device; unset, a visible NVIDIA GPU is used.
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "${here}/../../.." && pwd)"
package="$(cd "${1:?usage: e2e.sh <layered-exit-package-dir> [results-dir]}" && pwd)"
results="${2:-${here}/e2e-results}"
mkdir -p "${results}"
results="$(cd "${results}" && pwd)"
if [[ -z "${TRITON_DEVICE:-}" ]]; then
  TRITON_DEVICE=cpu
  if command -v nvidia-smi > /dev/null && nvidia-smi -L > /dev/null 2>&1; then
    TRITON_DEVICE=gpu
  fi
fi
export TRITON_DEVICE
# shellcheck source=common.sh
source "${here}/common.sh"
port="${TRITON_E2E_PORT:-8090}"
container=ark-triton-e2e
export ARK_TRITON_E2E_URL="http://127.0.0.1:${port}"
export ARK_TRITON_E2E_PACKAGE="${package}" ARK_TRITON_E2E_DEVICE="${device}"
cargo_test=(cargo test --release --locked -p patronus-ark --test triton_e2e)
echo "== Triton end-to-end tests on ${device}, results in ${results}"

# 1. Build the tests and the engine's export tool.
cd "${repo}"
cargo build --release --locked -p patronus-ark --example layered_triton_export
cargo build --release --locked -p ark-api --bin ark-api
"${cargo_test[@]}" --no-run

# 2. Wolf (fp32), mGLiNERx and Lion in Ark's model cache, downloaded when missing.
wolf_bundle="$("${cargo_test[@]}" -- --exact models_are_prepared --nocapture \
  | sed -n 's/^wolf bundle: //p')"
test -d "${wolf_bundle}"

# 3. The model repository: Lion, Wolf alone, mGLiNERx's graphs and the package's engine.
bash "${here}/prepare.sh"
bash "${here}/prepare_wolf.sh"
bash "${here}/prepare_mglinerx.sh"
rm -rf "${here}/layered-models"
cargo run --release --locked -p patronus-ark --example layered_triton_export -- \
  "${wolf_bundle}" fp32 "${package}" "${here}/layered-models" "${device}"

# 4. Triton on loopback, with the repository API so the tests can unload and load models.
gpus=()
if [[ "${device}" == gpu ]]; then
  gpus=(--gpus all)
fi
docker rm -f "${container}" > /dev/null 2>&1 || true
stop() {
  docker logs "${container}" > "${results}/triton.log" 2>&1 || true
  docker rm -f "${container}" > /dev/null 2>&1 || true
}
trap stop EXIT
docker run -d --name "${container}" "${gpus[@]}" --network host --shm-size 1g \
  -v "${here}/models:/repository/lion:ro" \
  -v "${here}/wolf-models:/repository/wolf:ro" \
  -v "${here}/mglinerx-models:/repository/mglinerx:ro" \
  -v "${here}/layered-models:/repository/engine:ro" \
  "${triton_image}" tritonserver \
  --model-repository=/repository/lion --model-repository=/repository/wolf \
  --model-repository=/repository/mglinerx --model-repository=/repository/engine \
  --http-address=127.0.0.1 --http-port="${port}" --allow-grpc=false \
  --metrics-address=127.0.0.1 --metrics-port="$((port + 2))" \
  --exit-on-error=true --strict-readiness=true \
  --model-control-mode=explicit --load-model='*' > /dev/null
for _ in $(seq 600); do
  if curl -fsS "${ARK_TRITON_E2E_URL}/v2/health/ready" > /dev/null 2>&1; then
    break
  fi
  if [[ "$(docker inspect -f '{{.State.Running}}' "${container}")" != true ]]; then
    echo "Triton stopped; see ${results}/triton.log" >&2
    exit 1
  fi
  sleep 2
done
curl -fsS "${ARK_TRITON_E2E_URL}/v2/health/ready"
curl -fsS -X POST "${ARK_TRITON_E2E_URL}/v2/repository/index" > "${results}/models.json"
echo "Triton ready: $(cat "${results}/models.json")"

# 5. The tests: each prints one JSON line with what it measured.
"${cargo_test[@]}" -- --test-threads=1 --nocapture 2>&1 | tee "${results}/tests.log"
grep -o '{"test".*' "${results}/tests.log" > "${results}/results.jsonl"

# 6. An ark-api worker with dynamic PII on L3, its mGLiNERx graphs on Triton: the labels and
# their routing come back, and a key with mglinerx:A: false keeps expert A off.
worker_dir="$(mktemp -d)"
secret() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }
digest() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
full_key=$(secret) gated_key=$(secret)
printf '%s\n' "${full_key}" > "${worker_dir}/full.key"
printf '%s\n' "${gated_key}" > "${worker_dir}/gated.key"
worker_port=$((port + 100))
cat > "${worker_dir}/worker.yaml" <<YAML
server: {bind: "127.0.0.1:${worker_port}", max_upload_mb: 1}
auth:
  keys:
    - {name: full, key_hash: "sha256:$(digest "${full_key}")"}
    - {name: gated, key_hash: "sha256:$(digest "${gated_key}")", gates: {models: {"mglinerx:A": false}}}
pipeline:
  categories: [dynamic-pii]
  max_level: l3
  dynamic_pii: {labels: [person, organization, city], experts: [A]}
  download: missing
YAML
PATRONUS_MGLINERX_TRITON_URL="${ARK_TRITON_E2E_URL}" target/release/ark-api \
  --config "${worker_dir}/worker.yaml" > "${results}/worker.log" 2>&1 &
worker=$!
for _ in $(seq 300); do
  curl -fsS "http://127.0.0.1:${worker_port}/readyz" > /dev/null 2>&1 && break
  kill -0 "${worker}" 2> /dev/null || { echo "ark-api stopped; see ${results}/worker.log" >&2; exit 1; }
  sleep 2
done
python3 ark-api/deploy/smoke.py --url "http://127.0.0.1:${worker_port}" \
  --key-file "${worker_dir}/full.key" --dynamic-pii-l3 "${worker_dir}/gated.key" \
  | tee "${results}/dynamic_pii.json"
kill "${worker}"
rm -rf "${worker_dir}"

# 7. Wolf alone against its fp32 ONNX export, as before a plan goes live.
python3 -m venv "${here}/.venv"
"${here}/.venv/bin/pip" install -q numpy==2.5.5 tokenizers==0.23.3 onnxruntime==1.32.0
TRITON_VERIFY_URL="${ARK_TRITON_E2E_URL}" LION_VERIFY_URL="${ARK_TRITON_E2E_URL}" \
  VERIFY_TIMEOUT_S=60 "${here}/.venv/bin/python" "${here}/verify_wolf.py" \
  | tee "${results}/verify_wolf.jsonl"
echo "== passed"
