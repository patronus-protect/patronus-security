# shellcheck shell=bash
# Sourced by the prepare scripts and e2e.sh. TRITON_DEVICE=gpu (the default) builds the
# TensorRT plans on the GPU; TRITON_DEVICE=cpu stages the same pinned ONNX graphs for Triton's
# ONNX Runtime backend on CPUs, for a test server without a GPU.
triton_image="nvcr.io/nvidia/tritonserver@sha256:9185ba5b33d2c85c9204b208957b4bbfc6b2b89066efc9192e0f60c2ab58cec0"
device="${TRITON_DEVICE:-gpu}"
if [[ "${device}" != gpu && "${device}" != cpu ]]; then
  echo "TRITON_DEVICE must be gpu or cpu, not ${device}" >&2
  exit 2
fi

# Copy the model config <config> to <dest>; on CPUs as an ONNX Runtime model on CPU instances.
stage_config() {
  if [[ "${device}" == gpu ]]; then
    cp "$1" "$2"
  else
    sed -e 's/platform: "tensorrt_plan"/platform: "onnxruntime_onnx"/' \
      -e 's/kind: KIND_GPU gpus: \[0\]/kind: KIND_CPU/' "$1" > "$2"
  fi
}

# Stage the ONNX graph <onnx> as version 1 of the model <dir> with the config <config>: on the
# GPU a TensorRT plan built with the remaining trtexec arguments (the shape profile), on CPUs
# the graph itself. Paths are relative to the current directory.
stage_model() {
  local onnx=$1 config=$2 dir=$3
  shift 3
  mkdir -p "${dir}/1"
  if [[ "${device}" == gpu ]]; then
    docker run --rm --gpus all -v "$PWD:/work" \
      --entrypoint /usr/src/tensorrt/bin/trtexec "${triton_image}" \
      --onnx="/work/${onnx}" --saveEngine="/work/${dir}/1/model.plan" "$@" --skipInference
  else
    cp "${onnx}" "${dir}/1/model.onnx"
  fi
  stage_config "${config}" "${dir}/config.pbtxt"
}
