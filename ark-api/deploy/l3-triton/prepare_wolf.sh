#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
revision=e3749b44a0f85268347cdfb6818f4ef39e8ff203
model="wolf_defender_small_${revision}_fp32_2048"
base="https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small/resolve/${revision}"
triton_image="nvcr.io/nvidia/tritonserver@sha256:9185ba5b33d2c85c9204b208957b4bbfc6b2b89066efc9192e0f60c2ab58cec0"
mkdir -p source-wolf "wolf-models/${model}/1"
if [[ ! -f source-wolf/model.onnx ]]; then
  curl -fLsS --retry 2 "${base}/onnx/onnx_fp32/model.onnx" -o source-wolf/model.onnx
fi
if [[ ! -f source-wolf/tokenizer.json ]]; then
  curl -fLsS --retry 2 "${base}/tokenizer.json" -o source-wolf/tokenizer.json
fi
printf '%s  %s\n' \
  'ab3fa3c0b08c3d99fdd25c6b3a2e6e8655a5ce09d1b0f4a75ea891fd50b70ccb' source-wolf/model.onnx \
  '609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f' source-wolf/tokenizer.json \
  | sha256sum -c -
docker run --rm --gpus all -v "$PWD:/work" \
  --entrypoint /usr/src/tensorrt/bin/trtexec "${triton_image}" \
  --onnx=/work/source-wolf/model.onnx \
  --saveEngine="/work/wolf-models/${model}/1/model.plan" \
  --minShapes=input_ids:1x1,attention_mask:1x1 \
  --optShapes=input_ids:8x512,attention_mask:8x512 \
  --maxShapes=input_ids:16x2048,attention_mask:16x2048 --skipInference
cp wolf-config.pbtxt "wolf-models/${model}/config.pbtxt"
sha256sum source-wolf/model.onnx "wolf-models/${model}/1/model.plan" > wolf-artifact-sha256.txt
