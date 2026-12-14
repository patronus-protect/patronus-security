#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
cd "$(dirname "$0")"
source common.sh
revision=e3749b44a0f85268347cdfb6818f4ef39e8ff203
model="wolf_defender_small_${revision}_fp32_2048"
base="https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small/resolve/${revision}"
mkdir -p source-wolf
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
stage_model source-wolf/model.onnx wolf-config.pbtxt "wolf-models/${model}" \
  --minShapes=input_ids:1x1,attention_mask:1x1 \
  --optShapes=input_ids:8x512,attention_mask:8x512 \
  --maxShapes=input_ids:16x2048,attention_mask:16x2048
sha256sum source-wolf/model.onnx "wolf-models/${model}"/1/model.* > wolf-artifact-sha256.txt
