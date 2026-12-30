#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Stage mGLiNERx's graphs from its pinned revision: the shared graph and the BIO and fusion
# graph of every expert, one Triton model each (mglinerx_<revision>_<graph>).
set -euo pipefail
cd "$(dirname "$0")"
source common.sh
revision=af3188e387b8eb69c2414e1a16256224b73ae1d6
base="https://huggingface.co/patronus-studio/mGLiNERx/resolve/${revision}"
# <model graph> <file> <sha256>
graphs=(
  "shared onnx/fp16/model.onnx e1f97bc875235cdfe71b7bc26696448cd6b9455bb2a8662c492ad21580b93a98"
  "bio_A onnx/fp16/A.onnx 4f94cf17b84f68ddc1a12681568e011e5dede7e073df54e3ef7c4361dc2c9080"
  "bio_B onnx/fp16/B.onnx 1ae412a4c746b2ddcc33d06243de7a643be3930aa3c551f2f9d08caa86adb3be"
  "bio_C onnx/fp16/C.onnx 38680b4026afcb0a2e8671645efa8b7a73844098db6a8313c30b421caa3eaea8"
  "bio_D onnx/fp16/D.onnx 797a3314985f3ff010fe089629f413ac1edcc91127eaf68db3f40220ed2193a5"
  "bio_E onnx/fp16/E.onnx c01fc97cee9dd9202e57f0ca7160d25dd693e50925a8ca781e53e66716f0eca4"
  "bio_F onnx/fp16/F.onnx a11bd27dd8aab31691ba899e91529d9730545477db85b2d8d363dfff440595fc"
  "bio_G onnx/fp16/G.onnx f6c2871784b6a50c5237036674c3f4467a0205ed6463369d9283fb937d6e1213"
  "bio_H onnx/fp16/H.onnx 7c07144a3126512fa9ccbbbe57b6aa997ba96b4af1ea3f5fbade5e7351e52d55"
  "bio_I onnx/fp16/I.onnx d6486b37295e2b8242033aa1ac5ed747cb7e1f248e97460229e4f1facb038eb9"
  "bio_K onnx/fp16/K.onnx 09c9fea54e0f8b47fd0fa210135ef4c14cb321f537da6e23b4d327382ecb17ba"
  "fusion_A onnx/fusion/A.onnx cb4c89eff013a10de3274a9aa0eae0636e80767d9e3665f522165beedb22d193"
  "fusion_B onnx/fusion/B.onnx f969c97fb0b8959742225f6e7c989803d24da73466cb0a0f6b65c3fe81a6101c"
  "fusion_C onnx/fusion/C.onnx 98e01a5028fc7b84ea9bf41b2e8130a51cd0ed7f430420fb2bb65f3287530d91"
  "fusion_D onnx/fusion/D.onnx 4b09fbff01da203617d2ad6c7b43ef70f88a06fcff0e0a63d82f4b14d00f5496"
  "fusion_E onnx/fusion/E.onnx 93f24805534a8ccda256916f1ec8f572d18427436f5a081e065fe8c005498f6f"
  "fusion_F onnx/fusion/F.onnx 4265264a8e3e8160b0730f7ba82c8d55f62a05fa9ca2dad6c9d4b7d9c528229b"
  "fusion_G onnx/fusion/G.onnx 2491248a4dfd2d04af549d02a0e292048eda12424eefa2f1d08eba5dd7437259"
  "fusion_H onnx/fusion/H.onnx d5bf1174d8c3df6c27fbf0c458c379ac4c05c64098dd1b2d3c99497fd547c2d7"
  "fusion_I onnx/fusion/I.onnx f975d22b040c379864096a12108005aa40a7801d99d6fabe1c180e8a66bf65c6"
  "fusion_K onnx/fusion/K.onnx 801130894591eaee1b00bc9013f474ce5ddf5520a9ffaf48ca5c1b34abe31f99"
)
for entry in "${graphs[@]}"; do
  read -r graph file sha256 <<< "${entry}"
  source_file="source-mglinerx/${file}"
  model="mglinerx-models/mglinerx_${revision}_${graph}"
  mkdir -p "$(dirname "${source_file}")" "${model}/1"
  if [[ ! -f "${source_file}" ]]; then
    curl -fLsS --retry 2 "${base}/${file}" -o "${source_file}"
  fi
  printf '%s  %s\n' "${sha256}" "${source_file}" | sha256sum -c -
  cp "${source_file}" "${model}/1/model.onnx"
  config=mglinerx-config.pbtxt
  if [[ "${graph}" == fusion_* ]]; then
    config=mglinerx-fusion-config.pbtxt
  fi
  stage_config "${config}" "${model}/config.pbtxt"
done
