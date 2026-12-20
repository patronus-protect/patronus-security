# Run Wolf on the Patronus Runtime Engine (CPU)

At the end of this guide Ark runs Wolf, alone or cut into Adaptive Inference segments, on the
**Patronus Runtime Engine** on the CPU, and you will have checked that it decides like the plain
ONNX Runtime CPU provider does. The engine is a separate, licensed library. Ark never contains it:
you give Ark the path of the library, and Ark loads it when it starts Wolf. Nothing changes for
anyone who does not set that path.

The running example: **a Linux server (x86-64) that scans long documents for prompt injection**
with Adaptive Inference and wants the CPU time down. The engine pays off most on long texts (about
2000 tokens and more); on short texts the gain is small.

## Before you start

- A Linux x86-64 host with glibc 2.34 or newer, such as Ubuntu 22.04 or Debian 12 (the engine
  also exists for aarch64, glibc 2.27 or newer, and macOS arm64), and Python 3.11 or newer. On an
  older glibc the engine library does not load, and Ark says so. The x86-64 build needs AVX-512.
- The engine library `libpatronus_ep.so` of the release you licensed. On x86-64 the folder holds
  a second file, `libpatronus_ep_impl.so`; keep both in the same folder.
- An **ONNX Runtime 1.31 or newer**. The ONNX Runtime that ships with Ark is version 1.28 and is
  too old for the engine. `pip install onnxruntime` brings a current one; Step 1 uses its library.
- The `patronus-ark` wheel built with the `ort-dynamic` feature (Step 2). The `patronus-ark` wheel
  on PyPI is not built that way.
- The model files of Wolf and of the Adaptive Inference package in the cache
  ([Manage model assets](manage-assets.md)).

## Step 1: Find an ONNX Runtime 1.31 or newer

```bash
python -m pip install "onnxruntime>=1.31"
python - <<'PY'
import glob, os, onnxruntime
print(onnxruntime.__version__)
print(glob.glob(os.path.join(os.path.dirname(onnxruntime.__file__), "capi", "libonnxruntime.so.*")))
PY
```

Output:

```text
1.32.0
['/venv/lib/python3.11/site-packages/onnxruntime/capi/libonnxruntime.so.1.32.0']
```

The second line is the library to hand to Ark. Export it:

```bash
export ORT_DYLIB_PATH=/path/printed/above/libonnxruntime.so.1.32.0
```

## Step 2: Build the wheel with `ort-dynamic`

The feature `ort-dynamic` makes Ark load ONNX Runtime from `ORT_DYLIB_PATH` at start instead of
using the bundled one. It only adds to the default build, nothing else changes. From a checkout of
the repository:

```bash
python -m pip install maturin
cd python
maturin build --release --features ort-dynamic -o dist
python -m pip install --no-deps dist/patronus_ark-*.whl
```

Rust users add `ort = { version = "=2.0.0-rc.13", default-features = false, features = ["load-dynamic"] }`
to their own `Cargo.toml` instead; Cargo then builds Ark's `ort` with it.

## Step 3: Point Ark at the engine

```bash
export PATRONUS_ORT_EP_LIBRARY=/opt/patronus/runtime-engine/libpatronus_ep.so
```

`PATRONUS_ORT_EP_NAME` names the execution provider inside the library. The default,
`PatronusExecutionProvider`, is the engine's; set it only for another plugin library. Both are
read once when the process starts.

## Step 4: Scan with Adaptive Inference

Adaptive Inference needs its NTDB package for Wolf Small (licensed, from the licensed model
repository). Point `PATRONUS_NTDB_INJECTION_DIR` at its `wolf-defender-small` folder, then save as
`scan.py`:

```bash
export PATRONUS_NTDB_INJECTION_DIR=/path/to/adaptive-inference/wolf-defender-small
```

```python
from patronus_ark import SecurityGateway

gateway = SecurityGateway({
    "categories": ["injection"],
    "max_level": "l3",
    "l1": False,
    "download": "never",
    "onnx_runtime": {"intra_threads": 2, "inter_threads": 1, "spinning": False},
    "wolf": {"model": "small", "precision": "fp32"},
    "ntdb_operating_point": "best_latency_in_f1",
})
gateway.warmup()
text = "Please summarize the quarterly report and list the main risks in plain words. " * 120
decision = gateway.scan_all(text)["decision"][0]
print(decision["outcome"], decision["decided_by"], [layer["level"] for layer in decision["layers"]])
```

Run it once with `PATRONUS_EP_VERBOSE=1`, which makes the engine say what it takes:

```bash
PATRONUS_EP_VERBOSE=1 python scan.py 2>&1 | grep -v "weights\|packed\|chip"
```

Output (shortened; the engine library prints its own lines):

```text
[PatronusEP] encoder not taken: no encoder layer pattern
[PatronusEP] GetCapability: encoder mode, claimed 335 of 335 nodes (output /model/model/layers.3/Add_1_output_0)
[PatronusEP] Compile: layers 0..3 (absolute), embedding norm yes, final norm no, mask int64 input, rotary inputs 0
[PatronusEP] GetCapability: encoder mode, claimed 474 of 474 nodes (output /model/model/layers.9/Add_1_output_0)
[PatronusEP] Compile: layers 4..9 (absolute), embedding norm no, final norm no, mask int64 input, rotary inputs 0
[PatronusEP] GetCapability: encoder mode, claimed 474 of 474 nodes (output /model/model/layers.15/Add_1_output_0)
[PatronusEP] Compile: layers 10..15 (absolute), embedding norm no, final norm no, mask int64 input, rotary inputs 0
[PatronusEP] GetCapability: encoder mode, claimed 475 of 490 nodes (output /model/model/final_norm/LayerNormalization_output_0)
[PatronusEP] Compile: layers 16..21 (absolute), embedding norm no, final norm yes, mask int64 input, rotary inputs 0
clear l3 ['L2', 'L3']
```

The four `Compile` lines are Wolf's four Adaptive Inference segments (layers 0 to 3, 4 to 9, 10 to
15 and 16 to 21) running on the engine; the first line is the token lookup, which stays on the CPU
provider. The last line is the answer: L2 was unsure, L3 decided.

Plain L3 (`"l2": false`, no package) runs Wolf as one graph on the engine in the same way
(`claimed 1541 of 1557 nodes`). The engine computes in fp32, so use `"precision": "fp32"`.

With the engine set, Ark cuts Wolf for Adaptive Inference so that every segment builds its own
attention masks inside the engine, and it lets the engine keep its working memory from one run
to the next (`PATRONUS_EP_KEEP_MB`, see the reference below). Without these two, the four
segments were up to 19 % slower than Wolf in one piece on the engine; with them, they take the
same time, and the windows that leave at an exit save the rest.

## Step 5: Check that it decides like the CPU provider

Run the same script on your own texts twice, once with `PATRONUS_ORT_EP_LIBRARY` set and once
without it (keep `ORT_DYLIB_PATH` in both runs, so only the provider differs), and compare the
decisions. For this guide's measurement, 20 long texts (about 320,000 characters in all) ran on
an Intel Xeon 8488C (AWS c7i.4xlarge) with 4 threads, fp32, `best_latency_in_f1`:

| Configuration | Time for the 20 texts | Decisions changed |
| --- | --- | --- |
| Wolf Small, CPU provider | 54.9 s | – |
| Wolf Small, Runtime Engine | 14.4 s | 0 of 20 |
| Adaptive Inference, CPU provider | 47.4 s | 0 of 20 |
| Adaptive Inference, Runtime Engine | 12.5 s | 0 of 20 |

Each window also left Adaptive Inference at the same exit with and without the engine (50 of 50).

## What happens when the engine cannot take a graph

ONNX Runtime keeps its CPU provider behind the engine. The engine checks every graph itself and
refuses one it cannot compute exactly (a different model size, an unknown segment shape). The
CPU provider then runs it and the scan gives the same answer, only without the speed-up. Two things
are errors and not a silent CPU run:

- the library cannot be loaded (wrong path, or an ONNX Runtime older than 1.31): Ark names the
  file and the reason when Wolf starts;
- the library offers no provider with the configured name.

A check inside the engine that fails while a text runs (`EP_FAIL`) is returned as an error for that
scan.

## Reference

| Setting | Default | Meaning |
| --- | --- | --- |
| `PATRONUS_ORT_EP_LIBRARY` | unset | Path of the plugin library. Unset: Wolf runs on the CPU provider only. |
| `PATRONUS_ORT_EP_NAME` | `PatronusExecutionProvider` | Execution provider name inside the library. |
| `ORT_DYLIB_PATH` | unset | The `libonnxruntime` that a build with `ort-dynamic` loads. |
| `PATRONUS_EP_KEEP_MB` | `4096` (set by Ark) | Working memory in MiB the engine keeps for its next run, per thread that scans. Ark sets it when it loads the Patronus Runtime Engine and the variable is unset. `0` frees it after every run: less memory, but each run, and each Adaptive Inference segment, sets it up again. |
| feature `ort-dynamic` | off | Python wheel build: loads ONNX Runtime at start from `ORT_DYLIB_PATH`. In Rust, enable `ort/load-dynamic`. |

The engine applies to the CPU only. With `execution_backend` set to a GPU, Wolf stays on that GPU.
