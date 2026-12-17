# Adaptive Inference: how it runs, what it costs, how to measure it

State 2026-12-17. One place for what every session needs to know about Adaptive Inference
(the NTDB layered-exit engine on Wolf Defender). Update it when the engine or the numbers
change. The picture of the layers is in
[detection-layers.md](../architecture/detection-layers.md#3-arks-new-path-in-detail-ntdb-engine).

## 1. How a text runs

1. **Windows.** Wolf cuts the text into windows of up to 2048 tokens with an overlap of 64.
   Adaptive Inference works per window: every window decides on its own where it exits.
2. **Exit 0 (L2, CPU).**
   - It reads the mean of the raw token embeddings of each window.
   - A window that exit 0 settles never reaches L3. The text goes to L3 only if a window
     goes on.
3. **Segments (L3).** Ark cuts the Wolf ONNX graph at the exit layers 4, 10 and 16, so it runs
   as segments 0–4, 4–10, 10–16 and 16–22. Cutting costs nothing measurable: segments that never
   exit are as fast as Wolf alone (CPU 24.4 vs 25.0 s; on CUDA fp32 +4 %, which is the scoring at
   the exits).
4. **Exits 4/10/16.**
   - After each segment, the heads (plain MLPs) and the promoter score every window that is
     still running.
   - A window exits when its promoter score is below the threshold of the operating point.
   - The others run on.
5. **Document.** The window results are pooled with smoothmax, as with Wolf alone.

### Speculative Inference

The heads take time, so the next segment can already run while they score:

- **Host (CPU):** speculative, **per window**.
  - Each window runs on its own. While its heads score it, its next segment already runs.
  - If the window exits, that run stops at once.
  - Before PR #711 the windows of a text ran as one batch, and the speculative run stopped
    only when *every* window had exited. On long texts with partial exits that saved nothing:
    Adaptive Inference was 11 % slower than without exits.
- **Device (CUDA, TensorRT, ROCm, DirectML, CoreML):** not speculative. The heads decide
  first, and the next segment runs only on the windows that stay. On a GPU, speculation
  measured no gain.

### Threads (CPU)

- Every ONNX session follows `onnx_runtime`: Wolf alone and, since PR #711, the segments too.
  The default is 1 thread per request, so several requests run in parallel.
- Before #711 the segments ran on every core and Wolf alone on 1 thread. Any CPU comparison
  of the two from before 2026-12-17 is therefore not valid.
- To give one request more cores, raise `onnx_runtime.intra_threads`.

### Backends and precision

| Backend | What runs where |
|---|---|
| `cpu` | Segments on the CPU, speculative per window |
| `cuda` | Segments on CUDA with TF32 (PR #709). Pooling and compaction on the GPU; heads, probe and promoter on the CPU |
| `tensorrt` | One TensorRT engine per segment, with a shape profile and an engine cache in `.tensorrt-cache` (PR #710). The first load builds the engines in 15–40 s; a restart takes about 1 s. What TensorRT rejects runs on CUDA |
| Triton | Wolf and exits 4/10/16 on the Triton server; exit 0 stays on the CPU worker |

- **`wolf.precision: fp16`** is only for GPUs. On the CPU fp16 is several times slower than
  fp32.
- **`auto`** resolves to the CPU builds (`int8_int4_x86` on x86). A bundle without those falls
  back to fp32 before fp16 (#711).
- **Known export bug.** The published Wolf fp16 export sums its mean pooling over 2048 tokens
  in fp16. The sum overflows and full windows give NaN, on CUDA and TensorRT alike. Ark then
  falls back to the L2 answer without saying so.
  - The fix in the export is to divide by the token count *before* the sum.
  - A cast to fp32 is not enough: TensorRT fp16 removes the casts again.
  - Until the fixed export ships, fp16 is not usable for long texts.

## 2. What it saves, and where the numbers come from

How much Adaptive Inference saves depends on the data: early exits are common on some
sources and rare on others.

| Measurement | Data | Saving vs Wolf alone |
|---|---|---|
| README (1.44× L4, 1.38× CPU), engine harness 2026-12-12 | 2,968 documents: 90 % benchmark texts, 87 % under 512 tokens, mostly one window | 31 % (GPU), 27 % (CPU) |
| Same harness, validation texts of 2,048 tokens or more | 23 documents | 11 % (GPU) |
| Ark product path, CUDA fp32 | 60 long validation texts (7k–50k characters) | 7.5–10 % |
| Ark product path, CPU, 8 vCPU, equal threads (after #711) | 8 long validation texts | 11–12 % |

- **Why the data matters.**
  - On the long benchmark texts, 49 % of the windows exit at layer 4.
  - On the long validation texts, only 2–5 % exit at layer 4, about 50 % at 16, and 45 % run
    to the end.
  - The exit decisions are the same in the harness and in Ark.
- **The README numbers hold for their mix.** For long real texts, expect about 10 %. The
  README should give the numbers by text length.

## 3. Where the time goes on a GPU

20 long texts, NVIDIA L4, `best_latency_in_f1`, sums over the 20 texts:

| | CUDA fp32 | TensorRT fp16 |
|---|---|---|
| Wolf alone, L3 | 2,979 ms | 386 ms |
| Adaptive, L3 (segments + exits) | 2,612 ms | 391 ms |
| of which: pooling on the GPU (0.1 ms per call) + heads/probe/promoter on the CPU (0.25 ms per call) | 72 ms | 75 ms |
| Adaptive, L2 (exit 0 on the CPU) | 67 ms | 125 ms |
| Whole request: Wolf alone / Adaptive | 3,060 / 2,774 ms | 459 / 600 ms |

- **The cost of an exit is constant.** It does not shrink when Wolf gets faster. On CUDA fp32
  the exits and L2 together are about 5 % of Wolf. On TensorRT fp16, which is 7× faster, they
  are over 50 %, and Adaptive becomes slower than Wolf alone.
- **The largest part is L2 (exit 0 on the CPU).**
- **Open work:**
  - make exit 0 cheaper, or run it on the device when the text goes to L3 anyway;
  - one fused exit graph on the device (pooling, heads, probe, promoter), so that only the
    decisions go to the host.

## 4. Measuring it fairly

- **Same model on both sides.** Adaptive with Wolf Small against Wolf Small alone, never
  against Wolf Edge.
- **Same `onnx_runtime` threads and the same precision on both sides.** Set the precision
  explicitly; do not rely on `auto`.
- **Report by text length,** and name the data source. Short benchmark texts and long
  validation texts give very different savings.
- **Isolate the engine.** A package that never exits shows the cost of the segments without
  any saving.
- **Exit layers.** They are in L3 `details.layered_exit_chunks` (Python, Rust).
  - ark-api does not pass them through yet. `decided_by: l3` is correct for a window that
    exits at 4, 10 or 16, because those exits are part of L3.
  - `decided_by: l2` means exit 0 settled the whole text.

## 5. Open items

- ark-api: pass `layered_exit_chunks` through.
- Exit 0 cost (section 3) and the fused exit graph on the device.
- A NaN Wolf logit should be an error or a visible degradation, not a silent L2 answer.
- Wolf fp16 export: divide before the sum (section 1).
- README: savings by text length.
