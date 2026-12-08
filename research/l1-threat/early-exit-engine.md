# AM12 — GPL early-exit encoder engine (CPU)

Crate `ark-early-exit/` (workspace member, GPL-3.0-only, written from scratch in this repo; no code or file of
`patronus-runtime`). It loads `config.json` + `model.safetensors` of a ModernBERT / mmBERT checkpoint (F32; an fp32
ONNX export converts first, see below), runs
the encoder layer by layer in `f32` and, after every layer that carries an exit head, scores the pooled state and
stops the text when the head is confident. Input is token ids incl. the specials; tokenization stays with the
caller (the scripts use the checkpoint's `tokenizer.json`).

**ONNX weights.** `onnx_to_safetensors` (example: `early_exit convert-onnx CONFIG MODEL.onnx OUT`) reads the F32
initializers of a ModernBERT ONNX export (inline or external data) with a minimal protobuf reader: named
initializers keep their name behind `model.`, the anonymous transposed `MatMul` weights map in graph order to
`Wqkv`, `attn.Wo`, `mlp.Wi`, `mlp.Wo` per layer and `head.dense`, each shape checked against the config. The
converted Wolf small fp32 ONNX is bit-identical to its `model.safetensors` (max abs diff 0.0 over all tensors);
parity from the converted ONNX weights: Wolf small 9.1e-5, Wolf Edge 1.6e-5 (same as below).

## Layout

`Config` takes `global_attn_every_n_layers`, `local_attention` and the rope thetas from `config.json` (old keys
`global_rope_theta` / `local_rope_theta` and the new `rope_parameters`) and rejects a `layer_types` list that
contradicts the interval. Global attention sits at 0-based layers 0, 3, 6, …; the other layers attend to keys at
distance ≤ `local_attention / 2` (64). Checked against the shipped configs (`ark-early-exit/tests/fixtures/`):

| model | layers | global (0-based) | default exits (1-based) |
|---|---|---|---|
| Wolf Defender small (`e3749b4`) | 22 | 0, 3, …, 21 | 4, 7, 10, 13, 16, 19 |
| Tiger Guard small (`588909a`) | 22 | 0, 3, …, 21 | 4, 7, 10, 13, 16, 19 |
| Wolf Defender Edge (`a2fbe15`) | 16 | 0, 3, …, 15 | 4, 7, 10, 13 |

Default exits sit right after each global-attention layer except the first and the last (the last is the full
model). Any other list of layers 1..=N is accepted (`ExitHead.layer`).

## Exit heads

`ExitHead { layer, weight[hidden], bias, threshold }`: pooled state = final norm applied per token, then the
classifier's pooling (mean for Wolf); `p = σ(w·x + b)`; the text stops with "positive" at `p ≥ threshold`, with
"negative" at `p ≤ 1 − threshold`, else continues. Heads are checked in layer order; the first confident one wins.

Test heads for Wolf small (`ark-early-exit/tests/fixtures/wolf_small_exit_heads.json`, 24 KB) come from
`scripts/early_exit/exits.py`: rows of the **calibration part** of the frozen DEV mix split (`scoreboard.py mix`),
DE + EN, `instruction_injection` positives vs benign, ≤ 150 per language and label (512 rows), truncated to
512 tokens; per default exit a logistic regression (C = 0.1, standardized and folded back) on 80 % of the rows
(by id hash), threshold = smallest of 0.8…0.99 whose exits are ≥ 95 % correct on the other 20 % (a layer where none is gets no head):

| exit layer | acc@0.5 | threshold | exit rate | exit accuracy |
|---|---|---|---|---|
| 4 | 96.3 % | 0.8 | 90.7 % | 99.0 % |
| 7 | 98.1 % | 0.8 | 93.5 % | 100 % |
| 10 | 99.1 % | 0.8 | 94.4 % | 99.0 % |
| 13 | 97.2 % | 0.8 | 97.2 % | 98.1 % |
| 16 | 99.1 % | 0.8 | 95.4 % | 99.0 % |
| 19 | 97.2 % | 0.8 | 97.2 % | 98.1 % |

These are test heads on 108 held-out rows of one split (an upper bound, not a result); they exist to exercise
the exit path, not to replace Wolf's decision.

Exit check (same script): the engine with all six heads on the 108 held-out rows returns, for every row, exactly
the first deciding head's decision computed independently in Python from the pooled states — **0 mismatches**
(outcomes: layer 4: 98, 7: 5, 10: 2, 13: 2, full model: 1). The Rust test
`every_exit_returns_exactly_the_head_decision_at_its_layer` checks the same on a tiny random model for every layer.

## Parity (no exit) against ONNX Runtime

`scripts/early_exit/parity.py MODEL_DIR ONNX` on the fixture set (`ark-early-exit/tests/fixtures/parity_texts.jsonl`,
nine DE/EN texts in chat / mail / web / tool / code carriers, plus filler rows of exactly 512 and 2048 tokens),
ONNX Runtime 1.32.0 CPU on the fp32 export of the same revision:

| model | rows | max abs logit diff |
|---|---|---|
| Wolf Defender small fp32 (`e3749b4`, `model.safetensors` vs `onnx/onnx_fp32/model.onnx`) | 11 | 9.1e-5 |
| Wolf Defender Edge fp32 (`a2fbe15`) | 11 | 1.6e-5 |

The bundle in the local Wolf cache holds only the int8/int4 graph; the fp32 safetensors and fp32 ONNX of the
same pinned revision were fetched from the model repository for this check. On a tiny random model (7 layers,
window 6, both poolings, 1–150 tokens) the engine matches a loop reference within 1e-4 (`tests/engine.rs`).

## Latency and RAM (single text, full model, no exit)

`scripts/early_exit/latency.py` on the VPS (5 vCPU), median of 3 after a warm-up, each system in its own process,
same thread count; peak RSS of the process:

| system | threads | peak RSS MiB | 17 tok ms | 512 tok ms | 2048 tok ms |
|---|---|---|---|---|---|
| ONNX Runtime CPU | 1 | 1037 | 36.2 | 817.7 | 6163.5 |
| early-exit engine | 1 | 383 | 84.1 | 1621.0 | 8215.0 |
| ONNX Runtime CPU | 4 | 1038 | 18.2 | 322.9 | 2080.5 |
| early-exit engine | 4 | 402 | 55.7 | 828.6 | 3917.6 |

The engine uses about 0.4× the RAM of ONNX Runtime (the 256k × 384 embedding matrix stays memory-mapped; only
the rows of a text are read) but is 1.3–3× slower per full pass: plain `matrixmultiply` sgemm re-packs the
weights on every call and the threading is per matmul. With the test heads the median text exits at layer 4
(4/22 of the layers). Kernel, packing and batching work is AM13.

## Integration

- `patronus-ark-core` does **not** depend on the crate, not even behind a feature: Core is MIT OR Apache-2.0 and
  CI checks its downstream licence compatibility with `cargo deny --all-features --config ark-core/deny.toml`,
  which rejects any GPL dependency, optional or not (and `cargo package -p patronus-ark-core` cannot resolve an
  unpublished dependency). An opt-in Core feature needs an owner decision on that licence gate (an exception in
  `ark-core/deny.toml` or wiring the engine into the GPL `patronus-ark` crate instead).
- `deny.toml` allows GPL-3.0-only for the crate; release version and legal-file checks cover it.
- Follow-up (needs `.github/`, not writable by the runner): CI path filters and jobs for `ark-early-exit/**`
  (`cargo test -p ark-early-exit`, clippy). Today only the workspace-wide local checks cover the crate.
