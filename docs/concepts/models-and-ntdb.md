---
description: >-
  The models Patronus Ark runs locally: Wolf Defender, Tiger Guard, mGLiNERx and the NTDB format for
  small classifiers, with ONNX Runtime on the CPU or GPU.
---

# Models & the NTDB format

Patronus Ark's layers are backed by Patronus-trained models. This page explains the model
families, the two model formats (NTDB for L2, ONNX transformers for L3), the shared tokenizer,
dedicated vs multi L3, and where versions are pinned. Other pages link here for these topics.

## The model families

| Family | Layer | Category(ies) | Role |
| --- | --- | --- | --- |
| **Built-in L1 models** | L1, Ark Core and Ark | the eleven attack classes, one model each | Compact fastText-type text models compiled into the library; opt-in per class. Names and false-positive rates: [Categories](categories.md#built-in-l1-models). |
| **Cat Shell Risk Commander** | L1 | `shell_command` | Logistic regression over TF-IDF char n-grams and shell tokens (one `cat-shell` block file, Apache-2.0); its score and Cedar policies decide `allow` / `ask` / `block` for a shell command or script. |
| **Husky Tool Call Commander** | L1 | `tool_call` | Linear model over the tool name and arguments (one `tool-call` block file); its labels, the arguments' facts and Cedar policies decide `allow` / `ask` / `block` for an agent tool call. |
| **NTDB packages** | L2, Ark | `injection`, `unsafe_action`, `sensitive_document`, `routing` | Small classifiers on one shared tokenizer and static embedder (below). |
| **Wolf Defender** (Small, Base, Edge) | L3, Ark Core and Ark | `injection` | Prompt-injection detection, as its model card says: 2048-token windows, overlap 64. |
| **Tiger Guard small** | L3, Ark Core and Ark | `toxic_language`, `harmful_content` | Harmful and toxic content; one pass serves both categories. |
| **Wolf Defender threat classifier** | L3, Ark | `unsafe_action` | Threat classification. |
| **Orca Sonar** | L3, Ark | `sensitive_document` | Document classification for DLP / sensitive-document routing. |
| **Panther Read** | L3, Ark | `routing` | User-intent / request-routing classification. |
| **Lion Warden** | L3, Ark | several (unified) | Single multi-head model serving several categories from one inference. |
| **mGLiNERx** | L3, Ark | `dynamic-pii` | Multilingual entity extraction for labels you choose, with exact spans; ten optional experts for specialist labels. |

All downloaded models are published under the [`patronus-studio`](https://huggingface.co/patronus-studio)
Hugging Face organization and each carries its own model card with training data, benchmarks,
and variants.

## NTDB — the L2 format

**NTDB** stands for **Non Transformer Decision Block**. Ark loads v4 packages with a
shared compact mmBERT tokenizer, a static token-embedding matrix, frozen LightGBM
heads, a joint neural stack, and a per-chunk promoter. Version 2 packages are unsupported.
The L2 packages of all four L2 categories share one tokenizer and static encoder, with no
per-token attention pass, so L2 is cheap to run.

Text is split into disjoint UTF-8 windows of at most 128 KiB before tokenization.
Each window is tokenized once. The resulting IDs and source offsets form chunks
of at most 254 content tokens. All L2 packages in a request share these chunks;
batch requests also prepare each document once across packages.

Promotion passes the same chunk and token IDs to L3. Its model input is BOS, up to
254 content IDs, EOS, and right padding to 256 positions. L3 does not tokenize or
re-chunk promoted text. Invalid handoffs report an error. L2 vectors are reused
for similarity and clustering; the L3 transformer consumes token IDs, not pooled
L2 vectors. Exact chunk caches key the actual token IDs.

A **layered-exit package** for `injection` works differently: it holds only small exit models
and promoters on Wolf Defender's layers. Its first exit is the L2, and its deeper exits run inside
Wolf as part of L3, on Wolf's own windows. It must fit the shape of the Wolf model Ark loads,
the same number of layers and hidden width; Ark refuses a package for another Wolf size when it
starts. Ark reads one package format at a time (contract `layered_exit_v2`); it refuses an older
or newer package by name, so take the package release made for your Ark version. See
[Prompt injection with a layered-exit package](layered-scanning.md#prompt-injection-with-a-layered-exit-package).

### Operating points

Each package ships precomputed **operating points** from validation sweeps. One setting,
[`ntdb_operating_point`](../reference/configuration.md#ntdb-operating-point), picks both which
chunks L2 promotes to L3 and the thresholds that turn the L2 and L3 scores into the final class.
On the older NTDB path, after scoring, L3 can be accepted first, then a weighted L2/L3 union, then
L2; otherwise the pipeline returns its default class. A layered-exit package uses the point for
its promoter plan and its document threshold. The values are listed in the
[configuration reference](../reference/configuration.md#ntdb-operating-point).

## Compact tokenizers

For compatible mmBERT byte-fallback BPE packages, asset preparation converts the downloaded
Hugging Face `tokenizer.json` **once** into `tokenizer.mmbpe`. NTDB packages linked to a shared
embedder reuse the generated shared artifact. The asset path verifies that L3-compatible official
L2 packages use the same canonical tokenizer as the unified L3 bundle. Dedicated and unified L3
bundles generate `.mmbpe` during verified downloads; a cached bundle whose revision marker matches
its pin is not read again at warmup. The former `.kit`
format is unsupported.

The source JSON is used only to generate the compact artifact. The generated file stores explicit
merge-pair identity. Classifier runtime loading requires a valid `.mmbpe` file and never falls
back to Hugging Face tokenization. Source/content hashes, format versions, and converter versions
invalidate stale generated files; local model overrides are never rewritten.

## ONNX transformers — the L3 format

L3 models are full transformers (the ModernBERT / mmBERT family) exported to ONNX. Ark uses the
combined INT8-weight / INT4-embedding variant by default; Injection, Threat, Sensitive Document,
and Lion Warden also support a pinned FP16 variant when `PATRONUS_L3_PRECISION=fp16` (any other
value changes only Wolf; Ark logs a warning). The Dynamic-PII model mGLiNERx always runs FP16. Linux `x86_64` production deployments must use FP16 for validated
cross-architecture inference parity, even though the larger FP16 graph can add CPU latency. Asset
warmup downloads only the selected graph. Which L3 models a gateway holds is
determined by configuration — the [L3 strategy](#dedicated-vs-unified-l3) and the configured
categories — and those models are kept **resident in RAM**, subject to an idle-TTL policy
(`PATRONUS_L3_TTL_SECS`, default 300 s) that evicts a session after a period of no use and
re-materializes it on the next promotion; `-1` disables eviction, and a value that is not whole
seconds is a config error. Models are never hot-swapped per
request. Budget memory for the L3 models you enable. They are executed by the L3 background
worker.

## Dedicated vs. unified L3

- **Dedicated** (`l3_strategy="dedicated"`, the default): one transformer per category — Wolf
  Defender for injection, Orca Sonar for documents, and so on. Best per-category accuracy tuning.
- **Unified / multi** (`l3_strategy="multi"`): the **Lion Warden** multi-head model serves
  several categories from a single coalesced inference. When several model-backed categories
  are active at once, this is substantially faster because promoted work is run together
  instead of once per model.

mGLiNERx (`dynamic-pii`) runs separately under both strategies. The
[local benchmark](../how-to/run-local-benchmark.md) runs both strategies so you can compare them
on your own hardware.

## Where assets live

The category → level → repository mapping is defined in
[`rust/src/assets/specs.rs`](https://github.com/patronus-protect/patronus-security/blob/main/rust/src/assets/specs.rs).
Assets are cached under the platform cache directory (or a custom `cache_root`) and downloaded on
first use. Every bundle is pinned to an immutable commit revision: the Cat (`shell_command`) and
Husky (`tool_call`) revisions live in
[`ark-core/src/warmup.rs`](https://github.com/patronus-protect/patronus-security/blob/main/ark-core/src/warmup.rs)
(`SHELL_*`, `TOOL_*`), the Wolf Defender and Tiger Guard revisions in
[`ark-core/src/wolf/models.rs`](https://github.com/patronus-protect/patronus-security/blob/main/ark-core/src/wolf/models.rs)
(`WOLF_MODELS`, `TIGER_GUARD_SMALL`); the other L2 NTDB packages, L3 transformers, the unified L3
model, and the dynamic-pii bundle are pinned in `specs.rs`. See
[Manage model assets](../how-to/manage-assets.md) and the generated
[Assets reference](../assets.md) for cache locations, sizes, and offline behavior.
