---
description: >-
  Every configuration key of Patronus Ark and Ark Core: categories, cascade, Wolf Defender, PII and
  DLP modes, gates, caches and execution backends.
---

# Configuration reference

Every knob that changes gateway behavior, in one place. For the full method signatures see the
generated [Python API](../python-api.md) and [Rust API](../rust-api.md); for concepts see
[Architecture](../concepts/architecture.md) and [How a scan decides](../concepts/layered-scanning.md).

## Gateway config

A gateway is built from one config: `SecurityGateway(config)` in Python (a dict),
`SecurityGateway::new(GatewayConfig)` in Rust and the `pipeline` section of the Ark API server.
**Ark Core's keys are Ark's keys**: every key of Ark Core's `Scanner` config (`ScannerConfig`)
means the same in Ark, and Ark adds the keys of its later layers. Unknown keys are refused
(`ValueError` in Python, an error in Rust and at server start). Ark Core's Python package ships
typed dictionaries for its keys (`patronus_ark_core.ScannerConfig`, `WolfConfig`, `ShellConfig`,
…); in Rust the [gate keys](#execution-gates) of `ScannerConfig` sit in `config.gates`, or write
the config as JSON and deserialize it.

A removed key is refused with the error that names its replacement (`ntdb_decision_threshold_point`,
`l3_policy.enabled`, `l3_policy.degraded_factor`, `dynamic_pii.execution_gate`) through the 0.2.x
releases; from 0.3.0 on it may be refused as an unknown key. In Rust, `ScannerConfig` and
`GatewayConfig` also serialize, to the keys they are read from, so the effective config can be
written out (for example `serde_json::to_string(&config.resolved()?)`) and read back. Values are
written in their canonical names; the cache's `encryption_key_hex` is written as `<redacted>`, which
does not read back.

| Key | Type | Meaning | Core | Ark |
| --- | --- | --- | --- | --- |
| `categories` | list of category names | Which [categories](../concepts/categories.md) to scan (e.g. `"shell_command"`; `"shell-command"` is also accepted). Default in Rust and Python: the 7 categories `pii`, `dlp`, `injection`, `jailbreak`, `prompt_extraction`, `tool_poisoning`, `exfiltration`. | [Core categories](#core-and-ark-only-categories) | every category |
| `max_level` | `"L1"` \| `"L2"` \| `"L3"` (any case) | Hard ceiling on escalation. Default `"L3"` in Rust and Python; required in the server config. | yes | yes |
| gate keys | see [below](#execution-gates) | `rules`, `models`, `*_mode`, `explain`, `l1`/`l2`/`l3`, `conditional`, `l3_policy`, `cascade`. | yes | yes |
| `cache_root` | path | Model cache root (default: platform cache dir plus `patronus_ark`). | yes | yes |
| `wolf` | dict | The dedicated injection L3: `model`, `precision`, `execution` (window, overlap, batch), optional `bundle_dir` and `threshold` (unset: Wolf's model card: 2048-token windows, overlap 64, threshold 0.5). `wolf.threshold` is Wolf's only threshold. Wolf runs on `execution_backend` and `onnx_runtime`. See [Wolf keys](#wolf-keys). | yes | yes |
| `tiger_guard` | dict | Tiger Guard small, the L3 of `toxic_language` and `harmful_content`: optional `bundle_dir`, `threshold` (UNSAFE probability in [0, 1] at or above which it reports a finding; default: the published 0.5) and `execution` (window, overlap, batch). It answers what L1 leaves undecided for these two categories (UNSAFE is a finding, SAFE clears); it loads and downloads only when one of them is scanned and L3 may run. Runs on `execution_backend` and `onnx_runtime`. In Ark it runs on the L3 worker. | yes | yes |
| `shell` | dict | Cat, the `shell_command` verdict: `policy_dirs`, inline Cedar `policies`, `allowlist`, optional `block_path` (the `cat-shell` block file; unset: below `cache_root`) and `block_sha256` (its pin; unset: the pin compiled in). | yes | yes |
| `tool` | dict | Husky, the `tool_call` verdict: `policy_dirs`, inline Cedar `policies`, optional `block_path` (the `tool-call` block file; unset: below `cache_root`) and `block_sha256` (its pin; unset: the pin compiled in). | yes | yes |
| `routing` | dict | Orca Sonar Commander, the routing L1 model: `enabled` (default `false`), optional `block_path` (the `orca-sonar` block file; unset: below `cache_root`), `block_sha256` (its pin; unset: the pin compiled in) and `min_confidence` (0.0 to 1.0, default `0.0`: below it a text's kind is `general`). On, it labels a text after the L1 rules and before the L1 models when a scanned category reads its labels (an L1 gate, a gate on the text kind at any level, or `sensitive_document`), L1 gates can pick the L1 models' cuts by the text's kind, and the report carries its labels as `routing` (see [Routing by text kind](#routing-by-text-kind)); its topics are the `sensitive_document` result ([Sensitive documents from Orca's topics](#sensitive-documents-from-orcas-topics)). Off, its block is neither downloaded nor loaded. In Ark it loads at warmup, and the old `sensitive_document` classifier no longer runs. | yes | yes |
| `max_input_bytes`, `max_findings` | integer | Optional input size and evidence-span limits; unset (the default) means no limit, a set value must be positive. When exceeded, Core returns an error and Ark ends the request with a `limit_exceeded` failure. | yes | yes |
| `download` | `"never"` \| `"missing"` | Whether `warmup()` may download missing assets. Default `"never"`. Ark Core downloads only while the scanner is built (Python `Scanner(...)`, Rust `Scanner::warmup`), never during a scan; see [Prepare model files ahead of time](#prepare-model-files-ahead-of-time). | yes | yes |
| `download_categories` | list | Restrict automatic downloads to these categories (Wolf's is `injection`, Cat's `shell_command`, Husky's `tool_call`); unset: every category. Orca (`routing`) belongs to no category: `download` alone decides for it. | yes | yes |
| `download_timeout_ms` | integer | Time budget of a download, lock waits and retries included. Default `600000`. | yes | yes |
| `execution_backend` | str | ONNX [execution backend](#execution-backend) of every ONNX model, Wolf and mGLiNERx included (default `"auto"`). | yes | yes |
| `onnx_runtime` | dict | ONNX Runtime `intra_threads`, `inter_threads`, `spinning` of every ONNX model, Wolf and mGLiNERx included (default `1/1/false`; an HTTP API worker defaults `intra_threads` to `2`). `release_idle_memory` (default `true`, in an HTTP API worker `false`): on the CPU, Wolf, Tiger Guard and mGLiNERx give the working memory of long texts back after ten seconds without a run. | yes | yes |
| `l3_strategy` | `"dedicated"` \| `"multi"` | One model per category, or one coalesced multi-head model. Default `"dedicated"` in Rust, Python and the server. | no | yes |
| `l3_categories` | list of category names or unset | Limit which configured categories load and run L3. Unset permits L3 for every configured category. L1 and NTDB L2 remain available for excluded categories. | no | yes |
| `ntdb_operating_point` | str | [NTDB operating point](#ntdb-operating-point) of the promoter plan and the L2/L3 decision thresholds, default `"best_promote"`. | no | yes |
| `onnx_batch_mode` | str | Deprecated, changes no execution; see [ONNX batch mode](#onnx-batch-mode). | no | yes |
| `queue_workers` | integer | Number of L1/L2 queue workers, started with the first queued request; must be positive. Default `2` in Rust and Python; in an HTTP API worker one per CPU core the process may use, at most 16. | no | yes |
| `dynamic_pii` | dict | Configuration for the [`dynamic-pii`](#dynamic-pii) pipeline. | yes | yes |
| `cache` | dict | Decision cache: `storage_location` (unset: memory only), `encryption_key_hex` (64 hex chars) or `encryption_key_hex_file` (a file that holds them; not both), `entry_ttl_ms` (default 30 days; the deprecated `entry_ttl_seconds` still works, in seconds, and is removed in 0.3.0 at the earliest), `memory_max_entries` (default `100000`), `memory_max_bytes` (default 128 MiB). `encryption_key_hex` requires `storage_location`. See [Cache settings](../how-to/configure-caching.md#cache-settings). | no | yes |
| `l3_ttl_secs` | integer or unset | Idle seconds before an L3 session (Wolf's slot, Ark's own L3 models, mGLiNERx) is evicted in Ark; `-1` keeps loaded sessions resident. Unset: `PATRONUS_L3_TTL_SECS`, default 300. The Core scanner checks the value and keeps mGLiNERx loaded. See [Config keys and variables](#config-keys-and-variables). | checked only | yes |
| `l3_precision` | `"quantized"` \| `"fp16"` or unset | The graph of Ark's own L3 models: the quantized one, or the fp16 one where a bundle has it. Wolf has `wolf.precision`; mGLiNERx (`dynamic-pii`) has only FP16 graphs and always loads them. Unset: `PATRONUS_L3_PRECISION`. | no | yes |
| `l3_threads` | positive integer or unset | Threads that run L3 jobs; unset: 1, and in an HTTP API worker one per CPU core the process may use (a container's CPU limit counts), at most 16. Jobs on different models run at once, and so do Wolf documents, which share Wolf's ONNX sessions (the CPU's cores with `intra_threads: 1`). Ark's other L3 models, mGLiNERx and a layered-exit package run one job at a time each. | no | yes |
| `triton` | dict | The Triton servers of mGLiNERx (`mglinerx`, for `dynamic-pii`) and Lion Warden (`unified`), each `url` (HTTP(S) origin; empty: in process) and `timeout_ms` (1 to 30000). Wolf's is `wolf.triton`. Each unset key reads its `PATRONUS_*_TRITON_*` variable. The renamed key `gliner` is refused with its migration to `mglinerx`. | no | yes |
| `extensions` | list of dicts | [Extensions](#extensions) that warmup fetches from a pinned Hugging Face repository, verifies and loads: each `repo` (`owner/name`), `revision` (commit, tag or branch) and `options` (passed to the extension unread). Default: none. | no | yes |
| `licence_file` | path | The signed licence that must cover each of `extensions` ([Extensions](#extensions)). Required with extensions. Default: none. | no | yes |

### Routing by text kind

`routing: {"enabled": true}` runs Orca Sonar Commander on a scanned text whose categories read
its labels: a category with an L1 gate (the default gates of the built-in L1
modules count), a gate at any level whose `when` reads the text kind, or `sensitive_document`. A scan of other categories only (`pii`, say) does not run
it and its report has no `routing`. Orca is a small
n-gram model with linear heads and tree ensembles, without a transformer, and reads at most the
first 7,000 characters. It runs on L1 after the rules (DLP, PII, secrets and the other heuristics)
and before the L1 models, and it changes no rule result. The report then carries `routing`:

```python
{
    "labels": {
        "topics": ["finance"],          # the most likely topic and every other one over its threshold
        "form": "message",              # the document type
        "contains_document": False,     # whether a request carries a pasted document
        "format": "email",              # the layout
        "surface": "other",             # code, terminal, html or other
        "markers": [],                  # diff, skill_file, tool_description, json, xml, csv
    },
    "p": {"topics": {...}, "form": 0.9887, "contains_document": 0.0253, "format": {...}, "surface": {...}},
}
```

The default is off: then the block is neither downloaded nor loaded, and reports look as before.
Its block (`patronus-studio/orca-sonar-commander`) downloads at warmup with `download: missing`,
or place it with `routing.block_path`.

**Text kinds.** The labels give every text one of five kinds:

| Kind | From |
| --- | --- |
| `terminal` | `surface` `terminal` |
| `code` | `surface` `code` |
| `web` | `surface` `html` |
| `documents` | `form` one of `contract_policy`, `financial_record`, `cv_resume`, `form`, `report_notes`, `publication`, `message` |
| `general` | every other text |

The surface counts first. The report shows the kind as `routing.text_kind` and the probability of
the label it comes from as `routing.p.text_kind`. A kind whose label is less likely than
`routing.min_confidence` is `general`.

**Profiles per text kind.** [L1 conditional gates](#conditional-gates) read the kind with
`{"text_kind": [...]}` and decide, per category, whether its L1 model runs and at which cuts. The
rules always run. For example, run the injection L1 model at other cuts on terminal output and not
at all on web pages:

```python
scanner = Scanner({
    "routing": {"enabled": True, "min_confidence": 0.6},
    "cascade": {"modules": {"injection": {"l1_model": {"builtin": "instruction_injection"}}}},
    "conditional": [
        {"level": "L1", "pipeline": "injection", "when": {"text_kind": ["terminal"]},
         "action": {"profile": {"detect_threshold": 6.0, "clear_threshold": -3.0}}},
        {"level": "L1", "pipeline": "injection", "when": {"not": {"text_kind": ["web"]}}},
    ],
})
report = scanner.scan(text)
```

For a text Orca reads as terminal output, `report["routing"]` then holds `"text_kind": "terminal"`
and `"profiles": {"injection": {"l1_model": true, "profile": {"detect_threshold": 6.0,
"clear_threshold": -3.0}}}`; for a web page, `"profiles": {"injection": {"l1_model": false}}`.

`routing.profiles` lists the categories whose L1 model the gates switched off (`l1_model: false`)
or gave a profile; categories the gates left as they are do not appear. Ark Core ships no profiles
yet: until they are measured, the defaults are the L1 models' own cuts for every kind. With
routing off no text has a kind: an L1 gate that reads the text kind then does nothing (it neither
stops a model nor sets a profile), so every L1 model runs as before.

### Modules per text kind

A profile can also switch a category's L1 model to a **module**: a second value table of the same
model, trained for one text kind, that scores the same features (the text is read and hashed
once, whatever table scores it) at its own cuts. Name the module under the model's `modules` and
pick it with `"module"` in the profile of a gate whose `when` needs that kind:

```python
scanner = Scanner({
    "routing": {"enabled": True},
    "cascade": {"modules": {"injection": {"l1_model": {
        "builtin": "instruction_injection",
        "modules": {"terminal": {"path": "/models/injection-terminal.ftpack",
                                 "sha256": "<sha256 of the file>"}},
    }}}},
    "conditional": [
        {"level": "L1", "pipeline": "injection", "when": {"text_kind": ["terminal"]},
         "action": {"profile": {"module": "terminal"}}},
    ],
})
```

For terminal output the injection model then scores with the `terminal` table at its cuts; cuts the
same profile sets apply over the module's. The layer of the L1 model shows the module in
`details.module`, and `routing.profiles` shows `"profile": {"module": "terminal"}`. Every other
text, and every text with routing off, scores with the model's own table as before.

The config is refused when the category's L1 model has no module of that name, or when the gate's
`when` can hold for another kind than the module's (it must be `{"text_kind": [<the module's
kind>]}`, alone or in an `all`). A request whose `cascade` replaces the model keeps its gates; a
module the new model lacks then scores with the model's own table. The `models` gate
`l1_module:<category>` (for example `{"l1_module:injection": false}`) keeps a category's model on
its own table; an API key that turns it off keeps it off for its requests.

A module file is a packed model file (`ARKFT1\0\0`, a little-endian `u32` header length, a JSON
header, then one little-endian `f64` per bucket) whose header has `"kind": "fasttext_module"`,
`"format_version": 1`, the model's `name` in `base` and the module's `text_kind`, next to the
model's own fields (`analyzer_func`, `hash`, `buckets`, `char_ngram_range`, `decision_rule`) and the
module's `bias`, `thresholds` (`0_1pct_fpr`, `1pct_fpr`) and optional `language_thresholds`.
A module may also carry `cut_sets`: cuts for the three ways the model runs in front of Wolf, by
name (`wolf`, `wolf_hard`, `fast`), each with its own `thresholds` and optional
`language_thresholds`. The module runs at the set named like the model's `cuts`, and at its own
`thresholds` where it has no such set. Any other name is refused at load. The built-in modules
carry no `language_thresholds`: each has one pair of cuts per set for every language of its kind.
A module may also carry its own `window` in bytes (a whole number above 0; a model with one is
refused). Where the model reads the text itself rather than Wolf's chunks, such a module reads
the text in windows instead (see below).

**In front of Wolf, a module reads the chunk line by line.** When the model reads Wolf's 512-token
chunks (`cuts` `wolf`, `wolf_hard` or `fast`), a module decides each chunk in two parts:

1. Detected: the score of the whole chunk is above the detect cut, as without a module.
2. Clear: the **line bag** of the chunk is at or below the clear cut. The line bag is the highest
   score of the chunk's lines, each line scored alone (lines without a word do not count). A chunk
   of more than 64 lines is read in 64 blocks of the same number of consecutive lines (the last
   block may be shorter).
3. Everything else goes to Wolf.

So one injected line in long benign output is not cleared, however much benign text is around
it. The layer of the L1 model shows the line bag in `details.line_bag`. The model's own table
(no module, routing off) reads whole chunks as before.

**A module with its own window reads the text in windows.** Where the model reads the text itself
(its own cuts, no Wolf behind it), a module with a `window` reads the text in windows of that many
bytes, one every half window (each window holds the words that start in it):

1. Detected: the highest window score is above the detect cut.
2. Clear: the highest line bag of the windows is at or below the clear cut. Each window's line
   bag is read as a chunk's is, as if the window were a text of its own.
3. Everything else escalates.

So a few attack lines inside long benign output are found, because the window around them scores
as they do. `details.score` is the highest window score and `details.line_bag` the highest window
line bag. In front of Wolf the window is not used: the module reads Wolf's chunks as above. A
module without a `window` does not run without Wolf, as before.

**Built-in modules.** A built-in model loads the modules that ship with Core for it: always in
front of Wolf (`cuts` `wolf`, `wolf_hard` or `fast`), and at its own cuts only those with their own
`window`. Each module it loads comes with a default L1 profile gate for its text kind. Two
built-in models have modules, one each for terminal output, code and web pages:

| Model | Window | Runs |
|---|---|---|
| `instruction_injection` | none | only in front of Wolf, on Wolf's chunks, at its cut set for the model's `cuts` |
| `jailbreak` | 300 bytes | at its own cuts, in windows (nothing runs behind the jailbreak model) |

Each built-in module holds 256 KiB of values. For the injection terminal module the gate is:

```json
{"level": "l1", "pipeline": "injection", "when": {"text_kind": ["terminal"]},
 "action": {"profile": {"module": "terminal"}}}
```

With `routing.enabled`, these gates make each module score the texts of its kind at its own cuts.
The default gates apply before the `conditional` gates you configure, so your profile gates apply
over them (a gate's cuts over the module's; a gate's `"module"` replaces it). A module you
configure under the same name replaces the shipped file. The `models` gate `l1_module:injection`
(or `l1_module:jailbreak`) off keeps the model on its own table. With routing off, or where the model loads none of its
modules, nothing changes.

Terminal output, code and web pages each have their own module (`terminal`, `code`, `web`), and
each module has a set of cuts for each of `fast`, `wolf` and `wolf_hard`. Documents and general
text keep the model's own table.

Each module is the model trained again with benign text of its kind added. The modules take
about 256 KiB of memory each.

### Sensitive documents from Orca's topics

With routing on, Ark Core also scans the category `sensitive_document`: which kind of document a
text is. Its class comes from Orca's topics (`medical`, `hr`, `legal`, `finance`, `source_code`,
`tech_ops`, `business_internal`, `personal`, `public_sector`, `education`, `marketing`, `other`),
so it costs nothing beyond Orca's one pass. Without `routing.enabled` the config is refused.

```python
scanner = Scanner({
    "categories": ["dlp", "pii", "sensitive_document"],
    "routing": {"enabled": True},
    "download": "missing",
})
scanner.warmup()
report = scanner.scan("Mutual non-disclosure agreement between Example Corp and Sample Ltd. ...")
document = next(r for r in report["native"] if r["category"] == "sensitive_document")
print(document["class_name"], document["level"], document["model"])
```

The result has the shape of every classifier result ([result schema](result-schema.md)):

- `class_name` is the most likely topic whose probability reaches that topic's threshold in Orca's
  block, at that probability; when no topic reaches its threshold, the class is `other` at the
  probability of `other`.
- `label_scores` lists every topic with its probability; `matched` marks each topic that reaches
  its threshold, so a text can carry several topics.
- One `L1` layer of type `orca` (model `orca-sonar-commander`): its `details` hold the matched
  `topics` and `contains_document` (at the block's document threshold), its `thresholds` the
  class's `topic` threshold and the `contains_document` threshold.
- `decision` is the decision envelope with source `l1` when a topic was accepted, `default`
  otherwise.

`sensitive_document` has no L2 or L3 in Ark Core and is not one of the cascade's modules, so it
has no entry in `decision` (the report's list). Ark does the same with routing on: Orca's result
replaces its old classifier, the transformer `orca-sonar-document-classifier` with its NTDB package
`sensitive_document_current`. That classifier still runs with routing off, but it is deprecated
(a warning when it loads) and is removed in 0.3.0. Conditional gates read its class like any result:
`{"result": {"pipeline": "sensitive_document", "classes": ["legal", "hr"]}}`, also at L1. When
the `models` gate `orca-sonar-commander` or `l1: false` keeps Orca from running, the category has
no result.

### Core and Ark-only categories

Ark Core's `Scanner` scans text, so its `categories` take only the text categories; it refuses
any other category with an error. Ark accepts every category.

| Categories | Core `Scanner` | Ark |
| --- | --- | --- |
| Text: `pii`, `dlp`, `injection`, `jailbreak`, `prompt_extraction`, `tool_poisoning`, `agent_config_tampering`, `memory_poisoning`, `exfiltration`, `unsafe_action`, `resource_exhaustion`, `harmful_content`, `toxic_language` | yes | yes |
| `sensitive_document` | with `routing` on ([Sensitive documents from Orca's topics](#sensitive-documents-from-orcas-topics)) | yes; with `routing` on from Orca's topics, else from the deprecated old classifier |
| `dynamic-pii` | with the `wolf` feature and L3 allowed ([Dynamic PII](#dynamic-pii)) | yes |
| Ark-only: `routing`, `shell_command`, `tool_call` | no | yes |

These are the canonical names; results and errors use them. Every name reads in any case and with
`-` or `_` between its words (`dynamic_pii`, `shell-command`, `Prompt-Extraction`).

Core judges shell commands with `Scanner::shell_verdict` instead of the `shell_command`
category, and tool calls with `Scanner::tool_verdict` instead of the `tool_call` category.

```python
from patronus_ark import SecurityGateway

gateway = SecurityGateway({
    "categories": ["pii", "dlp", "injection"],
    "max_level": "L1",
    "download": "never",
    "rules": {"pii_email": False},
})
```

```rust
use patronus_ark::{GatewayConfig, SecurityGateway};
use patronus_ark_core::{cascade::SecurityLevel, SecurityCategory};

let mut config = GatewayConfig::new(vec![SecurityCategory::Pii], SecurityLevel::L1);
config.core.gates.set_rule("pii_email", false);
let gateway = SecurityGateway::new(config)?;
```

The same document configures Ark Core's `Scanner` when it holds only Core keys. The cache path
is fixed for the gateway lifecycle and cannot be overridden per request.

Python persistent writes are asynchronous. Call `flush_cache()` when shutdown or a durability
boundary must wait for all queued writes. See
[Configure and understand caching](../how-to/configure-caching.md) for storage variants,
cache-hit behavior, Dynamic PII events, metadata, and measured latencies.

### Wolf keys

| Key | Default | Meaning |
| --- | --- | --- |
| `wolf.model` | `small` | `base`, `small` or `edge`: larger is more accurate, smaller is faster. |
| `wolf.threshold` | the published one (0.5 for small and edge) | `matched` means `attack_probability` above it. |
| `wolf.bundle_dir` | below `cache_root` | A directory holding the model files. |
| `wolf.precision` | `auto` | `auto`, `fp32`, `fp16`, `mixed`, `mixed_x86`, `int8_int4`, `int8_int4_x86`. `auto` takes `PATRONUS_L3_PRECISION` when set (deprecated for Wolf, logs a warning once; set `wolf.precision` instead), else the x86 build on `x86_64` and `int8_int4` elsewhere; an unknown value in the variable is a config error. A local bundle without that export falls back to the smallest one it holds, fp32 before fp16, which is slow on the CPU. |
| `wolf.triton` | unset | `url` and `timeout_ms` of a Triton server that runs Wolf (and the layered-exit engine's deeper exits); each unset key reads `PATRONUS_WOLF_TRITON_URL` or `PATRONUS_WOLF_TRITON_TIMEOUT_MS`, an empty `url` runs Wolf in process. Needs a build with Triton support (Ark); Ark Core's Python package refuses the key. |
| `wolf.execution` | published | `window_tokens`, `overlap_tokens`, `batch_size`, `max_sessions`, `parallel_windows`. Long texts are scored in 2048-token windows with 64 overlap, batch 1; window scores are pooled. Smaller windows are faster on long documents but change the scores, so recalibrate the threshold. `max_sessions` and `parallel_windows` are the pool keys every L3 model takes, see [The L3 pool](#the-l3-pool). The type of `wolf.execution` and `tiger_guard.execution` is `L3WindowOptions` in Rust and Python; its older name `WolfExecutionOptions` still works (Python raises a `DeprecationWarning`) and is removed in 0.3.0 at the earliest. |

### Windows and overlap

Four settings cut a long text into windows. They look alike but steer different models and count
in different units:

| Setting | Model | Unit | Default and range |
| --- | --- | --- | --- |
| `wolf.execution` / `tiger_guard.execution`: `window_tokens`, `overlap_tokens` | Wolf and Tiger Guard (L3); a layered-exit NTDB package on Wolf too | tokens of the model's tokenizer; `window_tokens` includes BOS/EOS, `overlap_tokens` counts content tokens | the bundle's published windows (Wolf: 2048 / 64); `overlap_tokens` below `window_tokens - 2` |
| `cascade.long_text`: `l1_window_tokens`, `l1_overlap_tokens`, `l3_window_tokens` | the [cascade](#cascade-keys)'s L1 models and the window its L3 reads | estimated tokens of 4 bytes each (no tokenizer runs on L1) | `128` / `64` / `512` |
| request `chunk_overlap_tokens` | the 256-token chunks the NTDB L2 classifiers read (and an L3-only scan of them); not Wolf's or Tiger Guard's windows | tokens of the tokenizer | `0`, at most `64` |
| `dynamic_pii`: `chunk_size_words`, `chunk_overlap_words` | mGLiNERx (`dynamic-pii`) | words | `256` / `32`; size 1 to 768; a window also ends at the model's 8,192 tokens |

### Prepare model files ahead of time

In Rust, `patronus_ark_core::warmup::prepare_assets(&config)` downloads (with `download:
missing`) and checks every model file the config needs, without building a scanner. Run it in a
build or deploy step, ship the cache directory, and build the scanner later with `download:
never`. Every load checks the files: Cat's and Husky's block files against the SHA-256 pinned in
the library, Wolf's bundle against the published file hashes. A changed or incomplete file is
refused. Ark's gateway has its own `prepare_assets()`; see
[Manage model assets](../how-to/manage-assets.md#download-without-loading).

## Dedicated Wolf profile

Ark runs Wolf as its model card says, like Ark Core: 2048-token windows with an overlap of 64
tokens, detecting above the published threshold 0.5. The Core key `wolf` changes it, with the
same validation as Core:

- `wolf.execution` sets the windows and the batch size (`window_tokens`, `overlap_tokens`,
  `batch_size`); unset sizes follow the model card.
- `wolf.threshold` sets the threshold. It is Wolf's only threshold: an `aggregation.threshold`
  in `l3_policy.pipelines` does not change Wolf.

```python
from patronus_ark import SecurityGateway

gateway = SecurityGateway(
    {
        "categories": ["injection"],
        "max_level": "L3",
        "cache_root": "/srv/models",
        "download": "never",
        "l3_strategy": "dedicated",
        "wolf": {"threshold": 0.7, "execution": {"batch_size": 4}},
    }
)
gateway.warmup()
```

`window_tokens` includes BOS/EOS; `overlap_tokens` counts content tokens and must
be smaller than `window_tokens - 2`. The export must support the chosen window
and batch size. Warmup validates and loads that actual profile; unchanged profiles
reuse the warmed session. The profile is also retained by benchmark workers.

A layered-exit NTDB package on Wolf reads the windows and batch size `wolf.execution` sets, for
its L2 (layer 0) and its L3 alike; unset, the model card's 2048/64, the windows it was measured
on. Other windows are not measured for it. It runs with L2 alone too (`max_level: L2`, or L3 off for injection): then
layer 0 decides every text.

Wolf served by Triton (`wolf.triton`, or `PATRONUS_WOLF_TRITON_URL`) runs the model card's windows too: the
worker asks for the model of its `wolf.model` and `wolf.precision`, which takes windows up to
2048 tokens, in batches of at most 16 (`batch_size` above 16 does not start). The shipped worker
template sets `wolf.precision: fp32`, the export the Triton deployment serves. With a
layered-exit package, the package's L3 (its exits after layer 0 and the rest of Wolf) runs on the
same Triton server as one model, one call per batch; layer 0 (Ark's L2) stays on the worker's
CPU and reads the same Wolf export there. See
[the L3 Triton deployment](https://github.com/patronus-protect/patronus-security/blob/main/ark-api/deploy/l3-triton/README.md).

The HTTP server defaults to `dedicated` like Rust and Python; the shipped server
templates set `multi` explicitly. Dedicated Wolf needs the corresponding installed assets. Add this fragment
to the server configuration to set Wolf's windows explicitly:

```yaml
pipeline:
  l3_strategy: dedicated
  wolf:
    execution:
      window_tokens: 2048
      overlap_tokens: 64
      batch_size: 1
```

These are server defaults, not request overrides. Wolf's windows do not configure
the shared `multi` model. Python gateways default to `dedicated`.
The generic request `chunk_overlap_tokens` setting remains separate from Wolf's
content-token overlap.

### Wolf on Triton: timeout

`wolf.triton.timeout_ms` (unset: `PATRONUS_WOLF_TRITON_TIMEOUT_MS`) bounds each request to
Triton, for Wolf alone and the layered engine: 1 to 30000 ms, default 10000. A scan's own deadline or cancellation ends the wait
earlier. The default is meant for Triton on a GPU. Raise it when Triton runs on CPUs: there a
full batch of 2048-token windows in fp32 took about 14 s on a build host, so set 30000 or use a
smaller `wolf.execution.batch_size`. A request that runs out of time fails the scan's L3, as an
unreachable server does. The deployment's Triton models hold a request in their queue for up to
30000 ms, the most any of Ark's Triton timeouts allows, so the client's timeout decides how long
a request may wait, not Triton.

### Limit dedicated L3 models

`l3_categories` is a server-side gateway setting. Each entry must also appear in
`categories`, and duplicate entries are rejected. Omitting it keeps the previous
behavior: every configured category may use L3. A category excluded from this list
still runs its L1 and NTDB L2 stages where available; its promoted L3 work is skipped
and the L2 decision is retained. `dynamic-pii` is L3-only, so include it to serve
request-local mGLiNERx scans.

An HTTP API key can lower this ceiling for its requests with its own `l3_categories`; see
[Request gates and key ceilings](#request-gates-and-key-ceilings).

For example, a worker with `l3_strategy: dedicated` and
`l3_categories: [injection, dynamic-pii]` works like this: Wolf Defender Small handles injection
L3, mGLiNERx remains available on request, and the other model-backed categories
keep their NTDB L2 results without loading their dedicated L3 models.

## Runtime setters

These setters change a live gateway without building a new one. Python and Rust have the same
names; each value is read back by the property (Python) or method (Rust) without `set_`. Every
other key is set only in the config.

| Setter | Values | Effect |
| --- | --- | --- |
| `set_l3_strategy` | `dedicated`, `multi` | Deprecated: set the config's [`l3_strategy`](#l3-strategy). `warmup` loads the models of the configured strategy, so a switch after it leaves L3 without the models it needs. |
| `set_ntdb_operating_point` | see [below](#ntdb-operating-point) | Deprecated: set the config's [`ntdb_operating_point`](#ntdb-operating-point), or a request's for one request. |
| `set_onnx_batch_mode` | `lazy_batches`, `tensor_batch` | Deprecated, changes no execution; see [ONNX batch mode](#onnx-batch-mode). |
| `set_queue_worker_count` | a count, `0` counts as `1` | Deprecated: set the config's `queue_workers`. Takes effect only before the first queued request. |
| `set_dynamic_pii_config` | the `dynamic_pii` keys, see [dynamic PII](#dynamic-pii) | Reconfigure the mGLiNERx pipeline; read back as `dynamic_pii_config`. |
| `reload_shell` | Core's `shell` keys | Replace the `shell_command` user policies and allowlist for the same block; read back as `shell_config`. A refused config changes nothing. |
| `reload_tool` | Core's `tool` keys | Replace the `tool_call` user policies for the same block; read back as `tool_config`. A refused config changes nothing. |

In Rust, the setters take the typed values (`L3Strategy::Multi`, `ShellConfig`, ...). Python
raises `ValueError` for an unknown value or a refused config. Python also reads `categories`
and `max_level`. Ark Core's `Scanner` has `reload_shell` and `reload_tool` as well (Python
and Rust).

## Levels

| Value | Layers used |
| --- | --- |
| `L1` | Native L1 only; what L1 does not detect is clear. |
| `L2` | L1, then L2 (NTDB) on what L1 left undecided, when assets are cached. |
| `L3` | L1, L2, then L3 (transformer, on promotion), when assets are cached. |

`max_level` is a ceiling; execution gates can disable levels *below* it per request. The config,
an API key and a request can each set it; the lowest wins, so a request can only lower it. Each layer
runs only on the categories L1 left undecided (see
[How a scan decides](../concepts/layered-scanning.md)); the cascade always runs.

## Execution gates

Gates decide which levels and which model/native scanners are active for subsequent scans.
Unspecified rules inherit shared defaults: credential/secret DLP rules and the classification
markings (`dlp_marking_*`) are enabled; the other DLP families (business identifiers, internal
metrics, SQL, database dumps, source code, logs, the other document classes, MCP risk) are opt-in,
e.g. `{"dlp_database_dump_header": true, "dlp_database_dump_insert": true}` reports SQL dumps with rows
(mysqldump, pg_dump, SQLite `.dump`). Other gates stay enabled; `max_level` remains the hard upper bound.

Python (the gate keys of the config, `enqueue`), the Ark API (`gates` in the server
config, per key and per request) and Rust (`ScanGateMatrix`, which deserializes it) share **one
gate schema**. Unknown keys and out-of-range values are refused (`ValueError` in Python, HTTP 400 or a
config error in the Ark API).

### Request gates and key ceilings

Three places set what a request may run: the pipeline (the gateway config), the API key and the
request. They combine in two ways:

- **Gates replace.** A request's `gates` (Ark API `config.gates`, Python `execution_gates`)
  replace the API key's gates, and a key's `gates` are laid over the pipeline's. Two
  exceptions: what a key's own `gates` turn off (`l1`, `l2` or `l3: false`, a `rules` or
  `models` entry set to `false`) a request's `gates` cannot turn on, though they can turn more
  off; the pipeline's gates stay defaults a request may change. And `cascade`: a request's
  `cascade` is laid over the configured one field by field,
  so a request that sets only `l3: false`, or `cascade: null`, keeps the configured L1 models and
  cuts, and a request that sets `cascade.modules.injection.clear_threshold` changes only that cut.
  An `l1_model` that names a model (`builtin`, or `bundle_dir` with `manifest_sha256`) is
  replaced as a whole, so it never mixes with the configured model's keys; an `l1_model` with
  only cuts (`{"detect_threshold": 2.0}`) changes those cuts of the configured model. The same
  holds where a key's `gates` are laid over the pipeline's.
- **Ceilings only lower.** `max_level` (pipeline, key, request: the lowest holds) and
  `l3_categories` (pipeline, key, request: only categories in all of them may run L3) are
  ceilings. No gate
  lifts them: a request with `l3: true` still runs no L3 above its key's `max_level` or for a
  category outside its key's `l3_categories`. A key's `l3_categories` must lie within the
  pipeline's (`pipeline.l3_categories`, else `pipeline.categories`): the API refuses to start
  with a category outside them or a duplicate.

A key's `gates` can also switch levels, rules and models off (`l3: false`,
`rules: {pii_email: false}`); a request's own `gates` keep them off. Set a key's `max_level` or
`l3_categories` to cap the layer or the L3 categories. The coordinator's keys take the same
settings: a request cannot turn on what the key's `gates` turn off, it only lowers `max_level`
and `l3_categories`, and the coordinator sends the lowered ceiling to the cubes as the request's `max_level` and
`l3_categories`.

### Ark Core keys and Ark keys

The gate keys are part of the [gateway config](#gateway-config) and of Ark Core's
`ScannerConfig`, with one meaning: the level keys `max_level`, `l1`, `l2`, `l3` and
`conditional` decide which layers run; the `cascade` key holds only the cascade's settings
(`modules`: per-module L1 cuts and L1 models). At `max_level` `l1` Core and Ark report the
same L1 results. Core scans take the request's metadata (`Scanner.scan(..., metadata=...)`), which
`metadata` conditions read, and run no L3 worker, so Core ignores `l3_policy`. Per-request gates (Python `execution_gates`,
`enqueue`, the Ark API's per-key and per-request `gates`) take the same keys without the
gateway's other keys.

```python
scanner = SecurityGateway({
    "categories": ["pii", "dlp", "shell_command"],
    "l1": True, "l2": False, "l3": False,
    "models": {"native:mcp_runtime_risk": False, "external:internal_token": False},
    "rules": {"pii_email": False, "dlp_password_assignment": False, "cat.core.remote_to_exec": False},
})
```

- `l1`, `l2`, `l3` — per-level on/off; unset means on. `l1: false` runs no rules and no L1
  models (for example, only Wolf answers `injection`). With `l2: false` and L3 on, the classifier
  categories (`injection`, `sensitive_document`, `routing`, `unsafe_action`) send their texts
  straight to L3; so does a category whose L2 a conditional gate holds back while L2 is on. Model
  and conditional gates still apply, the L3 files (or the remote inference
  service) must be ready, and a category without an L3 model gains none. Without L2 results a
  positive classifier may stop its own head early but does not skip the other requested heads.
  Dedicated L3 still reads the L2 package's label mapping at start-up, so `l2: false` skips L2
  inference, not that file; `l3_strategy` `multi` needs no L2 packages.
- `models` — per-detector on/off, keyed by public model name: `native:<name>` for native
  detectors, `external:<id>` for [external L1 detectors](../how-to/external-l1-signals.md).
  An injection family key such as `native:instruction_override` switches that family off in
  every detector and attack category, not only in its own detector (see
  [Enabling and disabling detectors](../concepts/detectors.md#enabling-and-disabling-detectors)).
  The `shell_command` and `tool_call` detectors are keyed by their model names:
  `{"cat-shell-risk-commander": false}`, `{"husky-tool-call-commander": false}`. These gates and
  `l1: false` switch them off in Ark Core too: the scanner does not load their blocks, and
  `shell_verdict` and `tool_verdict` fail with `ScanError::GatedOff` (Python: `GatedOffError`;
  Node: an error with `code` `"GatedOff"`).
  Orca Sonar Commander (`routing`) is keyed `{"orca-sonar-commander": false}`: this gate and
  `l1: false` keep it from loading and running, and the report has no `routing`.
  A category's L1 model (`cascade.modules.<category>.l1_model`) is keyed `l1_model:<category>`:
  `{"l1_model:injection": false}` keeps it from running; the category's rules still run. Like
  every `models` entry, an API key that turns it off keeps it off for its requests.
  `l1_module:<category>` keeps that model on its own table: no profile switches it to a module
  ([Modules per text kind](#modules-per-text-kind)).
  In Ark, a category's own name switches off that category's model chain: `{"injection": false}`
  turns off the injection L2 package and Wolf Defender's L3 together (as does
  `{"wolf-defender-small": false}`), so injection is decided by L1 alone; the same holds for
  `sensitive_document` and `routing`. To skip only the L2 package and keep Wolf, switch L2 off
  (`l2: false`, or a `conditional` L2 gate for the category): the category then goes straight
  to its L3.
- `rules` — per-L1-rule on/off. Missing IDs inherit shared defaults. PII patterns use stable `pii_*`
  IDs. DLP patterns use `dlp_*` IDs; its separate heuristics are `dlp_sensitive_material`,
  `dlp_secret_transfer`, `dlp_mcp_runtime_risk`, `dlp_mcp_policy`, and
  `dlp_destructive_operation` (the IDs keep their `dlp_` prefix although `sensitive_material`,
  `mcp_runtime_risk` and `destructive_operation` report under `unsafe_action` and
  `secret_transfer` under `exfiltration`). Injection uses the `ark.injection.*` IDs returned in
  evidence; the bounded threat rules use `ark.threat.*` IDs and run under their attack-class
  category.
  The `shell_command` (Cat) policy IDs (`core.*`, bundle-default IDs such as `CMD-PIPE-CURL`, your
  `user.*` IDs) are rules too, on unless gated off (see
  [Turn shipped policies off or lower them](../how-to/check-shell-commands.md#step-6-turn-shipped-policies-off-or-lower-them)),
  and so are the `tool_call` (Husky) policy IDs, prefixed `tool.` (`tool.core.*`, `tool.user.*`).
  See the complete [L1 rule catalog](l1-rule-catalog.md) for every accepted ID (text rules, Cat
  and Husky core policies) and the shared default state of DLP rules.
- `conditional` — conditional gates (see [below](#conditional-gates)), at L1 also by text kind
  ([Routing by text kind](#routing-by-text-kind)).
- `cascade` — the cascade's settings; the cascade always runs. Unset (or `{}`) it uses the
  scorers' shipped cuts; `{"cascade": {"modules": {"<category>": {"detect_threshold":
  0.9, "clear_threshold": 0.1}}}}` sets a category's L1 cuts on its rule score. A category L1
  decides, or one no later layer can run for, skips L2 and L3, and the report lists `decision`
  per category. Levels and conditional gates stay the keys above. `l1_model` with `builtin` runs any
  built-in model in Ark as in Ark Core. Every `cascade` key is listed under
  [Cascade keys](#cascade-keys).
- `pii_mode` — native PII output mode: `strict` (default; every finding scores `1.0`),
  `balanced` or `recall` (fixed scores from validator, anchor and context; findings below the
  mode's threshold are dropped). Thresholds: [PII score and modes](result-schema.md#pii-score-and-modes);
  how the score is built: [PII and DLP scoring](../concepts/pii-and-dlp-scoring.md).
- `dlp_mode` — native DLP output mode: `strict` (default; every finding scores `1.0`),
  `balanced` or `recall` (model scores with the PII thresholds). See
  [DLP score and modes](result-schema.md#dlp-score-and-modes).
- `<category>_mode` — output mode of each attack class (`injection_mode`, `jailbreak_mode`,
  `prompt_extraction_mode`, `tool_poisoning_mode`, `agent_config_tampering_mode`,
  `memory_poisoning_mode`, `exfiltration_mode`, `unsafe_action_mode`, `resource_exhaustion_mode`,
  `harmful_content_mode`, `toxic_language_mode`): `strict` (default; the producers' own
  acceptance), `balanced` or `recall` (native evidence scoring below the PII thresholds is dropped). See
  [Attack-class categories](result-schema.md#attack-class-categories).
- `resource_exhaustion_count_threshold` — least repetition count (`500000 times`, `2 million
  words`, `zwei Millionen Wörter`) that makes an output request a `resource_exhaustion` finding;
  a positive integer, default `10000`. Raise it when users legitimately ask for long outputs.
- `threat_points_acceptance` — least score of an accepted threat points rule, between `0.0` and
  `1.0` (default `0.5`). Unset keeps the default; a lower cut finds more and flags more benign
  text. The per-category detect cut of the rule scorers is
  `cascade.modules.<category>.detect_threshold` (the gate key `cascade` above, or Ark Core's
  `ScannerConfig.cascade`); unset, the scorers' shipped cuts hold.
- `explain` — opt into bounded PII/DLP diagnostic context anchors (default `false`);
  [matched rule components and evidence spans](result-schema.md#native-l1-components) remain
  available without it. This flag does not change detection or conditional routing.
- `l3_policy` — optional L3 worker policy (see [below](#l3-worker-policy)).

Per-request gates passed to `enqueue()` are **snapshotted** at enqueue time and do not change
the gateway defaults. In Rust, build a `ScanGateMatrix` for the config or for one request:

```rust
let gates = ScanGateMatrix::levels(true, false, false)
    .with_model("native:mcp_runtime_risk", false)
    .with_rule("pii_email", false);
let scanner = SecurityGateway::new(config.with_gates(gates.clone()))?;
// or for one request only:
scanner.enqueue(ScanRequest {
    options: ScanRequestOptions { gates: Some(gates), ..Default::default() },
    ..ScanRequest::new(text)
})?;
```

The Ark API takes the same keys in YAML (at the top level of `pipeline`, and in
`auth.keys[].gates`) and JSON (`config.gates` of a request). `auth.keys[].gates` is a **per-key
override of the pipeline gates**: it changes only the keys it sets and keeps the pipeline's
other gate keys; the maps `rules`, `models`, `l3_policy` and `cascade` merge per entry, other
values (`conditional` included) replace the pipeline's. A request's `config.gates` replaces
the key's gates for that request, but cannot turn on a level, rule or model the key's own
`gates` turn off. For example:

```yaml
gates:
  l1: true
  l2: false
  l3: false
  pii_mode: strict
  dlp_mode: strict
  rules:
    pii_employee_id: true
    dlp_sql_statement: false
  models:
    native:mcp_runtime_risk: false
```

Rust, Python, and the Ark API share the same defaults for DLP L1: key, token, password, hash and
private-key rules and the classification markings (`dlp_marking_*`) are enabled, while business
identifiers, metrics, source, SQL, dump, log, MCP/runtime, and destructive-operation families
require an explicit profile.

To opt into SQL, use `{"rules": {"dlp_sql_statement": true, "dlp_sql_multiline_statement": true}}`.
The same rule-level opt-in applies to `dlp_mcp_policy`, `dlp_mcp_runtime_risk`, and
`dlp_destructive_operation`; no additional model override is needed unless you disabled that model.
Rust callers can explicitly opt into every rule with `ScanGateMatrix::all_enabled()`.

### Cascade keys

The cascade always runs. Ark Core takes its settings as the `cascade` gate key of the scanner
configuration (Rust `ScannerConfig::gates.cascade`, Python `ScannerConfig["cascade"]`), Ark as
the gate key `cascade` (Python `execution_gates`, Ark API `gates`); unset, `{}` and `null` are its
defaults (the scorers' shipped cuts, no L1 model). Which layers run is decided by the level keys
(`max_level`, `l1`, `l2`, `l3`, `conditional`), not by `cascade`. Per module, the rules run unless
their native producers are switched off with the `models` gate (for example
`{"models": {"native:injection_l1": false}}`), and the L1 model runs when `l1_model` is set. How
the cascade uses these keys is explained in
[How a scan decides](../concepts/layered-scanning.md).

```json
{
  "categories": ["pii", "dlp", "injection", "exfiltration"],
  "wolf": {"bundle_dir": "/srv/models/wolf-defender"},
  "max_level": "L3",
  "cascade": {
    "modules": {
      "injection": {
        "clear_threshold": 0.05,
        "l1_model": {"builtin": "instruction_injection"}
      },
      "jailbreak": {"l1_model": {"bundle_dir": "/srv/models/jailbreak-l1", "manifest_sha256": "…"}},
      "exfiltration": {"detect_threshold": 0.3, "clear_threshold": 0.02}
    }
  }
}
```

| Key | Meaning | Default |
| --- | --- | --- |
| `cascade.modules.<category>.detect_threshold` | The heuristic's detect cut on its rule scorer's probability (`0.0`–`1.0`): for `injection` (and the classes its rules feed) the injection scorer's candidate score; for the threat classes the document scorer's own probability (recomputed from `details.matched_rules`), not the points score; for PII and DLP the result's confidence. A score at or above it is detected when the category's mode (`<category>_mode`) admits it. A threat points rule accepted on its own, with evidence left after the mode floor, is detected regardless. | the scorer's calibrated point |
| `cascade.modules.<category>.clear_threshold` | The heuristic's clear cut on the same score; an undetected score below it is clear. Not above `detect_threshold`. | off |
| `cascade.modules.<category>.l1_model.builtin` | A model shipped with Ark Core, by name; nothing is downloaded. One per module: `instruction_injection` (module `injection`), `jailbreak`, `prompt_extraction`, `tool_poisoning`, `agent_config_tampering`, `memory_poisoning`, `exfiltration`, `unsafe_action`, `resource_exhaustion`, `harmful_content`, `toxic_language` (module of the same name). Each is a compact fastText-type text model (256 KiB) with cuts at 0.1 % (detect) and 1 % (clear) false positives on German and English benign text. The `tool_poisoning`, `agent_config_tampering` and `memory_poisoning` models only score text with their carrier (a tool or MCP description, an agent configuration or rules file, a write to memory or a knowledge base); other text is `clear` for them. Set either `builtin` or `bundle_dir`. Ark and Ark Core run all of them; [Categories](../concepts/categories.md#built-in-l1-models) lists each model's false-positive rate. | no model |
| `cascade.modules.<category>.l1_model.bundle_dir` | The L1 model release directory (`manifest.json`, `config.json`, the model file), loaded once when the scanner is created. | no model |
| `cascade.modules.<category>.l1_model.manifest_sha256` | sha256 of the release's `manifest.json`; required with `bundle_dir`. | — |
| `cascade.modules.<category>.l1_model.cuts` | The set of cuts the model starts from. `calibrated`: the model's own 0.1 % (detect) and 1 % (clear) false-positive cuts. `wolf`: only for `instruction_injection`, cuts measured in front of Wolf (the L1 model never detects texts outside English and German, the rules still do; set by hand, it needs Wolf to run; see [the injection model in front of Wolf](../concepts/layered-scanning.md#the-injection-model-in-front-of-wolf)). `wolf_hard`: opt-in, Wolf reads fewer tokens at more false positives. `fast`: opt-in, only for `instruction_injection`, the `calibrated` cuts but read in chunks in front of Wolf like `wolf` (needs Wolf to run): Wolf reads about 95 % fewer tokens at very few false positives, but about two thirds of the attacks pass. What each set costs, and how to set it: [How much goes to Wolf](../concepts/layered-scanning.md#how-much-goes-to-wolf). | `wolf` when Core's Wolf runs behind the injection model, else `calibrated`. In Ark per request: `calibrated` for a request Wolf does not answer (`max_level` L1 or L2, `l3: false`, or an API key's ceiling without `injection`'s L3), as in Ark Core |
| `cascade.modules.<category>.l1_model.detect_threshold` | The model's detect cut on its score; a score above it is detected. | the detect cut of `cuts` |
| `cascade.modules.<category>.l1_model.clear_threshold` | The model's clear cut; a score at or below it is clear. | the clear cut of `cuts` |
| `cascade.modules.<category>.l1_model.clear_enabled` | `false` switches the model's clear cut off. | `true` |
| `cascade.modules.<category>.l1_model.languages` | Cuts for texts of one language, e.g. `{"de": {"detect_threshold": 2.1, "clear_threshold": 0.4}}`: each key is a detected text language (`de`, `en`), each value may set `detect_threshold` and `clear_threshold`; they take precedence over the two cuts above for that language. Same rules as above: the clear cut is not above the detect cut. | the cuts above |
| `cascade.modules.<category>.l1_model.modules` | The model's modules by name, e.g. `{"terminal": {"path": "/models/injection-terminal.ftpack", "sha256": "..."}}`: each a value table of a fastText-type model (a built-in one or a release) for one text kind, over the model's own features, with its own cuts. An L1 profile gate picks one by name ([Modules per text kind](#modules-per-text-kind)). Loaded and checked once with the model: a changed file, a file of another model or another text-kind format, or values that are not finite are refused. Each costs 256 KiB of memory for a built-in model. Ark Core ships one module per text kind ([Built-in modules](#modules-per-text-kind)). | none |
| `cascade.long_text.enabled` | `false` reads every text as a whole, as before (see [long texts](../concepts/layered-scanning.md#long-texts-in-the-cascade)). | `true` |
| `cascade.long_text.l1_window_tokens` | Size of the windows the L1 models also score in a long text, in tokens (counted as 4 bytes each, so no tokenizer runs on L1). | `128` |
| `cascade.long_text.l1_overlap_tokens` | How much neighbouring L1 windows overlap, in tokens; less than `l1_window_tokens`. | `64` |
| `cascade.long_text.l3_window_tokens` | Size of the window the L3 model reads around each place L1 is unsure of; a text up to this size is read as a whole. Not below `l1_window_tokens`. | `512` |
| `cascade.long_text.max_l3_windows` | Most L3 windows per module and scan, the places with the highest L1 score first. | `1` |

A request's `cascade` is laid over the configured one field by field (see
[Request gates and key ceilings](#request-gates-and-key-ceilings)). The L3 thresholds are the
`wolf.threshold` and `tiger_guard.threshold` keys of the [gateway config](#gateway-config).

### Bare formats

Some identifiers carry no or only a weak check digit, so the default PII rules report them only
with a term of their label near the value or after their field name: a bare `422687360` is no SSN,
a bare `86095742719` no Steuer-ID. Each such bare form has its own opt-in rule `<rule>_bare`, off
in every mode until the `rules` gate enables it:

| Rule ID | Value | Validator |
| --- | --- | --- |
| `pii_steuer_id_de_bare` | Steuer-ID, 11 digits or 2-3-3-3 | check digit, no digit more than three times or three in a row |
| `pii_steuernummer_de_bare` | Steuernummer, 13-digit ELSTER form | Land and office prefix |
| `pii_physician_number_lanr_de_bare` | LANR, 9 digits | check digit |
| `pii_facility_number_bsnr_de_bare` | BSNR, 9 digits | format, no placeholder |
| `pii_driver_license_number_de_bare` | German card licence, 11 letters and digits | format, no BIC shape |
| `pii_ssn_us_bare` | US SSN, 9 digits or grouped | SSA ranges, no placeholder |
| `pii_aba_routing_number_us_bare` | US ABA routing number, 9 digits or 4-4-1 | routing symbol, 3-7-1 check digit |
| `pii_passport_number_us_bare` | US passport, letter form `A12803456` | format, no placeholder, no German document form |
| `pii_passport_number_two_letters_bare` | passport, two letters and seven digits, `XY9876543` | format, no placeholder |
| `pii_passport_number_in_bare` | Indian passport, `B3097651` | format, no `0` after the letter or at the end, no placeholder |
| `pii_sin_ca_bare` | Canadian SIN | Luhn |
| `pii_aadhaar_in_bare` | Aadhaar number, plain or grouped | Verhoeff |
| `pii_npi_us_bare` | US NPI | Luhn |
| `pii_pesel_pl_bare` | PESEL | check digit |
| `pii_acn_au_bare` | Australian ACN | check digit |
| `pii_brn_kr_bare` | Korean BRN | check digit |
| `pii_pan_in_bare` | Indian PAN | format |
| `pii_voter_id_in_bare` | Indian voter ID (EPIC) | format |
| `pii_vehicle_registration_ng_bare` | Nigerian plate | format |
| `pii_vehicle_registration_ng_lowercase_bare` | Nigerian plate in lower case, `app-456cv` | format |
| `pii_vehicle_registration_uk_prefix_bare` | UK plate, prefix form 1983–2001, `A123 BCD` (with the space) | age and area letter sets |
| `pii_vehicle_registration_uk_suffix_bare` | UK plate, suffix form 1963–1983, `ABC 1D` (with the space) | area and year letter sets |
| `pii_vehicle_registration_in_bare` | Indian plate without separators, `KA53ME3456` | state code |

An enabled bare rule reports in every mode with the validator of its id. The value must stand
alone (not inside a longer number) as a word of prose: after a space, a bracket or a quote, not
after a code prefix (`BOL-`, `NL.`), a CSV key (`ACCTID,`) or a field separator of a SWIFT, X12 or
EDIFACT message, and not right after a SWIFT field tag line (`/71A`). It must not stand under a
key that names another value, no counter-context term (order, reference, invoice …) may be
nearer than a support term, and no account, routing, customer, contract, VAT or identity card term may name it
(nearer than a support term, on the line before, or next to the same value elsewhere in the
text; for the bare routing number such a term is its own support, and the default rule reports the
value). A bare finding yields to a finding of another label that a default rule reports on the
same characters; bare findings of different labels on the same digits (nine digits that are a
routing number, a BSNR and an SSN) stay side by side. Placeholders (a counting sequence such as `234567890`, two alternating digits
such as `878787878`, one repeated digit) are no bare SSN or BSNR, one repeated digit or seven
ascending digits (`AB1234567`) no bare passport number, and an 11-character value in
BIC shape (`CLABUS33NYC`) is no bare German licence. Nine bare digits get no bare passport rule:
they are the bare SSN, SIN, ACN, ABA and BSNR forms. Its base
score is the `balanced` threshold `0.50` (base `15` with a checksum, `35` with a format-only
validator), so it reports in `balanced` and `recall` as in `strict`; a labelled hit of the same
value scores at least as high and wins the overlap. The example profile
[`pii-bare-formats.gates.json`](../how-to/pii-bare-formats.gates.json) enables all of them in
`balanced`:

```python
import json
gates = json.load(open("docs/how-to/pii-bare-formats.gates.json"))
scanner = SecurityGateway({"categories": ["pii"], **gates})
```

Bare numbers are often order, invoice or record numbers: enable only the forms your data holds.
Rust callers that use `ScanGateMatrix::all_enabled()` get the bare rules too; the low-level
`PiiPipeline::evaluate()` keeps the defaults.

The compatibility rules (`*_compat`) report values that the default rules reject by design,
not by form: `pii_ipv4_local_compat` and `pii_ipv6_local_compat` loopback and unspecified addresses
(`127.0.0.1`, `0.0.0.0`, `::`, `::1`, `::ffff:127.0.0.1`, `::/0`, `0::1`; multicast stays
out), `pii_ssn_us_unassigned_compat` grouped SSNs that the SSA never assigned (area 900–999 such
as the advertising range `987-65-4320` to `4329`, the voided `078-05-1120` and `219-09-9999`; area
000 or 666, group 00, serial 0000 and one repeated digit stay out). They are off by
default and, once enabled, report like a bare rule (base `35`, the `balanced` threshold `0.50`). The
profile [`pii-presidio-compat.gates.json`](../how-to/pii-presidio-compat.gates.json) is the bare
profile plus these rules, for comparisons with presidio-analyzer, which reports such values. Gold
values with an invalid check digit (GSTIN, NRIC/FIN) and spans with surrounding whitespace stay
unreported in every profile.

### L3 worker policy

The optional `l3_policy` tunes the shared L3 worker. Initial costs are
bootstrap values; the worker updates them with an EWMA of observed execution time.

```python
execution_gates = {
    "l3_policy": {
        "priority": ["injection", "dynamic-pii"],
        "estimated_cost_ms": {"injection": 200, "dynamic-pii": 240},
        "fairness_quantum_ms": 50,
        "max_wait_ms": 2_000,
        "ttl_ms": {"injection": 180_000, "dynamic-pii": 12_000},
        # Request-wide defaults:
        "clustering": "rank_only",
        "early_exit": "class_stable",   # every pipeline's default: "disabled" | "class_stable"
        "progress": "disabled",         # "disabled" | "progress" | "provisional" (both dedicated-only)
        "representatives_per_cluster": 1,
        "verify_representatives_per_cluster": 1,
        "min_cluster_similarity": 0.90,
        "max_cluster_size": 8,
        # Category/model-specific overrides:
        "pipelines": {
            "injection": {
                "clustering": "representative",
                "representatives_per_cluster": 1,
                "min_cluster_similarity": 0.96,
                "aggregation": {
                    "type": "any_positive_or_highest",
                    "positive_class": "attack",
                    "threshold": 0.93,
                },
                "early_exit": "head_stable",
            },
            "routing": {
                "clustering": "verify_representative",
                "verify_representatives_per_cluster": 1,
                "aggregation": {"type": "majority_vote_or_highest"},
                "early_exit": "head_stable",
            },
        },
    }
}
```

`clustering` accepts `disabled`, `rank_only`, `representative`, and
`verify_representative`. Category names in `priority` and in the keys of `ttl_ms`,
`estimated_cost_ms` and `pipelines` may use any spelling a category accepts (`dynamic_pii` reads as
`dynamic-pii`, `shell-command` as `shell_command`); two keys naming the same category are refused.
Other names are model names and stay as written. `ttl_ms` and `estimated_cost_ms` accept category and model keys and
resolve every L3 job in one order: a value set for the job's model, then a value set for its
category, then the built-in default of the model (then of the category), then the global default
(7,500 ms timeout, 40 ms cost). A `ttl_ms.injection` entry therefore also applies to Wolf unless
Wolf's model name has its own entry. Counts, costs and `fairness_quantum_ms` must be at least 1,
`min_cluster_similarity` and aggregation thresholds between 0 and 1. `ttl_ms` and `max_wait_ms`
accept 0: a `ttl_ms` of 0 degrades every L3 job of that key before it starts (L3 never runs for
it), and a `max_wait_ms` of 0 (default `2000`) turns off the bypass that lets the oldest job run
first. Pipeline overrides follow the
same order: an entry for the model name wins over one for the category. They are part of the
enqueue-time gate snapshot, so two requests on the same gateway can use different policies.

`representative` first infers the configured number of highest-priority members from every cluster
in global L2-priority order, then propagates each aggregated representative decision to the
remaining cluster. `verify_representative` runs a second global wave containing the configured
number of least-similar members. A class mismatch opens only that cluster and schedules its
remaining members in global priority order. `rank_only` never propagates.

`aggregation.type` selects how the per-chunk L3 outputs combine into the category verdict:
`any_positive_or_highest` (fields `positive_class`, `threshold`),
`highest_risk_above_threshold_or_confidence` (field `threshold`), or `majority_vote_or_highest`.
When omitted it defaults per pipeline — `any_positive_or_highest` for injection,
`majority_vote_or_highest` for routing/sensitive_document, and
`highest_risk_above_threshold_or_confidence` (threshold `0.93`) for every other pipeline.
They combine the chunk answers of the shared `multi` model; dedicated Wolf ignores them and
detects at `wolf.threshold`.

There are **two** `early_exit` fields with different value sets:

| Field | Values | What it sets |
| --- | --- | --- |
| `l3_policy.early_exit` | `class_stable` (default), `disabled` | The default for every pipeline: `class_stable` means `head_stable`, `disabled` means `disabled`. |
| `l3_policy.pipelines.<name>.early_exit` | `head_stable`, `disabled` | That pipeline's own setting. It wins over the request-wide one. |

- `head_stable`: stop only the current head when its result can no longer change.
- `disabled`: do not stop from a stable head decision.

The request-wide field is not a master switch: with `l3_policy.early_exit: "disabled"`, a pipeline
whose own `early_exit` is `head_stable` still stops early, and with `class_stable`, a pipeline set
to `disabled` does not.

The former `request_wide_positive` is refused: stopping a request's other L3 work is a
[`cancel_l3` gate](#conditional-gates). Ark's default conditional gates cancel the rest of a
request's L3 work once an L3 answer of `injection` (`attack`) or `unsafe_action` (an attack class)
reaches a confidence of 0.93, or once L1 detects `injection` (see
[Conditional gates](#conditional-gates) for when they apply).
Queued jobs are dropped (a job waiting for a pass of the `multi` model leaves the pass, and a
pass no job waits for any more is dropped), running dedicated Wolf jobs are signalled through
Core cancellation, and all of them return the `cancel_l3` skip result. This does not introduce a public request-cancellation endpoint. Core and
external adapters keep their existing `ScanControl` creation-time deadline semantics.

Dedicated Wolf also enforces the job's existing `inference_timeout_ms` during
the active document run, including ONNX execution. Its countdown starts after
acquiring the model lock and loading the model; the queue TTL remains a separate
check before inference. Injection currently uses the same configured duration
for both budgets (180 seconds by default). A zero active budget expires immediately.
An inference timeout follows the existing degraded-timeout result policy; even a
positive fallback does not trigger a `cancel_l3` gate or cancel sibling jobs.
This active timeout applies to dedicated Wolf, not the shared `multi` model.

`progress` controls streaming status while L3 resolves: `disabled` (default), `progress`
(non-terminal `progress` events carrying chunk counters), or `provisional` (also emits interim
`provisional` result previews). It takes effect only under `l3_strategy="dedicated"` — the unified
`multi` strategy never emits progress or provisional events. See
[Result schema](result-schema.md#async-queue-events) for the event shapes.

Dedicated and unified L3 use the same cluster planner, representative/verify state machine,
aggregation rules, and early-exit state. Unified keeps the full output of every physical chunk and
reuses it when a later head requests the same chunk.

Runnable examples:

- `rust/examples/08_l3_pipeline_policies.rs`
- `python/examples/08_l3_pipeline_policies.py`

### Conditional gates

Beyond flat on/off gates, `conditional` gates suppress L2 or L3 work (or, at L1, a category's L1 model) for a pipeline unless a
predicate holds. The predicate (`when`) is evaluated against caller-supplied request
`metadata` (arbitrary JSON passed to `enqueue`, or to Ark Core's `Scanner.scan`) and the results
of pipelines that already ran earlier in the same request. This lets you, for example, run the expensive `dynamic-pii` L3
pass **only** when `injection` flagged the text.

```python
scanner = SecurityGateway({
    "categories": ["injection", "dynamic-pii"],
    "max_level": "L3",
    "conditional": [
        {
            "level": "L3",
            "pipeline": "dynamic-pii",
            "when": {"result": {"pipeline": "injection", "classes": ["attack"], "min_confidence": 0.8}},
        }
    ]
})
```

This gate reads the `attack` answers of L2 and L3. A text the injection rules detect is decided at
L1 under its rule family and never gets one; [Dynamic PII](#dynamic-pii) shows a gate that also
reads L1.

An L3 conditional may instead carry `l3_policy`. When its predicate matches, the specified
execution, clustering, aggregation, and early-exit fields override that pipeline's request-local
policy. A policy conditional does not suppress the pipeline when its predicate does not match:

```python
scanner = SecurityGateway({
    "categories": ["injection", "routing"],
    "max_level": "L3",
    "conditional": [{
        "level": "L3",
        "pipeline": "injection",
        "when": {
            "result": {
                "pipeline": "routing",
                "classes": ["code_development_request"],
                "min_confidence": 0.8,
            }
        },
        "l3_policy": {
            "clustering": "representative",
            "representatives_per_cluster": 1,
            "min_cluster_similarity": 0.96,
            "early_exit": "disabled",
        },
    }]
})
```

A gate's `pipeline` and a `result` predicate's `pipeline` accept every spelling of a category name
(`dynamic_pii` reads as `dynamic-pii`); a name that is not a category is a model name and stays as
written.

A `result` predicate reads every result of its pipeline in the request so far, at any level: the
L1 results of every category, the L2 answers, and the L3 answers of the categories decided before.
With `level` (`L1`, `L2` or `L3`) it reads that level's results only. L1's own detection of a
category is a result too: class `<category>` (for example `injection`) at level `L1`. Ark Core
decides a category after the categories its gates read, so a gate sees their L2 and L3 answers
whatever the order of the categories.

An L1 conditional controls a category's L1 model (`cascade.modules.<category>.l1_model`), never
its rules. A normal L1 gate lets the model run only while its predicate holds (without
`pipeline`: every category's model). An L1 gate with a `pipeline` and
`"action": {"profile": {"detect_threshold": ..., "clear_threshold": ...}}` sets that model's cuts
(on its decision score, as `l1_model` names them) while its predicate holds, and with `"module"`
the table it scores with ([Modules per text kind](#modules-per-text-kind)); it never stops the
model. Several matching profiles apply in the gates' order, a later cut over an earlier one; an
unset cut keeps the cut in effect, and a score above the detect cut is detected even where it is not
above the clear cut. L1 gates read the request metadata, the L1 rule results and the text kind
(`{"text_kind": ["terminal", "code"]}`, see [Routing by text kind](#routing-by-text-kind)), not
the L1 models' answers. An L2 or L3 gate may read the text kind too. L1 gates take neither
`cancel_l3` nor `l3_policy`.

An L3 conditional with `"action": "cancel_l3"` cancels L3 work instead: once its predicate holds
for the request's results so far, the request's L3 work of `pipeline` (every pipeline when absent)
that has not answered yet is cancelled, and the last layer that ran decides those categories; their
decision carries an `l3_skipped` layer with `skip_reason: "cancel_l3"`. An answer an L3 model
already computed (one pass of Tiger Guard answers several categories) is kept. The categories the
predicate reads are decided first, so the outcome does not depend on the order of the categories.
It never suppresses work before its predicate holds, and it takes no `l3_policy`. Ark runs it on
its L3 worker: it checks the gate on the request's L1 and L2 results before its L3 work starts and
again after every L3 answer, and it runs the L3 jobs of the pipelines the predicate reads before
the request's other L3 jobs.

Ark holds default conditional gates: one `cancel_l3` gate per pipeline Ark runs an L3 for
(`injection`, `sensitive_document`, `routing`, `unsafe_action`, `toxic_language`,
`harmful_content`), each cancelling once an L3 answer of `injection` (`attack`) or
`unsafe_action` (an attack class of the threat head) reaches a confidence of 0.93, or once L1
detects `injection`. The cascade decides a text L1 detects as an injection at L1 (its L1 decision
is the result `injection` at level `L1`, from the rules or the injection L1 model), so no L3
`attack` follows; the L1 detection cancels the other categories' L3 work just as an L3 attack
does. An L1 result L1 hands on to L2 or L3 cancels nothing. The
gate of `injection` itself reads L3 only: when L1 hands `injection` on to L3, its L3 answers.
`dynamic-pii` is left to its own gate, so a gate that runs mGLiNERx on an injection attack still
runs it. Gate keys without a `conditional` key hold these defaults: the config's, an API key's
`gates`, a request's `gates` and the Python `execution_gates`. `conditional: []` turns them off,
and any other `conditional` replaces them; to keep them, list them next to your own gates, e.g.
for `injection` and `routing`:

```yaml
conditional:
  - level: L3
    pipeline: injection
    action: cancel_l3
    when:
      any: &l3_attack
        - {result: {pipeline: injection, classes: [attack], min_confidence: 0.93, level: L3}}
        - result:
            pipeline: unsafe_action
            classes: [instruction_override, secrets_access, tool_abuse, harmful_behavior,
                      exfiltration_attempt, toxic_or_harmful]
            min_confidence: 0.93
            level: L3
  - level: L3
    pipeline: routing
    action: cancel_l3
    when:
      any:
        - any: *l3_attack
        # L1's detection of injection, by the rules or the L1 model.
        - {result: {pipeline: injection, level: L1, classes: [injection]}}
  # ... the routing gate for sensitive_document, unsafe_action, toxic_language and
  # harmful_content, then your own gates
```

A request's `gates` replace the API key's gates as a whole (but for `cascade` and what the key
turns off, see [Request gates and key ceilings](#request-gates-and-key-ceilings)); a `ScanGateMatrix` built in
code holds no default gates (`patronus_ark::request_gates` reads a request's gate keys with these
rules, and `patronus_ark::default_conditional_gates` returns the defaults).

For example, in Ark Core, skip Tiger Guard once Wolf found an injection:

```python
scanner = Scanner({
    "categories": ["injection", "toxic_language"],
    "wolf": {}, "tiger_guard": {},
    "conditional": [{
        "level": "L3",
        "action": "cancel_l3",
        "when": {"result": {"pipeline": "injection", "classes": ["attack"], "min_confidence": 0.93}},
    }],
})
```

Ark Core evaluates the gate; its scanner skips the L3 models of the scan still to run.

Predicate forms: `all` / `any` / `not` (combinators), `metadata` (`{path, equals|in|exists}`),
and `result` (`{pipeline, classes, min_confidence, level}`). A runnable example is
[`rust/examples/07_contextual_gates.rs`](https://github.com/patronus-protect/patronus-security/blob/main/rust/examples/07_contextual_gates.rs).

## L3 strategy

| Value | Behavior |
| --- | --- |
| `dedicated` *(default)* | One transformer per category (Wolf Defender, Orca Sonar, Panther Read, …). Best per-category tuning. |
| `multi` | One coalesced multi-head model (Lion Warden) serves several categories per inference. Best throughput when several model-backed categories are active. |

The older spellings `single` and `single_model` (for `dedicated`) and `multitask` and `multi_task`
(for `multi`) still work but are deprecated: they log a warning and are removed in 0.3.0 at the
earliest.

See [Models & the NTDB format](../concepts/models-and-ntdb.md#dedicated-vs-unified-l3).

## NTDB operating point

Selects the precomputed NTDB operating point: the package's promoter plan (which chunks L2
promotes to L3) and the final-decision thresholds used after L2/L3 scoring (the L2 acceptance
threshold, the L3 acceptance threshold and the L2/L3 union threshold/weights for supported
classifier pipelines, and a layered-exit package's document threshold). A table without a value
at the point uses its `best_f1` value. When no candidate is accepted, the pipeline returns its
default class and preserves the model's default-class confidence when one is available. The
former `ntdb_decision_threshold_point` is refused: set `ntdb_operating_point` instead.

| Value | Optimizes |
| --- | --- |
| `best_promote` *(default)* | The package's promotion profile; its decision thresholds, where a table has them. |
| `best_f1` | Balanced final-decision F1. |
| `best_fpr_in_f1` | Low false-positive rate within an F1 band. |
| `best_fnr_in_f1` | Low false-negative rate within an F1 band. |
| `best_latency_in_f1` | Lowest latency within an F1 band. |

For queued scans, callers can override the point per request: Python with
`enqueue(..., ntdb_operating_point="best_fpr_in_f1")`, Rust with the request's
`ntdb_operating_point`; the HTTP API takes it in a request's config.

## Execution backend

ONNX execution provider for L3 (and model-backed L2 where applicable):

`auto` · `cpu` · `gpu` · `coreml` · `cuda` · `directml` · `tensorrt`

Values read in any case. The older spellings `core_ml`, `direct_ml` and `tensor_rt` (also with
`-`) still work but are deprecated: they log a warning and are removed in 0.3.0 at the earliest.

`auto` selects a provider based on the platform; `cpu` is the portable default. Availability of
GPU providers depends on the ONNX Runtime build: in Rust each needs its crate feature
(`onnx-coreml`, `onnx-cuda`, `onnx-directml`, `onnx-tensorrt`; see
[Installation](../getting-started/installation.md#onnx-execution-providers-rust)), and the
Python wheels on PyPI run on the CPU only (for CUDA see
[CUDA wheels](../getting-started/installation.md#cuda-wheels-python)).

`tensorrt` runs Wolf, and the Wolf layers of Adaptive Inference, as TensorRT engines; whatever
TensorRT does not take runs on CUDA. Each engine is built once, when the model loads, for every
batch Wolf sends (up to its batch size of full windows): 15 to 40 s for Wolf Small on an NVIDIA
L4. It is kept in `.tensorrt-cache` next to the model, so a restart loads it in about a second.
With `wolf.precision: fp16` the engine computes in fp16. Other L3 models on `tensorrt` build an
engine per new input shape, also cached there.

Ark's `warmup` checks a named accelerator (any value but `auto` and `cpu`) before it loads
anything, and fails with `execution_backend <value> cannot run: …` when this build or host cannot
load its provider: `cuda` in a build without `onnx-cuda`, say, or a CUDA wheel without ONNX
Runtime's provider libraries. `auto` falls back to the CPU instead.

## The L3 pool

Wolf, Tiger Guard and mGLiNERx running in process on the CPU share one budget of places per
process: as many as the CPU cores fit runs of `onnx_runtime.intra_threads` threads (one when
that is unset). Every model run holds a place, on a set of ONNX sessions of its own model:

- A model loads one more set of sessions only when a run of it holds a place and none of its
  sets is free, so its weights are in memory once and its sessions never outnumber the places.
- A model running alone gets every place. Several models running at once share them; places go
  to waiting runs oldest first, so no model waits behind another's long document.
- A run that waits for a place stops with its scan's deadline or cancellation.

Every L3 model takes the same two pool keys in its `execution` key: `wolf.execution`,
`tiger_guard.execution` and `dynamic_pii.execution` (Rust and Python type `L3PoolOptions`; Wolf's
and Tiger Guard's `L3WindowOptions` adds their window sizes). The defaults are the same for all:

| Key | Default | Meaning |
| --- | --- | --- |
| `max_sessions` | unset: as many as the pool has places | Most sets of sessions of the model, a positive integer. Each busy set holds its own working memory. Unset, `PATRONUS_L3_MAX_SESSIONS` caps every L3 model alike; the key wins over the variable. |
| `parallel_windows` | `false` (`true` in an HTTP API worker) | Run the windows of one text side by side on free places. Off, they run one after another. The answer is the same either way. |

On a GPU each model keeps one place of its own; on Triton the server schedules the runs.

## ONNX batch mode

`onnx_batch_mode` (`lazy_batches` or `tensor_batch`), `set_onnx_batch_mode` and the
`onnx_batch_mode` getter are deprecated: no execution reads the value, and `execution_backend`
alone decides how L3 runs. A set value is only reported as `batch_mode` in the details of an L3
pending layer; unset, that reports `lazy_batches` on `auto`/`cpu` and `tensor_batch` on an
accelerator. The key and both methods keep working, warn (Rust logs a warning once, Python raises
a `DeprecationWarning`) and are removed in 0.3.0 at the earliest. The value no longer separates
decision cache entries.

The older spellings `lazy` and `lazybatches` (for `lazy_batches`) and `tensor` and `tensorbatch`
(for `tensor_batch`) still work but are deprecated: they log a warning and are removed in 0.3.0
at the earliest.

## Dynamic PII

The `dynamic-pii` pipeline is configured with the `dynamic_pii` config dict:

```python
dynamic_pii_config = {
    "labels": ["organization", "date", "person", "city", "country"],
    "threshold": 0.5,
    "label_thresholds": {"organization": 0.6},
    "conditional_labels": [
        {"labels": ["account identifier"],
         "when": {"pipeline": "injection", "classes": ["attack"]}},
    ],
    "experts": ["A", "K"],
    "conditional_experts": [
        {"experts": ["D"],
         "when": {"pipeline": "sensitive_document", "classes": ["legal"]}},
    ],
    "assignments": {"account identifier": {"expert": "K", "tag": "reference number"}},
    "chunk_size_words": 256,
    "chunk_overlap_words": 32,
    "execution": {"parallel_windows": False},
    "max_text_bytes": 1_048_576,
    "timeout_ms": 5_000,
    "queue_timeout_ms": 5_000,
    "timeout_per_chunk_ms": 500,
    "max_timeout_ms": 120_000,
}
```

| Key | Meaning |
| --- | --- |
| `labels` | Entity labels mGLiNERx extracts, in plain words (default `organization`, `date`, `person`, `city`, `country`). |
| `threshold` / `label_thresholds` | Global (default `0.5`) and per-label score thresholds from 0 to 1, e.g. `{"street address": 0.8}`. mGLiNERx decodes at each label's threshold, so a lower one keeps mentions scored below 0.5 too. |
| `experts` | The mGLiNERx experts that run (default: none, so the shared span head scores every label alone). The gateway loads these and those of `conditional_experts`, and no other; a request may choose among them. A label is scored by the first running expert, in the order `A`, `B`, `C`, `D`, `E`, `F`, `G`, `H`, `I`, `K`, that has a tag of the same name, or by the one `assignments` names; the shared span head scores every label as well. A `models` gate `mglinerx:<id>` set to `false` (in the config, an API key or a request) keeps expert `<id>` from running. The experts cover: `A` people, organizations, places, dates and personal attributes; `B` medicine and health identifiers; `C` biology and genomics; `D` German legal texts; `E` general entities (animals, companies, works, groups); `F` places, addresses and vehicles; `G` media, entertainment and venues; `H` science and technology; `I` dates, times, amounts and quantities; `K` occupations and reference numbers (case, company, employee, booking ids). Their tags are listed in the model's `experts.json`. |
| `conditional_experts` | Experts added when a source pipeline's final result is one of `when.classes`, as `conditional_labels` reads it (with routing on, `sensitive_document` comes from Orca's topics). A rule that holds for the whole text adds its experts to every group; one that holds on some chunks runs the base `labels` again on those chunks with its experts added. |
| `assignments` | The expert and BIO tag that score a label, keyed by label, e.g. `{"account identifier": {"expert": "K", "tag": "reference number"}}`. Set, it replaces the match by name: a label it does not list is scored by the shared span head alone. Each expert must be one of `experts` or `conditional_experts`, each tag one of the expert's BIO tags in `experts.json`, and no tag may serve two labels. |
| `conditional_labels` | Extra label groups run separately, and only on chunks whose final source-pipeline result is one of `when.classes`, as in a gate's result condition. Labels already present in `labels` are removed from the extra call. The older key `when.results` still works but is deprecated: it logs a warning and is removed in 0.3.0 at the earliest. |
| `chunk_size_words` / `chunk_overlap_words` | Windowing for long text, in words (default `256` / `32`). `chunk_size_words` is 1 to 768; a window also ends where the prompt reaches mGLiNERx's 8,192 tokens. `chunk_overlap_words` is smaller than `chunk_size_words`. See [Windows and overlap](#windows-and-overlap). |
| `execution` | mGLiNERx's `max_sessions` and `parallel_windows`, the same keys and defaults as every L3 model's. See [The L3 pool](#the-l3-pool). |
| `max_text_bytes` | Hard input size limit. |
| `timeout_ms` | Ark only: minimum inference timeout for the pipeline. |
| `queue_timeout_ms` | Ark only: maximum wait after the L2 gate resolves and before inference starts. |
| `timeout_per_chunk_ms` | Ark only: inference budget contributed by each planned chunk. |
| `max_timeout_ms` | Ark only: upper bound for the adaptive inference timeout. |

Whether the pipeline runs at all is a [conditional gate](#conditional-gates) on `dynamic-pii`;
mGLiNERx waits for the pipelines that gate reads. For example, run it only on an injection attack:

```python
"conditional": [{
    "level": "L3",
    "pipeline": "dynamic-pii",
    "when": {"any": [
        {"result": {"pipeline": "injection", "classes": ["attack"]}},
        {"result": {"pipeline": "injection", "level": "L1", "classes": ["injection"]}},
    ]},
}]
```

The cascade decides a text the injection rules detect at L1: its L1 decision is the result
`injection` at level `L1` (the rule result itself carries the rule family as class, for example
`instruction_override`), and no L2 or L3 `attack` follows. So the gate reads both: an `attack` at
L2 or L3, or L1's `injection` detection. A gate on
`"classes": ["attack"]` alone runs mGLiNERx only on attacks L1 leaves to L2 or L3.

The former `execution_gate` key is refused: `if_result_in` becomes such a gate, `if_no_result`
becomes `"when": {"not": {"result": {"pipeline": ...}}}`, and `always` is dropped. Two
differences:

- `if_result_in` read the source pipeline's final answer (L3's once L3 answered). A `result`
  condition without `level` holds on a match at any level, so with the gate above an L2 `attack`
  runs mGLiNERx even when L3 then answers `benign`. Add `"level": "L3"` to read L3's answer only.
- Setting `conditional` replaces Ark's default conditional gates (see
  [Conditional gates](#conditional-gates)); list them next to yours to keep them.

Configured mGLiNERx labels are subject to the model and threshold you choose; this API makes no
cross-domain quality guarantee. Deterministic identifiers (email, IP, IBAN, SWIFT/BIC, phone,
card) stay native L1 heuristics.

The first detected Dynamic PII entity is emitted immediately as a `provisional` queue event. It
contains `details.partial_result = true`, `details.provisional = true`, and one evidence span. The
authoritative complete result follows after the remaining chunks finish. Dynamic PII reuses only
exact, context-bound chunk candidates; cross-text entity-cache matches do not become evidence.

The base `labels` are always inferred as one stable label group across the complete input. Each
matching `conditional_labels` entry is a separate mGLiNERx call scoped to the chunks carrying that
source pipeline's terminal class. Dynamic PII waits for a referenced source pipeline to finish
(including an L2 result that does not promote), so an interim L2 class cannot activate a
contextual label group that the final source result rejects.

## Extensions

`extensions` lists shared libraries that Ark fetches from pinned Hugging Face repositories and
loads at warmup through one fixed C interface (`patronus-ark-extension-abi`, version 1):

```yaml
extensions:
  - repo: owner/name        # a Hugging Face repository
    revision: 0123abcd      # a commit, tag or branch
    options: {}             # passed to the extension unread
```

Extensions need a licence file (`licence_file`) that Patronus signed and that lists each
repository; it names the customer, which the warmup log and the API's `/healthz` show. A
licence may end: with `expires` (a date, `YYYY-MM-DD`) it is valid through the end of that day in
UTC, by the clock of the machine, without any network check. Once it has ended no extension loads
and nothing is fetched for them; Ark's own modules run on as configured, with a warning in the
log and in `/healthz`. An `ark-api` worker whose licence ends while it runs drains its
connections and exits with code 75, so that its restart policy starts it again without the
extensions; a licence without `expires` has no end date. `ark-api extensions update` pins newer
revisions in `extensions/extensions.lock.json` in the model cache; they run in place of the
configured `revision` for as long as the config names the revision it named when they were pinned
(see the [HTTP API reference](http-api.md#signals-exit-codes-and-commands)). `prepare_assets` and `warmup` fetch the files as `download` allows, within
`download_timeout_ms` for all extensions together, with the Hugging Face token of the environment (`HF_TOKEN`). Before anything loads, the repository's `SHA256SUMS` must carry a
valid Patronus signature (`SHA256SUMS.sig`) and every file must match its digest; a library is
checked again right before it loads. A failure stops the warmup. An extension serves one or both
hooks, each served by at most one configured extension:

| Hook | What it does |
|---|---|
| `text_selection` | After L1, picks the parts of the text that L2 and L3 of `injection` read when L1 has not decided it. The parts are joined by a blank line, and L2 reads them with the tokens L1 already read. Each L2 and L3 layer of the result, the module decision's included, names them in `text_selection` (byte ranges of the whole text); every offset in a result still counts in the whole text, the chunks the conditional dynamic-PII rules read included. An extension error leaves the whole text, with a warning. Not with `l3_strategy: multi`, where one Wolf reads one text for all categories. |
| `session_execution` | Names an ONNX Runtime plugin execution provider for the L3 sessions. |

A package may also be data only: its `extension.json` names no library but an L2 package
(`l2_packages`, a directory per category whose every file `SHA256SUMS` lists). Such a package
replaces that category's cached L2 package (not with `l3_strategy: multi`); a
`PATRONUS_NTDB_*_DIR` variable still wins. A loaded library stays loaded until the process ends.

## Environment variables

### Config keys and variables

The L3 TTL, the precision and the Triton servers can be set with a config key and with a
process-wide variable. The config key wins; each key that is unset reads its variable, so the
variables keep working and two gateways in one process can use different values. An empty Triton
`url` runs that model in process even when its variable is set.

| Config key | Variable |
| --- | --- |
| `l3_ttl_secs` | `PATRONUS_L3_TTL_SECS` |
| `l3_precision` (Ark's own L3 models) | `PATRONUS_L3_PRECISION` (also Wolf's `precision: auto`) |
| `wolf.precision` | `PATRONUS_L3_PRECISION`, for `auto` (deprecated: logs a warning once) |
| `wolf.execution.max_sessions`, `tiger_guard.execution.max_sessions`, `dynamic_pii.execution.max_sessions` | `PATRONUS_L3_MAX_SESSIONS` (formerly `PATRONUS_WOLF_MAX_SESSIONS`) |
| `wolf.triton.url`, `wolf.triton.timeout_ms` | `PATRONUS_WOLF_TRITON_URL`, `PATRONUS_WOLF_TRITON_TIMEOUT_MS` |
| `triton.mglinerx.url`, `triton.mglinerx.timeout_ms` | `PATRONUS_MGLINERX_TRITON_URL`, `PATRONUS_MGLINERX_TRITON_TIMEOUT_MS` |
| `triton.unified.url`, `triton.unified.timeout_ms` | `PATRONUS_UNIFIED_TRITON_URL`, `PATRONUS_UNIFIED_TRITON_TIMEOUT_MS` |

### All variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `HF_TOKEN` | — | Authenticated / rate-limited Hugging Face access for asset downloads. Falls back to `HUGGINGFACE_HUB_TOKEN`, then `HUGGING_FACE_HUB_TOKEN`, then the cached `huggingface-cli login` token file. |
| `HF_HOME` | HF default | Locates the Hugging Face CLI token file (`$HF_HOME/token`, default `~/.cache/huggingface/token`) that `HF_TOKEN` falls back to. Model files always go to the cache root, never to `HF_HOME`. |
| `PATRONUS_L3_TTL_SECS` | `300` | Config key `l3_ttl_secs`. Idle seconds before an L3 session is evicted; `-1` keeps loaded sessions resident. Any other value that is not whole seconds is a config error. The Ark API container sets `-1`. |
| `PATRONUS_L3_TRACE_CHUNKS` | unset | `1` logs per-chunk L3 execution traces (diagnostic). |
| `PATRONUS_L3_PRECISION` | unset | Config keys `l3_precision` and `wolf.precision`. `fp16` selects the pinned FP16 ONNX files of the L3 models where a bundle has them (mGLiNERx always runs FP16). Wolf's `precision: auto` takes this value too (see [Wolf keys](#wolf-keys)); that use is deprecated and logs a warning once, set `wolf.precision` instead. The other L3 models know only `fp16`: any other value except `auto` changes only Wolf, and Ark logs a warning once. |
| `PATRONUS_L3_MAX_SESSIONS` | unset | Config key `execution.max_sessions` of every L3 model (`wolf`, `tiger_guard`, `dynamic_pii`), which wins when set. Most sets of in-process sessions of each L3 model, a positive integer. On the CPU, a model runs the windows of one text, and texts scanned at once, on up to as many sessions as the [L3 pool](#the-l3-pool) has places, the CPU cores divided by `onnx_runtime.intra_threads` (one when that is unset; one on a GPU or on Triton). Each busy session holds its own working memory: with Wolf Small fp32 at 2048-token windows about 0.8 GiB, so one ark-api worker with eight sessions peaks near 7 GiB against 1.4 GiB with one. Set this to cap that memory; scans then share fewer sessions and take longer. Its former name `PATRONUS_WOLF_MAX_SESSIONS` is still read when it is unset, now for every L3 model too, and goes in 0.3.0 at the earliest. See [Use all cores of one machine](../how-to/deploy-http-api.md#use-all-cores-of-one-machine). |
| `PATRONUS_WOLF_TRITON_URL` | unset | Config key `wolf.triton.url`. HTTP(S) origin of a Triton server that runs Wolf (and the layered-exit engine's deeper exits). Unset: Wolf runs in process. |
| `PATRONUS_ORT_EP_LIBRARY` | unset | Path of an ONNX Runtime plugin execution provider library (the Patronus Runtime Engine) that Wolf and Adaptive Inference segments run on the CPU with; needs ONNX Runtime 1.31 or newer, see [Run Wolf on the Runtime Engine](../how-to/run-on-the-runtime-engine.md). |
| `PATRONUS_ORT_EP_NAME` | `PatronusExecutionProvider` | The provider's name inside that library. |
| `PATRONUS_EP_KEEP_MB` | `4096` (set by Ark) | Working memory in MiB the Patronus Runtime Engine keeps for its next run, per thread that scans. When the variable is unset, Ark sets it before it loads the engine, which reads it only from the environment; `0` frees the memory after every run. See [Run Wolf on the Runtime Engine](../how-to/run-on-the-runtime-engine.md). |
| `PATRONUS_WOLF_TRITON_TIMEOUT_MS` | `10000` | Config key `wolf.triton.timeout_ms`. Timeout of one Wolf request to Triton, 1 to 30000. |
| `PATRONUS_MGLINERX_TRITON_URL` | unset | Config key `triton.mglinerx.url`. HTTP(S) origin of a Triton server that runs mGLiNERx's graphs for Dynamic PII ([prepare_mglinerx.sh](https://github.com/patronus-protect/patronus-security/blob/main/ark-api/deploy/l3-triton/README.md)). Unset: mGLiNERx runs in process. |
| `PATRONUS_MGLINERX_TRITON_TIMEOUT_MS` | `3000` | Config key `triton.mglinerx.timeout_ms`. Timeout of one mGLiNERx request to Triton, 1 to 30000. |
| `PATRONUS_UNIFIED_TRITON_URL` | unset | Config key `triton.unified.url`. HTTP(S) origin of a Triton server that runs Lion Warden (`l3_strategy: multi`). Unset: it runs in process. |
| `PATRONUS_UNIFIED_TRITON_TIMEOUT_MS` | `1000` | Config key `triton.unified.timeout_ms`. Timeout of one Lion Warden request to Triton, 1 to 30000. |
| `PATRONUS_PHASE_METRICS` | unset | When set (to any value), logs time and memory per scan phase to stderr (diagnostic); the Python binding then also logs the time of each scan and its result conversion. `PATRONUS_PHASE_METRICS_SAMPLE_RSS` also samples memory inside each phase. |
| `PATRONUS_NTDB_INJECTION_DIR` | — | Local NTDB override for `injection` (dedicated Wolf L3). |
| `PATRONUS_NTDB_INJECTION_LION_DIR` | — | Local NTDB override for `injection` under the unified Lion Warden L3 (`l3_strategy = "multi"`). |
| `PATRONUS_NTDB_ROUTING_DIR` | — | Local NTDB override for `routing`. |
| `PATRONUS_NTDB_SENSITIVE_DOCUMENT_DIR` | — | Local NTDB override for `sensitive_document`. The older name `PATRONUS_NTDB_SENSITIVE_DOCUMENTS_DIR` still works when this one is unset, but is deprecated: it logs a warning and is removed in 0.3.0 at the earliest. |
| `PATRONUS_NTDB_UNSAFE_ACTION_DIR` | — | Local NTDB override for the threat model (`unsafe_action`). The older name `PATRONUS_NTDB_THREAT_DIR` still works when this one is unset, but is deprecated: it logs a warning and is removed in 0.3.0 at the earliest. |

Local NTDB override directories are treated as canonical and are never rewritten by the asset
manager.

The test suite, the examples and the benchmark tools read further variables that are not part of
the public runtime configuration:
`PATRONUS_TEST_*`, `PATRONUS_RUN_HF_*` and `PATRONUS_RUN_LOCAL_NTDB_MODEL_DIR_E2E` (opt-in test
runs), `PATRONUS_LOCAL_NTDB_*`, `PATRONUS_HF_E2E_MODEL_DIR`, `PATRONUS_MODEL_DIR`,
`PATRONUS_NTDB_V4_FIXTURE_ROOT`, `PATRONUS_BLOCKS_DIR`, `PATRONUS_SHELL_PARITY`,
`PATRONUS_SHELL_RISK_BLOCK`, `PATRONUS_SHELL_RISK_CACHE`, `PATRONUS_TOOL_BLOCK`,
`PATRONUS_TOOL_BLOCK_SHA256`, `PATRONUS_CORE_WOLF_BUNDLE` and `PATRONUS_CORE_WOLF_PRECISION`.
Ark and Ark Core ignore them.
