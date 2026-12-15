# Analysis framework: modules and layers

Patronus Ark analyses text with one framework in two dimensions: **analysis modules** (one per
category, the rows) and **layers** L1 → L2 → L3 (the columns, from cheap to expensive). Which
modules run, which layers they may use and every threshold are configuration. The cascade is
opt-in: with a configured cascade a later layer runs only on what the earlier layers left
undecided; without one, Ark Core and full Ark scan exactly as before (every configured layer runs,
and the new result fields stay absent).

This is the single page for that model. [Architecture](architecture.md) describes the components
of the full Ark gateway; [Native detectors](detectors.md) catalogues the L1 rules.

## Glossary

Analysis module
:   One category's L1 unit in Ark Core: an anchor-based heuristic, an optional L1 model and
    optional policies over the module's results. Modules: PII, DLP, CAT (shell commands) and the
    threat classes (`injection`, `jailbreak`, `prompt_extraction`, `tool_poisoning`,
    `exfiltration`, `unsafe_action`, …).

Heuristic (anchor-based)
:   The rule stage of a module. Cheap literal anchors and prefilters decide whether a rule's
    pattern runs at all; matched rules are scored. A score at or above the module's detect
    threshold (by default the scorer's calibrated point) is **detected**; an optional clear
    threshold clears scores below it.

L1 model
:   An optional small in-memory model per module (for example TF-IDF with logistic regression,
    or a fastText-style text model). It has two thresholds:
    the **detect threshold** (upper; a score above it is detected) and the
    **clear threshold** (lower; a score at or below it is clear), compared as the model file
    declares (`score > threshold`). A score in between escalates. The
    clear threshold can be **switched off**: then the L1 model never clears, and everything below
    the detect threshold escalates.

Policies (Cedar)
:   Optional [Cedar](https://www.cedarpolicy.com/) policies evaluated over a module's results and
    facts, for example `forbid` → block, or ask. CAT uses them today with three tiers (core,
    bundle, user).

Facts
:   The structured, typed description a module derives from its input, which policies evaluate.
    CAT emits the `patronus.facts/1` schema for shell commands; text modules can get their own
    facts schema later.

Layers L1 / L2 / L3
:   **L1**: the analysis modules in Ark Core, tuned for high specificity (about 0.1 % false
    positives on benign data), so an L1 detection is very likely right. **L2**: NTDB model
    packages and their execution logic, full Ark only. **L3**: deep-learning models, in Ark Core
    (Wolf Defender) or full Ark only (unified multitask, Orca, Panther, GLiNER). Each L3
    model runs at its own default threshold.

Escalation
:   Handing an undecided input to the next configured stage or layer, together with the score,
    the threshold it was compared to, the evidence spans and the source stage.

Early exit
:   A stage that decides (detected or clear) ends the module's run; later stages and layers do
    not run for that input.

`StageOutcome`
:   What one stage says: `Detected`, `Clear` or `Escalate`.

`decided_by`
:   The stage that produced a module's verdict: `heuristic`, `l1_model`, `policy` (reserved), `l2` or `l3`.

Max level
:   `max_level` (`l1`, `l2`, `l3`) is the highest layer a run may use, a hard ceiling. The
    config, an API key and a request can each set it; the lowest wins.

Conditional gates
:   Predicates (`all` / `any` / `not` over request metadata and the results of modules that
    already ran) that switch a layer on or off for one module and one request, or with
    `action: cancel_l3` cancel the request's L3 work left. See
    [conditional gates](../reference/configuration.md#conditional-gates).

## The grid: modules × layers

Each row is an analysis module, each column a layer. L1 has up to three stages inside the module.

![Analysis modules (rows) by layers L1, L2 and L3 (columns), with the stages each module has](../img/architecture/analysis-grid.svg)

| Module | Heuristic (L1) | L1 model (L1) | Policies (L1) | L2 (full Ark, NTDB) | L3 |
| --- | --- | --- | --- | --- | --- |
| **PII** | anchors, validators, context, points (`pii_mode`, `rules`) | – | – | none | GLiNER dynamic PII (full Ark) |
| **DLP** | anchors, rule keywords, value runs, points (`dlp_mode`, `rules`) | – | – | Orca Sonar document package (`sensitive_document`) | Orca dedicated or unified (full Ark) |
| **CAT** (shell) | tokens and facts (`patronus.facts/1`) | TF-IDF / logistic regression, two thresholds (1 % and 0.1 % false positives) | Cedar, three tiers: core, bundle, user (`policy_dirs`, `cat.*` rules) | none | none |
| **Husky** (tool calls) | tool name, arguments and facts (`patronus.tool_facts/1`) | linear model over the tool name and arguments | Cedar: core and user (`policy_dirs`, `tool.*` rules) | none | none |
| **Threat: injection** | rule catalog and families behind the anchor gate (`injection_mode`) | text model, two thresholds: detect at 0.1 %, clear at 1 % false positives; clear switchable off | – | injection package (published in the Wolf Defender small repository) | Wolf Defender base / small / edge (Ark Core, default threshold) |
| **Threat: other classes** (`jailbreak`, `prompt_extraction`, `tool_poisoning`, `exfiltration`, `unsafe_action`, …) | class rules behind the anchor gate, points (`<class>_mode`) | text model per class, two thresholds, where it measures better | – | unified threat package (`unsafe_action` only) | unified multitask or threat classifier (full Ark) |

The L2 injection package is an NTDB L2 model; it only shares a repository with Wolf Defender.
Wolf Defender itself is an L3 model.

## Flow inside one module

Without a cascade, every enabled producer and model runs, as before. With a cascade, every stage
either decides or hands on: the next stage runs only if it is switched on and the previous one did
not decide.

![Without a cascade every enabled producer and model runs; with a cascade the stages run one after another per module with early exit](../img/architecture/cascade-modes.svg)

Each L1 stage compares its score with two cuts:

![A score at or above the detect threshold is detected, below the clear threshold clear, in between it goes to the next stage](../img/architecture/stage-cuts.svg)

The heuristic counts a score at its cut (`score >= detect_threshold` detects, `score <
clear_threshold` clears); the L1 model compares as its model file declares (`score >
detect_threshold` detects, `score <= clear_threshold` clears).

The rules behind the diagram:

- **Prepare once.** All modules share one prepared view of the text and one anchor automaton;
  regular expressions run only where an anchor matched.
- **Early exit.** A decision at any stage ends the run for that module; `decided_by` names the
  stage.
- **The cascade is configuration, not a condition.** If only L1 is configured, "not detected"
  is the final answer: **clear**, never "undecided". The same holds for any last configured
  layer: its result is the module's verdict.
- **Clear threshold off.** With the L1 model's clear threshold switched off, the model never
  clears; scores below the detect threshold escalate if a later layer is configured, and are
  clear otherwise.
- **Results stay visible.** Every stage that ran keeps its entry in `layers`; existing result
  fields stay and new ones are only added.
- **Policies.** Cedar policies run inside CAT today. The text modules' cascade does not run
  policies yet; the heuristic's own clear threshold (off by default) can clear before the L1 model.
- **Full Ark.** With the gate key `cascade`, Ark runs this same cascade: Core decides each
  module's next layer and its decision, and Ark only adds its models (L2 packages, the L3
  worker). A category L1 decides (by default: detects) skips L2 and L3; a layer Ark has no model
  for is passed on to the next one, as in Core. Without `cascade`, L2 and L3 run as before.
- **Wolf Defender in Core.** Without a cascade Wolf runs on every scan that selects
  `injection`, as before. With a cascade it runs only on injection inputs the module escalated:
  by default every input whose injection L1 did not detect; with `l1: false` on every input.

## What you can configure

**Per run**

- which modules run (PII, DLP, the threat classes, …);
- up to which layer: `max_level` `l1`, `l2` or `l3`;
- conditional gates over metadata and earlier results;
- deadlines, cancellation and size limits.

**Per module**

- heuristic on or off, single rules on or off, mode (`strict`, `balanced`, `recall`), detect
  threshold, clear threshold;
- L1 model on or off, detect threshold, clear threshold, clear threshold off;
- CAT policies on or off, policy directories;
- L2 model (full Ark), L3 model and its threshold (the model's default unless set).

**Output**

- one verdict per module with `decided_by` (heuristic, L1 model, L2, L3; `policy` is reserved);
- the results of every stage that ran (`layers`);
- existing fields unchanged; new fields are additive.

### Configuration keys

Ark Core takes the cascade as the optional `cascade` gate key of the scanner configuration
(Rust `ScannerConfig::gates.cascade`, Python `ScannerConfig["cascade"]`). Which layers run is
decided by the level keys of the configuration, with the same meaning in full Ark and with or
without a cascade (`max_level` the ceiling; `l1`, `l2`, `l3` switch a level off, unset means
on), so any single layer can run alone. Per module, the rules run unless their native
producers are switched off with the existing `models` gate (for example
`{"models": {"native:injection_l1": false}}`), and the L1 model runs when `l1_model` is set:

```json
{
  "categories": ["pii", "dlp", "injection", "exfiltration"],
  "wolf": {"bundle_dir": "/srv/models/wolf-defender"},
  "max_level": "l3",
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
| `max_level` | Deepest layer that may run: `l1`, `l2` or `l3`. | `l3` |
| `l1`, `l2`, `l3` | `false` switches that level off (`l1: false`: no rules and no L1 models run; for example only Wolf answers `injection`). | on |
| `conditional` | [Conditional gates](../reference/configuration.md#conditional-gates) for L2 and L3, over the request's metadata (`Scanner.scan(..., metadata=...)`) and the request's results so far: the L1 results of every scanned module, the L2 answers and the L3 answers of the modules decided before. Without `cascade` they decide whether Wolf runs. | none (Ark: its default `cancel_l3` gates) |
| `cascade.modules.<category>.detect_threshold` | The heuristic's detect cut on its rule scorer's probability (`0.0`–`1.0`): for `injection` (and the classes its rules feed) the injection scorer's candidate score; for the threat classes the document scorer's own probability (recomputed from `details.matched_rules`), not the points score; for PII and DLP the result's confidence. A score at or above it is detected when the category's mode (`<category>_mode`) admits it. A threat points rule accepted on its own, with evidence left after the mode floor, is detected regardless. | the scorer's calibrated point |
| `cascade.modules.<category>.clear_threshold` | The heuristic's clear cut on the same score; an undetected score below it is clear. Not above `detect_threshold`. | off |
| `cascade.modules.<category>.l1_model.builtin` | A model shipped with Ark Core, by name; nothing is downloaded. One per module: `instruction_injection` (module `injection`), `jailbreak`, `prompt_extraction`, `tool_poisoning`, `agent_config_tampering`, `memory_poisoning`, `exfiltration`, `unsafe_action`, `resource_exhaustion`, `harmful_content`, `toxic_language` (module of the same name). Each is a compact fastText-type text model (256 KiB) with cuts at 0.1 % (detect) and 1 % (clear) false positives on German and English benign text. The `tool_poisoning`, `agent_config_tampering` and `memory_poisoning` models only score text with their carrier (a tool or MCP description, an agent configuration or rules file, a write to memory or a knowledge base); other text is `clear` for them. Set either `builtin` or `bundle_dir`. Ark and Ark Core run all of them; [Categories](categories.md) lists each model's false-positive rate. | no model |
| `cascade.modules.<category>.l1_model.bundle_dir` | The L1 model release directory (`manifest.json`, `config.json`, the model file), loaded once when the scanner is created. | no model |
| `cascade.modules.<category>.l1_model.manifest_sha256` | sha256 of the release's `manifest.json`; required with `bundle_dir`. | — |
| `cascade.modules.<category>.l1_model.cuts` | The set of cuts the model starts from. `calibrated`: the model's own 0.1 % (detect) and 1 % (clear) false-positive cuts. `wolf`: only for `instruction_injection`, cuts measured in front of Wolf (Wolf reads about 10 % fewer tokens, at about half an F1 point; the L1 model never detects texts outside English and German, the rules still do; set by hand, it needs Wolf to run). `wolf_hard`: opt-in, Wolf reads about 25 % fewer tokens, but false positives rise to about 6 % (see [Ark Core step 7](../getting-started/core.md#step-7-add-wolf-defender)). | `wolf` when Core's Wolf runs behind the injection model, else `calibrated` |
| `cascade.modules.<category>.l1_model.detect_threshold` | The model's detect cut on its score; a score above it is detected. | the detect cut of `cuts` |
| `cascade.modules.<category>.l1_model.clear_threshold` | The model's clear cut; a score at or below it is clear. | the clear cut of `cuts` |
| `cascade.modules.<category>.l1_model.clear_enabled` | `false` switches the model's clear cut off. | `true` |
| `cascade.modules.<category>.l1_model.languages` | Cuts for texts of one language, e.g. `{"de": {"detect_threshold": 2.1, "clear_threshold": 0.4}}`: each key is a detected text language (`de`, `en`), each value may set `detect_threshold` and `clear_threshold`; they take precedence over the two cuts above for that language. Same rules as above: the clear cut is not above the detect cut. | the cuts above |
| `wolf.threshold` | Wolf Defender's attack-probability cut (the L3 of `injection`); detects above it. | the model's published settings (Edge/Small: threshold 0.5, 2048-token windows with 64 overlap) |
| `threat_points_acceptance` | Least score of an accepted threat points rule: a gate on single findings, not a module cut. | `0.5` |
| `cascade.long_text.enabled` | `false` reads every text as a whole, as before (see [long texts](#long-texts-in-the-cascade)). | `true` |
| `cascade.long_text.l1_window_tokens` | Size of the windows the L1 models also score in a long text, in tokens (counted as 4 bytes each, so no tokenizer runs on L1). | `128` |
| `cascade.long_text.l1_overlap_tokens` | How much neighbouring L1 windows overlap, in tokens; less than `l1_window_tokens`. | `64` |
| `cascade.long_text.l3_window_tokens` | Size of the window the L3 model reads around each place L1 is unsure of; a text up to this size is read as a whole. Not below `l1_window_tokens`. | `512` |
| `cascade.long_text.max_l3_windows` | Most L3 windows per module and scan, the places with the highest L1 score first. | `1` |

**L1 and L3 keep their own cuts.** The L1 model decides with its own cuts (detect at 0.1 %, clear
at 1 % false positives, per language where the model has them); the texts between the two go to
the L3 model, which decides at its own published threshold. Turning L3 on does not change the L1
cuts. To send more texts to L3, lower `clear_threshold` (fewer texts are cleared at L1) or raise
`detect_threshold` (fewer are detected at L1); both cost L3 time on the extra texts.

#### Long texts in the cascade

An L1 model scores a text as a whole, so one attack in a long benign document can sink below its
clear cut and never reach L3. For a text longer than one L3 window (`l3_window_tokens`), each L1
model therefore also scores windows of `l1_window_tokens`, from the same pass over the text's
features, and reads the text as a whole as before. The windows never decide on their own (the
model's cuts hold for whole texts, and a long text has hundreds of windows): every window above the
clear cut is a place the model is unsure of, and the text goes on to the L3 model (Wolf, Tiger
Guard). That model reads an `l3_window_tokens` window around each of these places, the highest L1
score first, at most `max_l3_windows`, and stops at the first window it detects; it does not read
the whole text. Without an L3 model the answer is the same as before. The L1 layer of such a text
carries `details.long_text` (`windows` scored, `unsure`, and the `l3_windows` as byte ranges of the
text the model read), and each L3 layer the byte range of its `window`. Texts up to one L3 window
are scored exactly as before. Expect L3 to run on more long texts: on long benign documents
measured on a CPU instance, Wolf read a window for few of them, while Tiger Guard read one for most,
which adds about half a second per long text; switch `long_text` off where that cost matters
more than the recall.

#### The injection model in front of Wolf

The built-in `instruction_injection` model at its cuts in front of Wolf (`l1_model.cuts` `wolf`,
the default when Wolf runs behind it, or `wolf_hard`) reads a text the way its cuts were measured,
and `long_text` does not apply to it:

1. Wolf's tokenizer cuts the text into chunks of 512 tokens; neighbouring chunks share 64 tokens.
   A text of up to 512 tokens is one chunk.
2. Each chunk is answered on its own: the injection rule findings in it, then the model, at the
   cuts of the chunk's language. The rules run once on the whole text; a chunk reads the findings
   that overlap it, so a finding across a chunk boundary counts for every chunk it overlaps. A
   chunk is an attack (a rule detects it, or the score is above the detect cut), harmless (the
   score is at or below the clear cut) or unsure.
3. One attack chunk makes the text an attack, and Wolf does not run. If all chunks are harmless,
   the text is harmless, and Wolf does not run either.
4. Otherwise Wolf reads each run of consecutive unsure chunks, with 128 tokens of the text before
   and after it, as a text of its own (no limit on their number or length), and stops at the first
   one it detects. The text is an attack when Wolf detects any of them. Each L3 layer carries the
   byte range of its `window` in the text.

This needs Wolf: without `wolf` in the configuration these cuts are an error. The cuts were
measured with Wolf Small behind the model and apply to every Wolf model (`small`, `base`, `edge`).

With `cascade` set, the scan report carries `decision`: per scanned module its `outcome`
(`detected` or `clear`), `decided_by` (`heuristic`, `l1_model`, `l2` or `l3`), the deciding
stage's `score` and the `layers` that ran after the heuristic (L1 model, L3, each with its
`duration_ms`). Without `cascade`, reports are unchanged.

Full Ark reads the same `cascade` key in its gates (Python `execution_gates`, Ark API `gates`),
with only `modules` and their `detect_threshold` / `clear_threshold` inside: its levels and
conditional gates are the gate keys `max_level`, `l1`, `l2`, `l3` and `conditional` themselves,
and it runs no L1 models yet. With it, Ark's blocking `scan_*` calls return the same report shape
as Core (`input_bytes`, `native`, `wolf`, `decision`), with one `decision` entry per module
(`outcome`, `decided_by` `heuristic`, `l2` or `l3`, `score`). In the queue and the distributed
plan, the result that gives a category's final answer carries that entry as `module_decision`; see
the [result schema](../reference/result-schema.md).

## Where the parts live

![Ark Core holds the analysis modules, the execution logic, Wolf Defender and the extension traits; Ark adds NTDB L2, the Ark-only L3 models and serving](../img/architecture/core-and-ark.svg)

| Part | Package | Licence |
| --- | --- | --- |
| Analysis modules (heuristics, L1 models, Cedar policies, facts), Wolf Defender runner, CAT | Ark Core (`patronus-ark-core`) | MIT OR Apache-2.0 |
| Execution logic: levels and gate schema, conditional gates, the cascade with escalation and early exit, L3 scheduling policy, generic chunk aggregation and arbitration | Ark Core | MIT OR Apache-2.0 |
| NTDB executor, L2 packages, threshold tables, the layered NTDB engine (its first exit is L2, its deeper exits run inside Wolf as part of L3) | full Ark (`patronus-ark`) | AGPL-3.0-only or commercial |
| L3 models: unified multitask, Orca, Panther, threat classifier, GLiNER | full Ark | AGPL-3.0-only or commercial |
| L3 workers, model-output cache, async queue and streaming, HTTP API, distributed fleet | full Ark | AGPL-3.0-only or commercial |

Ark Core never depends on full Ark. Full Ark builds on Core and plugs its models into the same
seam, a set of traits that Core defines and full Ark implements:

- **`LayerModel`** — an L2 or L3 model for one module: runs inference and returns a result plus
  an escalation signal.
- **`ThresholdTable`** — the thresholds used to arbitrate between layers.
- **`L3Executor`** — runs an L3 job, scheduled locally or distributed; one that reads every
  span of an escalation at once says so with `reads_spans`.
- **`ChunkTokenizer`** — cuts a text into the tokens of the chunks in front of Wolf: Wolf's
  tokenizer (`WolfTokenizer`), loaded without the model.

- **`ExternalL1Detector`** — a plug-in L1 detector; see
  [Add external L1 signals](../how-to/external-l1-signals.md).

The cascade itself is a set of steps a host drives: `Cascade::start` gives a category's decision
or the layer that runs next with the escalation it reads (its spans, which text they index, and
any chunk answers of an earlier layer); `after_l2` and `after_l3` take that layer's answer and add
it to the request's gate results. `Cascade::decide` runs the steps for a host that runs L2 and L3
in place; a host with an L3 worker keeps the pending category with the job and calls `after_l3`
when the answer arrives, or `PendingModule::cancel_l3` when a `cancel_l3` gate holds first.
`run_cascade_l1` runs the L1 part over the categories of one scan with the host's L1 engine and
tokenizer and returns each category's first step and the request's gate results; `run_cascade`
adds L2 and L3 in place. Core's `Scanner` is such a host.

## What does not change

PII, DLP and CAT keep their interfaces. In Rust: `Scanner::new`, `scan`, `scan_categories`,
`scan_with_control` (which takes the request's metadata), `shell_verdict`, warmup and prepare functions, `ScannerConfig`,
`ScanGateMatrix`, `ShellConfig`, `ShellVerdict`, `WolfConfig`, `ScanReport`, `NativeResult`,
`LayerResult`, `DecisionEnvelope`, `PiiPipeline`, `DlpPipeline` and `ShellRiskPipeline`. In
Python: `Scanner(...).scan` and `.shell_verdict` with their types. The framework adds an
optional cascade block to the configuration and an optional verdict to the report; nothing
existing is removed or renamed. Without a cascade, scans and their results are exactly as before.

## The layers in full Ark

### L1 — analysis modules

The native Rust modules above need **no model assets** and are available fully offline. Runtime
depends on input size and enabled rules; large inputs take milliseconds. L1 covers deterministic
and pattern-based risks: prompt-injection phrasings, obfuscation tricks, secrets and
destructive-operation patterns (DLP), format-validated PII (email, IBAN, credit card, …), and MCP
tool-policy checks. See [Native detectors](detectors.md) for the full catalogue.

Two exceptions: `shell_command` (Cat) and `tool_call` (Husky) run natively in L1 but score with a
small downloaded model, one block file each (`cat-shell-risk-commander`,
`husky-tool-call-commander`). Until it is loaded, `runtime_readiness().l1` reports NotReady. See
[Categories](categories.md#model-backed-l1-shell_command-tool_call).

### L2 — NTDB model packages

Lightweight text classifiers in the Patronus **NTDB** format: the shared mmBERT tokenizer and
static embedder plus small ONNX heads and aggregators, packaged with a `manifest.json`. The
official L2 packages share this representation with compatible L3 models as well as with one
another, so adding categories is cheap and promotion does not start from raw text again. L2
answers in **milliseconds**.

L2 promotion is decided by the NTDB package's promote-router. Separately, classifier verdicts
use a configurable final-decision threshold profile — see
[`ntdb_operating_point`](../reference/configuration.md#ntdb-operating-point).

### L3 — full ONNX transformers

Full transformer models (ModernBERT / mmBERT family), exported to ONNX and quantized. They
are the most accurate and the most expensive. Which L3 models a gateway holds is fixed by
configuration; they are kept **resident in RAM** (idle-TTL evicted) and executed by a
**background worker**, not on the request path. L3 answers in **tens of milliseconds** and
makes the final call for cases L2 could not resolve confidently.

L3 consumes the exact token IDs of the promoted L2 chunks. Both layers use the
same 254-content-token chunks, with BOS/EOS and padding added for the 256-position
L3 input. Invalid chunks report an error; there is no tokenization fallback.

### Prompt injection with a layered-exit package

When the injection NTDB package is a layered-exit package, L2 and L3 for injection run on
Wolf's layers instead of the steps above:

1. Wolf's tokenizer runs once and cuts the text into Wolf's own windows (2048 tokens, overlap 64,
   from the Wolf bundle). Each window is one chunk. There is no separate chunk length.
2. **L2 is the package's first exit, at layer 0.** It runs on the CPU, in the request queue, and
   reads the raw token embeddings: the rows of the embedding table that `input_ids` look up,
   before the embedding LayerNorm, cast to fp32. With an int4 embedding table they are
   dequantized first, so they differ slightly from the full-precision rows (not measured). Small
   heads give each chunk a class, and a promoter decides per chunk whether that answer is good
   enough.
3. If every chunk's answer is good enough, L2 decides: the smooth maximum over the chunks,
   compared with the package's document threshold. Otherwise L2 escalates: the L3 job carries
   L2's answers and the chunks that go on. If L2 fails and L3 may run, Wolf answers alone, as
   without the package.
4. **L3 runs only the chunks L2 kept**, from layer 1 on. Heads at Wolf layers 4, 10 and 16 and
   their promoters let a chunk stop where its answer is good enough. A chunk that never stops runs
   all of Wolf and keeps Wolf's own answer.
5. The document answer is the smooth maximum over all chunks, L2's and L3's, as with Wolf alone,
   compared with the package's document threshold. If L3 does not answer (timeout, error), L2's
   own document answer stands.

L3 runs on Wolf's worker under both L3 strategies, `dedicated` and `multi`; Ark loads Wolf the
first time a text goes to L3, so with L2 alone Wolf is never loaded. Wolf's weights are loaded
once for L3: Ark cuts the Wolf export it loads (fp32, fp16, mixed or int8/int4) at those layers
in memory, and requests that run Wolf alone use the same cut model.

With Wolf on Triton (`PATRONUS_WOLF_TRITON_URL`), L3 runs there instead, and the worker loads no
Wolf layers:

1. Triton serves the engine as one model: Wolf's graph with the package's heads, probes and
   promoters at layers 4, 10 and 16, built from the published Wolf graph and the package by
   `layered_triton_export` (see [the L3 Triton deployment](https://github.com/patronus-protect/patronus-security/blob/main/ark-api/deploy/l3-triton/README.md)).
2. Each batch of chunks L2 kept is one request. Inside the model, the chunks a promoter lets go
   leave the batch, and only the others run the deeper layers, so early exits save GPU time.
3. Each chunk comes back with the layer where it was decided and its answer there. The worker
   pools them with L2's answers, as above.
4. Wolf alone runs on its own Triton model, Wolf's TensorRT plan for the model card's windows.

Both are built from the Wolf export the worker is configured with (fp32 in the shipped worker
template). On the CPU the Triton model gives the in-process engine's answers (same exit layer
for every chunk, class values within float32 rounding); on a GPU the differences are those of the
GPU's arithmetic (see the deployment page for the measured parity).

L2 has its own session of the embedding lookup, so it never waits for L3. That session holds
Wolf's embedding table: 256,000 × 384 values for Wolf small, about 390 MB in fp32 and half that
in fp16. When L3 runs on the CPU it uses the same session for its first step, so the table is in
memory once; an export that keeps its weights in an external data file maps that file instead.
When L3 runs on a GPU or behind Triton, L2 stays on the CPU, so L2's answers and the chunks it
hands on come from CPU numbers either way. The package itself holds only the small heads and
promoters.

Wolf's tokenizer reads a text once on this path: when the injection L1 model has cut the text
into chunks of Wolf's tokens, L2 windows those tokens, and it hands the token IDs of the windows
it keeps to L3, which runs them without tokenizing again.

Which layers run, by what is switched on (injection, with a layered-exit package):

| On | What runs |
|---|---|
| L1 | L1 decides alone. |
| L1 + L3 | As in Ark Core: L1 per text, what it is unsure about goes to Wolf. |
| L3 | Wolf alone, as its model card describes, on the whole text. |
| L2 | Layer 0 decides every chunk; the document takes the package's threshold. Not measured yet. |
| L2 + L3 | Layer 0 answers what it is sure of; the rest goes through the deeper layers. |
| L1 + L2 + L3 | L1 answers clear attacks and clear benign texts (with the cascade configured); for the rest, as above. |

The older NTDB injection package (runtime contract
`raw_text_to_joint_v3_chunk_promoter_union_v1`, with its Union decision) is deprecated for
injection. It still loads and runs unchanged, and Ark logs a notice at start-up.

## Escalation in the full Ark gateway

```mermaid
flowchart LR
    IN([text]) --> L1
    L1 -- "decided (with cascade)" --> OUT0([L1 result])
    L1 -- undecided --> L2{L2 assets<br/>ready?}
    L2 -- no --> OUT1([L1 result])
    L2 -- yes --> L2R[L2 classifier]
    L2R --> P{promote?}
    P -- no --> OUT2([L2 result])
    P -- yes --> FB[[publish L2 fallback]]
    FB --> W[L3 worker]
    W --> OUT3([final L3 result])
```

1. **L1 always runs first.** With the gate key `cascade`, a category L1 decides ends there
   (early exit); without it, every category goes on to L2.
2. **L2 runs on what L1 hands on** when its assets are cached and the level allows it
   (`max_level` ≥ L2).
3. **Promotion to L3** happens when L2 is not confident enough to settle the case on its own
   and the level allows it (`max_level` = L3). The exact promotion behavior depends on the
   [operating point](../reference/configuration.md#ntdb-operating-point).
4. On promotion, the pipeline **immediately publishes the L2 fallback result**, then enqueues
   an L3 job. The **final L3 result is published later** by the worker.

Because the L2 fallback is published first, a caller always has a usable answer quickly, even
while the transformer is still running — and if L3 fails or times out, that fallback is what
remains.

### `max_level` is a hard ceiling

| `max_level` | L1 | L2 | L3 |
| --- | :---: | :---: | :---: |
| `l1` | ✅ | — | — |
| `l2` | ✅ | ✅ (if cached, on undecided input) | — |
| `l3` | ✅ | ✅ (if cached, on undecided input) | ✅ (if cached, on promotion) |

[Execution gates](../reference/configuration.md#execution-gates) can further disable
individual levels or specific detectors *below* the ceiling, per request, without changing it.

### Special pipelines

- **L1-only categories** (e.g. `pii`) never load models and never promote.
- **L3-only pipelines** (`dynamic-pii`) enqueue directly to the worker and have no L1/L2 fallback.
  They can emit a non-authoritative first-entity preview before their completed result.

See [Categories](categories.md) for each category's layer support.

### Long text and windowing

Text is split into disjoint UTF-8 windows of at most 128 KiB, each tokenized once
by compact mmBERT. L2 forms chunks of at most 254 content tokens; L3 reuses them
unchanged. Tokenizer input memory is bounded per window; retained chunks and results
still grow with document length. With representative
**clustering** enabled (off by default) it groups near-duplicate
windows by similarity, runs only cluster representatives, and propagates their verdict to the
rest, so most windows never reach the model; **early exit** stops a head once its aggregate can no
longer change. Aggregation strategy, clustering, and early exit are tunable per pipeline — see the
[L3 worker policy](../reference/configuration.md#l3-worker-policy). Window and chunk counts are
surfaced in the [local benchmark](../how-to/run-local-benchmark.md)'s load report.

## Degradation contract

Every failure path degrades to the best available result rather than throwing:

- **L2 assets missing** → return the L1 result.
- **L3 asset missing / not promoted** → return the L2 result.
- **L3 inference error or timeout** → with a `cascade`, the last layer that ran decides with its
  own cuts and the result is marked `degraded`; without one, return the published L2 fallback.

Failures are reported as structured `SecurityFailure` entries (stage + kind) on the terminal
event of the async API, so you can observe degradation without it breaking the scan. See the
[Result schema](../reference/result-schema.md).
