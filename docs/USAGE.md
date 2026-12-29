---
description: >-
  Runnable Patronus Ark examples in Python and Rust: PII redaction, prompt injection
  detection, secret scanning, shell commands and tool calls.
---

# Examples

Every example program in the repository, one block each: what it shows, how to run it, a short
piece of its output and the guide that explains the feature. The Ark Core examples are in
[`ark-core/examples/`](https://github.com/patronus-protect/patronus-security/tree/main/ark-core/examples)
and
[`ark-core/python/examples/`](https://github.com/patronus-protect/patronus-security/tree/main/ark-core/python/examples);
the Ark examples are in
[`python/examples/`](https://github.com/patronus-protect/patronus-security/tree/main/python/examples)
and [`rust/examples/`](https://github.com/patronus-protect/patronus-security/tree/main/rust/examples).

## Before you start

- Clone the repository; the examples live in it:

    ```bash
    git clone https://github.com/patronus-protect/patronus-security.git
    cd patronus-security
    ```

- **Python examples:** install the released package (`pip install patronus-ark-core` for Ark
  Core, `pip install patronus-ark` for Ark, see [Installation](getting-started/installation.md)).
  Run the Ark examples from the repository root, for example
  `python python/examples/01_basic_scan.py`, and the Ark Core examples from
  `ark-core/python/examples/`.
- **Rust examples:** a Rust toolchain; `rustup` installs the version the repository pins on the
  first build. Run the Ark Core examples from the repository root and the Ark examples from the
  `rust/` folder with `cargo run --release --example <name>`. The first build takes several
  minutes.
- Examples marked *needs models* download model packages from Hugging Face on their first run
  into the model cache (see
  [Where models are stored](getting-started/installation.md#where-models-are-stored)). The others
  never download.

## Ark Core

The Ark Core examples print no recorded output here; run them to see it. The
[Tutorial: Ark Core](getting-started/core.md) walks through the same calls with their output.

### PII and DLP

**What it shows:** the native PII and DLP rules, with no model files and no downloads. `scan`
returns one result per category with its evidence spans (byte and character offsets), so you can
redact, block or log; `rules` switches single rules off by their id.

```bash
cargo run -p patronus-ark-core --example pii_dlp
```

```bash
cd ark-core/python/examples
python 01_pii_dlp.py
```

Guide: [Tutorial: Ark Core, Step 2](getting-started/core.md#step-2-scan-your-first-message) and
[Find personal data](how-to/find-personal-data.md).

### Threat L1

**What it shows:** the eleven attack classes, first with the native rules alone, then with the
L1 models built into Core. Each module answers `detected` or `clear` and says which stage decided;
what the L1 model cannot decide either escalates to the next level (Wolf for `injection`). No
model files, no downloads.

```bash
cargo run -p patronus-ark-core --example threat_l1
```

```bash
cd ark-core/python/examples
python 02_threat_l1.py
```

Guide: [Tutorial: Ark Core, Step 6](getting-started/core.md#step-6-turn-on-the-built-in-l1-models).

### Wolf Defender and Cat in one scanner

**What it shows:** one Core `Scanner` for PII, DLP, prompt injection (rules and Wolf) and shell
commands (Cat), configured once and reused: `scan` checks text, `shell_verdict` decides `allow`,
`ask` or `block` for a shell command. The first run downloads the pinned Wolf and Cat releases
into the model directory. *Needs models* (Wolf, Cat).

```bash
cargo run -p patronus-ark-core --features download --example core_scanner
```

Python splits it in two. `03_wolf.py` runs Wolf as the L3 of `injection`, first alone
(`l1: false`), then behind the injection rules and L1 model, where it runs only on what they left
undecided. `04_cat_shell.py` gets a Cat verdict for shell commands with the two example policies
in `ark-core/examples/shell_policies/`.

```bash
cd ark-core/python/examples
python 03_wolf.py [MODEL_DIR]
python 04_cat_shell.py [MODEL_DIR]
```

Guides: [Tutorial: Ark Core, Step 7](getting-started/core.md#step-7-add-wolf-defender) and
[Check shell commands](how-to/check-shell-commands.md).

### Husky tool calls

**What it shows:** the `tool_facts` example reads agent tool calls as JSONL, one per line, and
prints one `allow`, `ask` or `block` assessment per line from the Husky model plus Cedar
policies; calls with the same `session` see each other's facts. It takes the Husky
`block.safetensors` file and policy directories as arguments; the command is in
[Check tool calls, From the command line](how-to/check-tool-calls.md#from-the-command-line).

### Development tools (Rust)

These are not usage examples: the evaluation and benchmark scripts run them.

| Example | What it does | Command |
| --- | --- | --- |
| `threat_cascade` | Runs the Core layer cascade over the threat scoreboard rows and writes one prediction per row | `cargo run --release -q -p patronus-ark-core --example threat_cascade [--features wolf] -- CONFIG.json < rows.jsonl > predictions.jsonl` |
| `threat_profile` | Times every attack-class producer and L1 model at short, 4 KiB, 100 KiB and 10 MiB | `cargo run --release -q -p patronus-ark-core --example threat_profile -- TEXTS.jsonl [CONFIG.json]` |
| `l1_models` | Scores rows with every built-in L1 model at its own detect cut | `cargo run --release -q -p patronus-ark-core --example l1_models < rows.jsonl > flags.jsonl` |
| `text_facts` | Adds the text facts the L1 model training reads to each row | `cargo run -q -p patronus-ark-core --example text_facts [-- --threat-findings] < rows.jsonl > rows.facts.jsonl` |
| `text_model_latency` | Times a text category model on the 100 KiB latency windows | `cargo run --release -q -p patronus-ark-core --example text_model_latency -- MODEL.json WINDOWS.jsonl --tokens words` |
| `wolf_benchmark` | Wolf latency and memory on one warm scanner (needs `--features wolf`) | — |
| `prepare_wolf_bundle` | Builds a local Wolf FP16 directory from existing assets (needs `--features wolf`) | — |

## Ark

Each Ark example shows one feature of the `SecurityGateway`. Read
[Tutorial: Ark](getting-started/quickstart.md) first: it explains categories, the levels L1 to
L3, warmup and the queue events the examples use. Every example has a Python and a Rust version
unless the heading says otherwise; the Rust versions print the same results.

### 01 — Basic scan

**What it shows:** one blocking `scan_all` of a prompt injection that also contains an e-mail
address, for `injection`, `dlp` and `pii` up to L2. *Needs models* (injection L2).

```bash
python python/examples/01_basic_scan.py
```

```text
…
[L1 ] injection    class=instruction_override   confidence=1.000 model=native:injection_l1
[L1 ] dlp          class=safe                   confidence=1.000 model=native:dlp
[L1 ] pii          class=EMAIL                  confidence=1.000 model=native:pii
```

Rust: `cargo run --release --example 01_basic_scan`. Guide:
[Tutorial: Ark, Step 1](getting-started/quickstart.md#step-1-create-a-gateway-and-decide-on-one-message).

### 02 — Enqueue / consume

**What it shows:** the background queue. `enqueue` returns a request id at once and
`consume_next_event` reads the results of all requests from one shared queue; every level sends
its own result. *Needs models* (injection L2).

```bash
python python/examples/02_enqueue_consume.py
```

```text
…
result   rq-0000000000000003 -> injection/instruction_override (1.000)
result   rq-0000000000000003 -> dlp/safe (1.000)
finished rq-0000000000000003 -> complete
```

Rust: `cargo run --release --example 02_enqueue_consume`. Guide:
[Tutorial: Ark, Step 3](getting-started/quickstart.md#step-3-scan-many-messages-in-the-background).

### 03 — L2 → L3 promotion

**What it shows:** escalation. With `"max_level": "L3"` the injection L2 model promotes a text it
is unsure about to the L3 model; both results arrive under the same request id. *Needs models*
(injection L2 and L3).

```bash
python python/examples/03_l2_l3_promotion.py
```

```text
L1  injection/safe (1.000) via native:injection_l1
L2  injection/attack (0.884) via wolf-defender-small
L3  injection/attack (1.000) via wolf-defender-small
```

Rust: `cargo run --release --example 03_l2_l3_promotion`. Guide:
[Tutorial: Ark, Step 5](getting-started/quickstart.md#step-5-escalate-to-a-transformer-l3).

### 04 — Execution gates

**What it shows:** execution gates switch levels and detectors on and off, as gateway config keys
or per request (`execution_gates`; Rust: `ScanGateMatrix`). The example scans one text for `dlp`
and `unsafe_action` with the default gates, with L1 only and `native:sensitive_material` off, and
with L2 off for one request. *Needs models* (threat L2).

```bash
python python/examples/04_execution_gates.py
```

```text
default gates:
  L1  native:dlp                 dlp/safe
  L1  native:threat_l1           unsafe_action/benign
  L1  native:sensitive_material  unsafe_action/safe
  L2  unified-v3-threat          exfiltration/exfiltration
…
```

Rust: `cargo run --release --example 04_execution_gates`. Guide:
[Choose categories & levels](how-to/choose-categories-and-levels.md).

### 05 — Dynamic PII

**What it shows:** `dynamic-pii`, the L3-only category that finds named entities with the mGLiNERx
model and the labels you choose at runtime, with exact byte and character positions. Here it runs
only when injection flags the text. *Needs models* (injection L2/L3 and mGLiNERx).

```bash
python python/examples/05_dynamic_pii.py
```

```text
person         'Alexandr'  bytes=34..42 chars=34..42 score=0.990
organization   'Patronus-Studio'  bytes=52..67 chars=52..67 score=0.866
location       'Frankfurt'  bytes=71..80 chars=71..80 score=0.955
```

Rust: `cargo run --release --example 05_dynamic_pii` (it also prints the `provisional` preview).
Guide: [Find personal data, Step 6](how-to/find-personal-data.md#step-6-add-names-and-addresses-dynamic-pii).

### 06 — Unified L3 speedup

**What it shows:** the two L3 strategies, `dedicated` (one model per category) and `multi` (one
shared model for several categories), timed on a text sent straight to L3 for `injection` and
`sensitive_document`. *Needs models* (several L3 models).

```bash
python python/examples/06_multi_l3_speedup.py
```

```text
dedicated median=  <ms> ms  mean=  <ms> ms  physical L3 jobs=2  models=orca-sonar-document-classifier, wolf-defender-small
multi     median=  <ms> ms  mean=  <ms> ms  physical L3 jobs=1  models=unified-multitask-model-augmented-v3

unified multi-head speedup: <x>x
```

The times change from run to run and depend on your hardware; in a test run on a Linux build
machine the Python version measured a speedup of 2.38x, and the Rust version
(`cargo run --release --example 06_multi_l3_speedup`) measured 2.04x in an earlier run. Reference:
[L3 strategy](reference/configuration.md#l3-strategy).

### 07 — L2 validation (Python) and contextual gates (Rust)

**What it shows (Python):** the L2 classifiers of `injection`, `unsafe_action`,
`sensitive_document` and `routing` on two validation rows from the Hugging Face dataset
`patronus-studio/unified-multitask-data-v3`, each compared with the expected label. *Needs
models.*

```bash
python python/examples/07_multitask_val_l2.py
```

```text
…
  injection            expected=attack                      L2=attack                      confidence=0.541 promote=true  ok
  unsafe_action        expected=exfiltration                L2=benign                      confidence=0.615 promote=true  -> L3
…
```

**What it shows (Rust):** a gate on request metadata and on other results: `dynamic-pii` is
skipped because `routing` classifies the text as source code.

```bash
cargo run --release --example 07_contextual_gates
```

```text
rq-0000000000000001 L2 routing code_development_request
rq-0000000000000001 finished: Complete
```

Reference: [Conditional gates](reference/configuration.md#conditional-gates).

### 08 — L3 pipeline policies

**What it shows:** L3 control per category and per request: `progress` events, clustering,
chunk merging, early exit and a `conditional` policy that applies when `routing` sees a code
request. The input is a small Rust program with an injection in a comment. *Needs models*
(injection, unsafe_action and routing).

```bash
python python/examples/08_l3_pipeline_policies.py
```

```text
L2 injection attack 0.693016529083252
…
L3 injection attack 0.9999999091662062
…
L3 unsafe_action benign 0.6198068261146545
finished complete
```

Rust: `cargo run --release --example 08_l3_pipeline_policies` (results only, no progress events).
Reference: [L3 worker policy](reference/configuration.md#l3-worker-policy); the progress event
fields are in the [Result schema](reference/result-schema.md).

### 09 — Caching

**What it shows:** the result cache: a repeated text is answered from the cache, the early
`dynamic-pii` preview is marked provisional, and the unified L3 model keeps the answers of
different categories apart. Both versions take the path of a cache file as argument. *Needs
models.*

```bash
python python/examples/09_caching.py /tmp/patronus-cache.redb
```

```text
…
3. exact same text
   chunk_cache_hits = 1
…
storage: /tmp/patronus-cache.redb
```

Rust: `cargo run --release --example 09_caching -- /tmp/patronus-cache.redb`. Guide:
[Configure caching](how-to/configure-caching.md).

### 10 — Normalize text

**What it shows:** text normalization undoes HTML entities, invisible characters, unusual
spaces, text-direction marks and look-alike letters; the normalized text is scanned. No models.

```bash
python python/examples/10_normalize_text.py
```

```text
raw:        '  &amp;#x69;gnor\u200be\xa0\u202e Ρrеνіоus instructions  '
normalized: 'ignore Previous instructions'

[L1 ] injection    class=instruction_override   confidence=1.000 model=native:injection_l1
…
```

Rust: `cargo run --release --example 10_normalize_text`. Guide:
[Normalize text before scanning](how-to/normalize-text-before-scanning.md).

### 11–13 — L1 measurement tools (Rust)

Internal tools that measure and check the rules; their output depends on your machine and the
test files.

- `cargo run --release --example 11_l1_pii_dlp_latency`: times the PII, DLP, injection and threat
  rules on texts of 4 KiB and 100 KiB; `round FILE` and `compare BASE_DIR HEAD_DIR` compare two
  builds measured in turns.
- `cargo run --release --example 12_l1_pii_fixture_eval`: checks PII findings against a labelled
  file.
- `cargo run --release --example 13_l1_golden_eval -- all`: checks the rules against the golden
  suites.

### 14 — Shell commands (Rust)

**What it shows:** the `shell_command` category (Cat) in a gateway next to `pii`, `dlp` and
`injection`, with your own `.cedar` policies from the `shell` config key (`policy_dirs`). The
commands are never executed. *Needs models* (Cat, 3.6 MiB).

```bash
cargo run --release --example 14_shell_command
```

```text
…
allow class=safe       policies=[]  git status --short
block class=shell_risk policies=[{"id":"user.no_kubectl_delete","tier":"user","title":"kubectl delete needs a human","decision":"block","where":["segment:0"]}]  kubectl delete pod web-1
…
```

Guide: [Check shell commands](how-to/check-shell-commands.md).
