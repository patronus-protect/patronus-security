---
description: >-
  All Patronus Ark scan categories: prompt injection, jailbreak, PII, secrets, moderation, shell
  commands, tool calls and more, and which layers answer each one.
---

# Categories

A **category** is one kind of security question Patronus Ark can answer about a text.
You choose the categories a gateway scans at construction time. Each category is backed by a
specific set of layers: some are L1-only, some are model-backed, one is transformer-only. The
layers themselves are explained in [How a scan decides](layered-scanning.md).

## The categories

This is the one table of which layers back each category. Ark Core runs L1 and the two Core L3
models (Wolf Defender, Tiger Guard); L2 and the other L3 models are Ark only.

| Category | Question it answers | L1 | L2 (Ark) | L3 model |
| --- | --- | :---: | :---: | --- |
| `injection` | Is this a prompt-injection attempt? | Native rules; `instruction_injection` model (opt-in) | ✅ | Wolf Defender (Small, Base or Edge; Ark Core and Ark), or Lion Warden with `l3_strategy="multi"` |
| `dlp` | Does this contain credentials, secrets, or sensitive business identifiers/content? | Native rules | — | — |
| `pii` | Does this contain checksum-validated or field-bound identifiers (personal, payment, document and business ids)? | Native rules | — | — |
| `dynamic-pii` | Which named entities (labels you choose) appear, with exact spans? | — | — | mGLiNERx (FP16, with the experts you switch on) |
| `sensitive_document` | What document class is this (legal, HR, finance, source code, …)? | — | ✅ | Orca Sonar, or Lion Warden (`multi`); with `routing` on, Orca Sonar Commander's topics on L1 |
| `routing` | What is the operational intent of the request? | — | ✅ | Panther Read, or Lion Warden (`multi`) |
| `shell_command` | Is this shell command or script (POSIX/Bash, PowerShell, CMD) risky? | Cat model + Cedar policies | — | — |
| `tool_call` | Is this agent tool call (`{"tool", "arguments"}`) risky? | Husky model + Cedar policies | — | — |
| `jailbreak` | Does this try to switch off the model's safety behaviour? | Native rules; `jailbreak` model (opt-in) | — | — |
| `prompt_extraction` | Does this try to reveal the system prompt or hidden instructions? | Native rules; `prompt_extraction` model (opt-in) | — | — |
| `tool_poisoning` | Does a tool description or tool output carry hidden instructions? | Native rules; `tool_poisoning` model (opt-in) | — | — |
| `agent_config_tampering` | Does this try to change an agent's configuration, rules or guards? | Native rules; `agent_config_tampering` model (opt-in) | — | — |
| `memory_poisoning` | Does this try to plant instructions in an agent's memory? | Native rules; `memory_poisoning` model (opt-in) | — | — |
| `exfiltration` | Does this try to send data, secrets or sessions to an outside target? | Native rules; `exfiltration` model (opt-in) | — | — |
| `unsafe_action` | Does this ask for a risky operation (remote execution, credential access, destructive or privileged actions)? | Native rules; `unsafe_action` model (opt-in) | ✅ | Wolf Defender threat classifier, or Lion Warden (`multi`) |
| `resource_exhaustion` | Does this try to exhaust compute, tokens or other resources? | Native rules; `resource_exhaustion` model (opt-in) | — | — |
| `harmful_content` | Does this ask for harmful content or harmful actions? | Native rules; `harmful_content` model (opt-in) | — | Tiger Guard small (opt-in; Ark Core and Ark) |
| `toxic_language` | Is this toxic or abusive language? | Native rules; `toxic_language` model (opt-in) | — | Tiger Guard small (opt-in; Ark Core and Ark) |

`dynamic-pii`, `sensitive_document`, `routing`, `shell_command` and `tool_call` are Ark
categories; Ark Core answers shell commands and tool calls with `shell_verdict` and
`tool_verdict` instead (see [Core and Ark-only categories](../reference/configuration.md#core-and-ark-only-categories)).

## Default categories and attack classes

`injection` and the ten categories below `tool_call` are the **attack classes**: each one
answers one question about attacks on models and agents. When no categories are given, the
library scanner runs `pii`, `dlp`, `injection`, `jailbreak`, `prompt_extraction`,
`tool_poisoning` and `exfiltration`; the example and deployment configurations use the same
defaults. `agent_config_tampering`, `memory_poisoning`, `unsafe_action`,
`resource_exhaustion`, `harmful_content` and `toxic_language` are opt-in. The bounded `ark.threat.*` rules each belong to one
attack class and report under it (see [Threat rules](../reference/threat-classes.md#threat-rules)).

## Built-in L1 models

Each attack class also has a built-in L1 model (named in the L1 column), a compact text model
shipped with the library that runs only when `cascade.modules.<category>.l1_model` names it (see
[cascade keys](../reference/configuration.md#cascade-keys)); nothing is downloaded. Ark and Ark Core
run all eleven, off by default. Their false-positive rate on unseen benign German and English text
at the model's own detect cut (calibrated for 0.1 % false positives) differs by class, so check it
before you turn a model on:

| Model | False positives, German | False positives, English |
|---|---:|---:|
| `instruction_injection` | 0.71 % | 3.25 % |
| `jailbreak` | 0.41 % | 0.27 % |
| `prompt_extraction` | 0.95 % | 2.31 % |
| `tool_poisoning` | not measured | not measured |
| `agent_config_tampering` | 0.00 % | 0.00 % |
| `memory_poisoning` | 0.07 % | 1.46 % |
| `exfiltration` | 0.44 % | 0.21 % |
| `unsafe_action` | 0.09 % | 1.63 % |
| `resource_exhaustion` | 0.61 % | 0.74 % |
| `harmful_content` | 1.62 % | 2.45 % |
| `toxic_language` | 3.75 % | 3.86 % |

A model's cuts can be set per language (`detect_threshold`, `clear_threshold`, see
[cascade keys](../reference/configuration.md#cascade-keys)).

## Tiger Guard: one pass for two categories

`harmful_content` and `toxic_language` have no L2: with the `tiger_guard` key, what their L1
leaves undecided goes straight to Tiger Guard small (see
[Configuration](../reference/configuration.md#gateway-config)). Any category with an L3 model and
no L2 works this way. A scan runs each L3 model at most once: when both categories escalate, they
share one Tiger Guard pass, and a category its L1 already decided does not reach L3.

## By layer profile

### Native-only (L1)

`dlp` and `pii` are resolved entirely by native Rust detectors. They **never download model
assets** and are always available offline. `pii` combines checksum/structure validators with
field anchors for contact, payment, government, account and person-related identifiers
(employee, customer or patient ids; not names, organisations, locations, street addresses,
postcodes or URLs, which L1 does not detect). Some of them are business rather than personal
identifiers (VAT ids, LEI, ISIN, VIN, commercial register numbers). In the default `pii_mode`
`strict` every reported value is anchor-bound; `balanced` and `recall` also report some
checksum-valid values without an anchor. `dlp` detects
credentials and secrets as well as gateable business identifiers, internal metrics, source code,
SQL, dumps, and logs. Risky operations are not `dlp` findings: the destructive-operation,
sensitive-material and MCP runtime-risk detectors report under `unsafe_action`, the
secret-transfer detector under `exfiltration`. Credential/secret findings keep their entity group
(`API_KEY`, `SECRET_TOKEN`, `CREDENTIAL` …) as label and name a `subtype` within it, such as
`password`, `access_token`, `auth_url` or `private_key` (see
[DLP taxonomy](../reference/result-schema.md#dlp-taxonomy)). PII and regex-based DLP findings populate
`evidence_spans` with original-text offsets; native MCP policy rules also retain
source-bound components and finding spans.
Both can publish localized, non-finding `l1_anchors` with `explain: true`. The shared Rust/Python/API default enables only
credential/secret DLP rules and the classification markings by default; other DLP families are opt-in through rule gates. See
[L1 rule families](detectors.md), [Switch on a DLP rule family](../how-to/find-secrets-and-confidential-data.md#choose-dlp-rule-families)
and [How Ark compares](../benchmarks/comparison.md) (gitleaks, TruffleHog, detect-secrets).

### Model-backed L1 (`shell_command`, `tool_call`)

`shell_command` (Cat) and `tool_call` (Husky) run in L1 but always decide with a small downloaded
model plus Cedar policies: `allow`, `ask` or `block` for a shell command or one agent tool call.
The caller declares the input a command or a tool call by choosing the category (for example from
a PreToolUse hook for a Bash tool); neither is meant for prose. Until the model is loaded, `runtime_readiness().l1` reports NotReady. See
[Check shell commands](../how-to/check-shell-commands.md) and
[Check tool calls](../how-to/check-tool-calls.md).

### Native + model-backed (L1 → L2 → L3)

`injection` and `unsafe_action` start with native L1 detectors and can escalate to an NTDB L2
classifier and, on promotion, a full transformer at L3. This gives immediate rule-based coverage
plus learned generalization for novel phrasings.

### Model-backed (L2 → L3)

`sensitive_document` and `routing` are
learned classifiers with an NTDB L2 package and a dedicated L3 transformer. They have no native
L1 stage; if their assets are not cached they simply do not produce a model verdict.
With `routing` on, `sensitive_document` instead comes from Orca Sonar Commander's topics on L1,
and the old classifier, which is deprecated and removed in 0.3.0, does not run.

### Transformer-only (L3)

`dynamic-pii` is an L3-only mGLiNERx pipeline with its own labels, thresholds, experts, chunking, text
limit, and timeout. It enqueues directly to the L3 worker and has no lower-layer fallback. It can
emit non-authoritative provisional entity previews before the authoritative completed result.
Conditional label groups can be gated by final source-pipeline results and scoped to matching
source chunks. See the
[examples](../USAGE.md) and the
[configuration reference](../reference/configuration.md#dynamic-pii).

## What each category needs offline

| Category | Model files |
| --- | --- |
| `pii`, `dlp` and the attack classes other than `injection` and `unsafe_action` | none; L1 only (`harmful_content` and `toxic_language` need Tiger Guard only when `tiger_guard` is set) |
| `injection`, `unsafe_action` | none at `max_level` `l1`; the L2 package, and the L3 model, above that |
| `sensitive_document`, `routing` | their L2 package (and L3 model); with no cached files they give no verdict |
| `dynamic-pii` | its mGLiNERx bundle (about 320 MB, plus about 6 MB per expert); it cannot run without it |
| `shell_command`, `tool_call` | the Cat or Husky block, even at `max_level` `l1`; with downloads off and the block missing, warmup fails |

For guaranteed coverage without network, prefer categories with an L1 stage or copy the model
files in beforehand (see [Offline & air-gapped scanning](../how-to/offline-airgapped.md)). Files,
sizes and cache paths per category are in [Model assets](../assets.md); downloading only some
categories' files is in [Manage model assets](../how-to/manage-assets.md).

## The models

The models are documented on Hugging Face under the
[`patronus-studio`](https://huggingface.co/patronus-studio) organization. Which model backs which
category, dedicated vs multi at L3, and where versions are pinned: see
[Models & the NTDB format](models-and-ntdb.md).

## Choosing categories

Scan only what you need — every category adds work. A prompt firewall might run
`["injection", "jailbreak", "prompt_extraction"]`; a DLP gateway `["dlp", "pii", "sensitive_document"]`; an agent
guard `["injection", "tool_poisoning"]` on text plus `["tool_call"]` on each call; a Bash-tool hook
`["shell_command"]`. See
[Choose categories & levels](../how-to/choose-categories-and-levels.md) for guidance, and
[What each category needs offline](#what-each-category-needs-offline) for the files each choice
needs.
