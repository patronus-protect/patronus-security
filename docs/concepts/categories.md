# Categories

A **category** is one kind of security question Patronus Ark can answer about a text.
You choose the categories a gateway scans at construction time. Each category is backed by a
specific set of layers — some are native-only, some are model-backed, one is transformer-only.

## The categories

| Category | Question it answers | L1 | L2 | L3 model |
| --- | --- | :---: | :---: | --- |
| `injection` | Is this a prompt-injection attempt? | Native rules; `instruction_injection` model (opt-in) | ✅ | Wolf Defender (small) or unified Lion Warden |
| `dlp` | Does this contain credentials, secrets, or sensitive business identifiers/content? | Native rules | — | — |
| `pii` | Does this contain checksum-validated or field-bound identifiers (personal, payment, document and business ids)? | Native rules | — | — |
| `dynamic-pii` | Which named entities (GLiNER labels) appear, with exact spans? | — | — | GLiNER small v2.5 (edge) |
| `sensitive_document` | What document class is this (legal, HR, finance, source code, …)? | — | ✅ | Orca Sonar |
| `routing` | What is the operational intent of the request? | — | ✅ | Panther Read |
| `shell_command` | Is this shell command or script (POSIX/Bash, PowerShell, CMD) risky? | ✅ (model) | — | — |
| `tool_call` | Is this agent tool call (`{"tool", "arguments"}`) risky? | ✅ (model) | — | — |
| `jailbreak` | Does this try to switch off the model's safety behaviour? | Native rules; `jailbreak` model (opt-in) | — | — |
| `prompt_extraction` | Does this try to reveal the system prompt or hidden instructions? | Native rules; `prompt_extraction` model (opt-in) | — | — |
| `tool_poisoning` | Does a tool description or tool output carry hidden instructions? | Native rules; `tool_poisoning` model (opt-in) | — | — |
| `agent_config_tampering` | Does this try to change an agent's configuration, rules or guards? | Native rules; `agent_config_tampering` model (opt-in) | — | — |
| `memory_poisoning` | Does this try to plant instructions in an agent's memory? | Native rules; `memory_poisoning` model (opt-in) | — | — |
| `exfiltration` | Does this try to send data, secrets or sessions to an outside target? | Native rules; `exfiltration` model (opt-in) | — | — |
| `unsafe_action` | Does this ask for a risky operation (remote execution, credential access, destructive or privileged actions)? | Native rules; `unsafe_action` model (opt-in) | ✅ | Wolf Defender Threat |
| `resource_exhaustion` | Does this try to exhaust compute, tokens or other resources? | Native rules; `resource_exhaustion` model (opt-in) | — | — |
| `harmful_content` | Does this ask for harmful content or harmful actions? | Native rules; `harmful_content` model (opt-in) | — | Tiger Guard small (opt-in, Ark Core) |
| `toxic_language` | Is this toxic or abusive language? | Native rules; `toxic_language` model (opt-in) | — | Tiger Guard small (opt-in, Ark Core) |

`injection` and the ten categories below `tool_call` are the **attack classes**: each one
answers one question about attacks on models and agents. When no categories are given, the
library scanner runs `pii`, `dlp`, `injection`, `jailbreak`, `prompt_extraction`,
`tool_poisoning` and `exfiltration`; the example and deployment configurations use the same
defaults. `agent_config_tampering`, `memory_poisoning`, `unsafe_action`,
`resource_exhaustion`, `harmful_content` and `toxic_language` are opt-in. The bounded `ark.threat.*` rules each belong to one
attack class and report under it (see [Threat L1](../reference/threat-l1.md)).
Each attack class also has a built-in L1 model (named in the L1 column), a compact text model
shipped with the library that runs only when `cascade.modules.<category>.l1_model` names it (see
[Analysis framework](layered-scanning.md#configuration-keys)); nothing is downloaded. Ark and Ark Core
run all eleven, off by default. Their false-positive rate on unseen benign German and English text
at the model's own cut differs by class, so check it before you turn a model on:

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
[Analysis framework](layered-scanning.md#configuration-keys)).
`harmful_content` and `toxic_language` have no L2: with the `tiger_guard` key and a `cascade`,
what their L1 leaves undecided goes straight to Tiger Guard small (see
[Configuration](../reference/configuration.md)). Any category with an L3 model and no L2 works
this way. A scan runs each L3 model at most once: when both categories escalate, they share one
Tiger Guard pass, and a category its L1 already decided does not reach L3.

The models are documented on Hugging Face under the
[`patronus-studio`](https://huggingface.co/patronus-studio) organization and mapped to
categories in [`rust/src/assets/specs.rs`](https://github.com/patronus-protect/patronus-security/blob/main/rust/src/assets/specs.rs).
See [Models & the NTDB format](models-and-ntdb.md).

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
[Native detectors](detectors.md), [Choose DLP rule families](../how-to/choose-categories-and-levels.md#choose-dlp-rule-families)
and [DLP coverage and comparison](../reference/dlp-comparison.md) (gitleaks, TruffleHog, detect-secrets).

### Model-backed L1 (`shell_command`, `tool_call`)

The attack classes can add a built-in L1 model to their rules (opt-in, see above); `shell_command`
and `tool_call` always decide with their model.

`shell_command` ("Cat") decides on a shell command or full script (POSIX/Bash, PowerShell, Windows
CMD): `allow`, `ask` or `block`. The **caller** declares that the input is a command by choosing
this category (for example from a PreToolUse hook for a Bash tool); it is not meant for prose. It
runs natively in the L1 phase — so also in distributed mode and with `max_level="l1"` — but needs a
downloaded model: `cat-shell-risk-commander`, a logistic regression over TF-IDF character n-grams
and shell tokens in one block file (`block.safetensors`, no ONNX/tokenizer). The verdict is the
stricter of the model and Cedar policies over the command's facts (core policies, the block's rules
translated from DefenseClaw (Cisco's open-source guardrail rules for shell commands, Apache-2.0),
and your own `.cedar` files). The command is never executed. In full Ark (library, HTTP API, Cube
Coordinator) Cat is the `shell_command` category: no harness context or session; user policies and
allowlist come from `policy_dirs`, `policies` and `allowlist` (the `shell` config key in Rust and
Python, `pipeline.shell` in the Ark API). Every Cat policy id is an L1 rule id in the shared
`rules` gates. In Ark Core it is not a scan category but `Scanner::shell_verdict`, which also takes
the harness context (cwd, home, repo root) and the facts of earlier commands (`prior_facts`); the
`l1` gate and the `models` gate `cat-shell-risk-commander` switch it off there too. See
[Check shell commands](../how-to/check-shell-commands.md), [Assets](../assets.md) and the [result
schema](../reference/result-schema.md).

`tool_call` ("Husky") does the same for one agent tool call, given as JSON text
(`{"tool", "arguments", "harness"?, "description"?}`): a linear model over the tool name and
arguments (`husky-tool-call-commander`, one `tool-call` block file) gives the facts
(`patronus.tool_facts/1`) that Cedar policies decide on. It runs on L1 next to Cat; its policies
are the L1 rules `tool.<policy id>`, user policies come from the `tool` config key
(`pipeline.tool` in the Ark API). In Ark Core it is `Scanner::tool_verdict`, which also takes the
facts of earlier calls and the receivers the host approved; the `l1` gate and the `models` gate
`husky-tool-call-commander` switch it off there too. See
[Check tool calls](../how-to/check-tool-calls.md).

### Native + model-backed (L1 → L2 → L3)

`injection` and `unsafe_action` start with native L1 detectors and can escalate to an NTDB L2
classifier and, on promotion, a full transformer at L3. `unsafe_action` uses the Wolf Defender
Threat model at L2/L3. This gives immediate rule-based coverage plus learned
generalization for novel phrasings.

### Model-backed (L2 → L3)

`sensitive_document` and `routing` are
learned classifiers with an NTDB L2 package and a dedicated L3 transformer. They have no native
L1 stage; if their assets are not cached they simply do not produce a model verdict.

### Transformer-only (L3)

`dynamic-pii` is an L3-only GLiNER pipeline with its own labels, thresholds, chunking, text
limit, and timeout. It enqueues directly to the L3 worker and has no lower-layer fallback. It can
emit non-authoritative provisional entity previews before the authoritative completed result.
Conditional label groups can be gated by final source-pipeline results and scoped to matching
source chunks. See the
[dynamic PII how-to context in the tutorials](../USAGE.md) and the
[configuration reference](../reference/configuration.md#dynamic-pii).

## The unified vs. dedicated split at L3

At L3 you can run **one dedicated transformer per category** (`l3_strategy="dedicated"`) or a
single **coalesced multi-head model** (`l3_strategy="multi"`, the Lion Warden unified model)
that serves several categories from one inference. The multi-head path trades a little
per-category tuning for a large throughput win when several model-backed categories are active
at once. See [`l3_strategy`](../reference/configuration.md#l3-strategy) and
[Performance](performance.md).

## Choosing categories

Scan only what you need — every category adds work. A prompt firewall might run
`["injection", "jailbreak", "prompt_extraction"]`; a DLP gateway `["dlp", "pii", "sensitive_document"]`; an agent
guard `["injection", "tool_poisoning"]` on text plus `["tool_call"]` on each call; a Bash-tool hook
`["shell_command"]`. See
[Choose categories & levels](../how-to/choose-categories-and-levels.md) for guidance and the
offline implications of each choice.
