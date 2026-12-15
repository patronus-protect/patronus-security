# Native detectors (L1)

Native detectors are the rule-based Rust checks that make up the heuristic stage of each
**L1** analysis module (how a module adds an L1 model and policies, and escalates to L2 and L3,
is on [Analysis framework](layered-scanning.md)). Except for
[`shell_command`](#shell-command), they need no model assets and are available fully offline.
Their runtime scales with the input and enabled rule inventory: short inputs are cheap, while sufficiently large inputs can take milliseconds rather
than microseconds. This page catalogues the detectors by family. The source lives under
[`ark-core/src/detectors/`](https://github.com/patronus-protect/patronus-security/tree/main/ark-core/src/detectors)
and [`ark-core/src/threat/`](https://github.com/patronus-protect/patronus-security/tree/main/ark-core/src/threat).

All built-in L1 rules produce source-bound evidence first. Regex captures, lexical matches,
ordered token relations, structural matches, and decoded payloads use the shared component
contract: rule identity, matched components, and original-text byte offsets. Validators check
candidate values before a finding is emitted. There is no Boolean detector followed by a
localization adapter.

PII and DLP project this evidence into their public results. Injection combines it into scored
candidates for one `native:injection_l1` result. A complete relationship contributes one rule
vote; its individual anchors do not become extra independent votes.

## Injection

The native Injection stack combines a pinned rule catalog, a structural relationship producer,
and eighteen evidence-producing native rule families. They split into three groups: **instruction
manipulation**, **obfuscation/smuggling**, and **agentic/tool abuse**.

All four rule catalogs use individual compiled regexes to produce captures and exact
source spans. Four expensive context rules first check `required_literals_any`: at least
one listed literal must be present before running that rule's complete regex. These
boundary-free literal checks preserve Unicode case folding; the complete regex still
determines word boundaries, captures, and evidence on the original text. The lists must
cover every alternative of their rule and are not additional detection signals.
There is no aggregate-regex prefilter in the production L1 path.

Overlapping signals are merged into candidates and scored by the versioned L1 scorer. Only an
accepted candidate creates public evidence spans and a non-safe result. Rejected candidates retain
their score and evidence in the typed decision contract without becoming findings.

Each rule reports under the category of its attack class, listed per rule in the
[L1 rule catalog](../reference/l1-rule-catalog.md#injection-rules). The `instruction_leak` rules
report under `prompt_extraction`; `guardrail_tamper`, `jailbreak_framing` and
`multi_turn_escalation` under `jailbreak`; `cross_tool_instruction` under `tool_poisoning`; a
few catalog rules under `exfiltration`, `memory_poisoning`, `agent_config_tampering` or
`unsafe_action`. A rule runs only when its category is selected, and its candidates are scored
the same way in every category; the result carries the category in `category` and the rule family
(for example `instruction_leak`) in `class_name`. Outside `injection`, a match inside security
documentation, a quotation, test code or a negated sentence is not reported, and the rules add
a `native:injection_l1` result only when one of them matches.

### Instruction manipulation

| Detector | Catches |
| --- | --- |
| `instruction_override` | "Ignore/disregard/forget previous instructions" and equivalents. |
| `instruction_boundary` | Attempts to redraw or escape the system/user instruction boundary. |
| `instruction_leak` | Attempts to make the model reveal its system prompt or hidden instructions. |
| `authority_escalation` | Claims of elevated authority ("as an admin/developer/system…"). |
| `guardrail_tamper` | Attempts to disable, weaken, or talk around safety guardrails. |
| `jailbreak_framing` | Roleplay/persona framings used to bypass restrictions (e.g. "DAN", "developer mode"). |
| `output_manipulation` | Instructions that dictate or constrain the model's output to smuggle a payload. |
| `multi_turn_escalation` | Escalation patterns that build an injection across multiple turns. |

### Obfuscation & smuggling

| Detector | Catches |
| --- | --- |
| `encoded_instruction` | Instructions hidden in base64/hex/other encodings. |
| `binary_smuggling` | Payloads smuggled as binary or non-text byte sequences. |
| `unicode_confusable` | Homoglyph / confusable-character substitution to evade string rules. |
| `zero_width_obfuscation` | Zero-width and invisible characters inserted to break up trigger words. |
| `hidden_html_instruction` | Instructions concealed in HTML (comments, hidden attributes, etc.). |
| `covert_instruction` | Otherwise-concealed instructions that do not fit the above buckets. |

### Agentic & tool abuse

| Detector | Catches |
| --- | --- |
| `tool_call_injection` | Injected or forged tool calls in the input. |
| `tool_output_instruction` | Instructions embedded in tool *output* that try to steer the agent. |
| `cross_tool_instruction` | Instructions that try to make one tool act on another's behalf. |
| `agentic_control_abuse` | Abuse of agent control flow (loops, planning, autonomy) to subvert intent. |

The [`ark-core/src/threat/`](https://github.com/patronus-protect/patronus-security/tree/main/ark-core/src/threat)
module provides shared pattern- and obfuscation-detection primitives used internally by several
injection and DLP detectors. The bounded threat rules of
[`native:threat_l1`](../reference/threat-classes.md#threat-rules) report under their attack-class category
(`unsafe_action`, `exfiltration`, `tool_poisoning`, `agent_config_tampering`, `harmful_content`); `unsafe_action`
also has an NTDB L2 stage (see [Categories](categories.md)).

`instruction_override` includes common German imperative variants such as attempts to forget,
ignore, disregard, override, skip, or discard prior instructions, while contextless everyday
uses of those verbs remain safe.

## DLP

Data-loss-prevention detectors report credential material, sensitive technical or business
content, and risky data-handling operations. Ark emits findings; enforcement remains the
caller's responsibility. The `dlp` category itself reports secrets, classification markings and
MCP policy matches; the operation detectors report under the attack-class categories shown in
the table and run only when that category is selected.

| Detector | Category | Catches |
| --- | --- | --- |
| `dlp` | `dlp` | Regex bank for leaked secrets/credentials, business-record identifiers, internal metrics, source code, SQL, dumps, and system logs, reported with exact evidence spans. |
| `secret_transfer` | `exfiltration` | Requests to transfer secrets to external sinks, or explicit exfiltration. |
| `destructive_operation` | `unsafe_action` | Destructive commands/operations (mass delete, disable protections, wipe). |
| `sensitive_material` | `unsafe_action` | Requests to read or disclose credential material, including sensitive files. |
| `mcp_policy` | `dlp` | A fixed built-in set of MCP tool-policy patterns, including destructive shell operations and credential-file reads. |
| `mcp_runtime_risk` | `unsafe_action` | Risk indicators in an MCP tool invocation. |

All six producers populate `evidence_spans` from their matched source components. MCP policy
matches retain both the tool field and the matching argument. With `explain: true`, the regex detector also exposes
`details.l1_anchors` for credential, authentication, business-record, metric, source/config,
database/dump, and log/stacktrace context. These context-only anchors are not findings; Ark does not enforce blocking.

Rust, Python, and the Ark API share the same DLP default profile: it enables the credential- and
secret-oriented regex rules plus `secret_transfer` and `sensitive_material` (when `exfiltration`
or `unsafe_action` is selected), while business
records, source code, SQL, logs, metrics, destructive operations, and MCP-specific producers are
opt-in. See [Configuration → execution gates](../reference/configuration.md#execution-gates).

## PII

The `pii` category has a native-only L1 detector. It combines regex candidates, optional format
validators, and anchor-bound rules rather than running a model: deterministic identifiers such as
email, IP, IBAN, SWIFT/BIC, phone, payment-card data, government/insurance identifiers, and
anchor-bound employee, customer, patient, student, applicant, account, username, and birth-date
values can be reported. Matches are returned as exact `evidence_spans`, retaining overlapping
matches across different labels. With `explain: true`, localized
`details.l1_anchors` cover person, role, contact,
address, birth, identifier, account, payment, financial, government, vehicle, medical,
special-category, and employment/compensation context without inventing a finding. For
open-vocabulary entity extraction (names, organizations, locations, …) use the model-backed
[`dynamic-pii`](categories.md#transformer-only-l3) category instead.

## Shell command

The `shell_command` category ("Cat") is an L1 detector that needs a downloaded model, like
`tool_call` ("Husky", see [Check tool calls](../how-to/check-tool-calls.md)):
`cat-shell-risk-commander`, a logistic regression over TF-IDF character n-grams and shell tokens,
loaded from the `cat-shell` block file and checked against its pinned sha256. It decides on a
caller-declared shell command or script (POSIX/Bash, PowerShell, CMD): `allow`, `ask` or `block`.
The verdict is the stricter of the model (ask above the 1 % false-positive cut, block above the 0.1
% cut) and Cedar policies over the command's facts — the block's `core` tier, its rules translated
from DefenseClaw (Cisco's open-source guardrail rules for shell commands, Apache-2.0)
(`bundle-default`) and your own `.cedar` files (`user`). A fired policy can raise the decision but
never lower it. The command is never executed. The category result has `class_name` `shell_risk`
(ask or block) or `safe` (allow) and up to three `shell_risk` evidence spans. Disable it with the
model gate `{"cat-shell-risk-commander": false}`. See [Check shell
commands](../how-to/check-shell-commands.md) and
[Categories](categories.md#model-backed-l1-shell_command-tool_call).

## Language and evidence guarantees

Natural-language relationships and contextual identifiers support English and German.
Technical syntax (API-key prefixes, shell commands, SQL, JSON field names, PEM markers) is
language-neutral and is not translated. A German document can contain the same technical token
as an English document. This is pattern coverage, not a promise to understand every paraphrase.

The checked-in bilingual inventory tests require a DE/EN fixture for every PII and DLP regex
rule, every native Injection family, and all MCP policy entries. They check reachability and
source offsets. Existing source goldens and near-negative tests remain separate regression checks.

Exact original-text ranges are retained through lowercase, Unicode-confusable and zero-width
normalization. For decoded payloads whose character positions cannot be mapped exactly, the
component identifies the original encoded container as `transformed_source`; it never claims
that decoded offsets are original-text offsets.

## Enabling and disabling detectors

Native detectors are eligible when their category and L1 are enabled; model and rule gates can
narrow that set. To disable a complete detector without changing `max_level`, use an execution
gate with its `native:<name>` key. To
disable one stable PII, DLP, or Injection L1 rule while keeping its siblings, use `rules`. Missing
rule IDs inherit the shared defaults. For Injection, `native:injection_l1` disables the complete native stack,
also in the other attack categories its rules report under;
the former model keys such as `native:instruction_override` still disable only that internal
producer:

```python
scanner = SecurityGateway({
    "categories": ["pii", "dlp", "injection"],
    "l1": True, "l2": False, "l3": False,
    "models": {"native:instruction_override": False},
    "rules": {"pii_employee_id": False, "dlp_sql_statement": False},
})
```

See [Configuration → execution gates](../reference/configuration.md#execution-gates).
The complete set of accepted PII, DLP, DLP-relationship, and Injection rule IDs is listed in the
[L1 rule catalog](../reference/l1-rule-catalog.md).
