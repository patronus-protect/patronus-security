---
description: >-
  Detect and redact PII in Python or Rust: IBANs, phone numbers, tax IDs and e-mail addresses with
  rules, names and addresses with a local model.
---

# Find personal data

At the end of this guide you will find personal data in customer messages, mask it by its
position before the text goes anywhere else, add names and addresses with a model, switch on the
opt-in number formats, tune the result when it reports too much or too little, and choose the
model's experts.

The running example: **a support chatbot** must not forward customer personal data (IBANs, phone
numbers, e-mail addresses, tax IDs, names) to the language model. Every customer message is
scanned first, and every finding is replaced by its label.

## Before you start

- Install the Python package (`pip install patronus-ark`) or add the Rust crates
  `patronus-ark` and `patronus-ark-core`; see [Installation](../getting-started/installation.md).
- Steps 1 to 5 and the rule fixes of Step 7 use only **L1**: fast rules with validators (check
  digits, formats), no model files and no network. Steps 6 to 10 use a model of about 320 MB,
  downloaded from Hugging Face on first use; Step 10 also downloads Orca Sonar Commander.
- Two terms used throughout:
    - A **category** is one kind of risk the scanner checks. This guide uses `pii` (personal
      identifiers found by rules) and `dynamic-pii` (names, places and other free-text entities
      found by a model). See [Categories](../concepts/categories.md).
    - A **level** is how much work the scanner spends: **L1** rules, **L2** small classifier
      models, **L3** larger transformer models. `pii` runs at L1 only; `dynamic-pii` runs at L3
      only. See [How a scan decides](../concepts/layered-scanning.md).

All test data on this page is made up. The IBAN `DE89370400440532013000` is the common German
example IBAN.

## What `pii` finds

`pii` reports **identifiers with a fixed form**: values a rule can recognize and, where the format
has one, verify with a check digit. Each finding has a label, such as `EMAIL`, `PHONE`, `IBAN`,
`CREDITCARD`, `STEUERID`, `SSN`, `PASSPORT_NUMBER`, `HEALTH_INSURANCE_NUMBER` or `VAT_ID_DE`:
contact details, payment and bank data, national and tax IDs, health, document and vehicle
numbers, business and record IDs, and device IDs. Every label with its rules, its check and its
default state is in [L1 coverage: PII](../reference/l1-capabilities.md#coverage).

`pii` does **not** find names, places, organisations or street addresses: they have no fixed form.
Step 6 adds them with `dynamic-pii`.

## Step 1: Scan a customer message

Create a gateway for the `pii` category at `max_level` `l1` and scan one message. The gateway is
built once and reused for every message.

=== "Python"

    ```python
    from patronus_ark import SecurityGateway

    scanner = SecurityGateway({"categories": ["pii"], "max_level": "L1"})

    message = (
        "Hi, this is Jane Doe. My order 4711 never arrived. "
        "Please refund it to DE89370400440532013000 or call me at +49 30 901820. "
        "My e-mail is jane.doe@example.com."
    )
    report = scanner.scan_all(message)
    for result in report["native"]:
        print(result["category"], result["level"], result["class_name"], result["confidence"])
        for span in result["evidence_spans"]:
            print("  ", span["label"], "characters", span["start_char"], "to", span["end_char"])
    ```

=== "Rust"

    ```rust
    use patronus_ark::{GatewayConfig, SecurityGateway};
    use patronus_ark_core::{cascade::SecurityLevel, SecurityCategory};

    fn main() {
        let config = GatewayConfig::new(vec![SecurityCategory::Pii], SecurityLevel::L1);
        let scanner = SecurityGateway::new(config).expect("valid config");

        let message = "Hi, this is Jane Doe. My order 4711 never arrived. \
                       Please refund it to DE89370400440532013000 or call me at +49 30 901820. \
                       My e-mail is jane.doe@example.com.";

        for result in scanner.scan_all(message).native {
            for span in &result.evidence_spans {
                println!("{} bytes {}-{}", span.label, span.start_byte, span.end_byte);
            }
        }
    }
    ```

Output (Python):

```text
pii L1 EMAIL 1.0
   IBAN characters 71 to 93
   PHONE characters 108 to 121
   EMAIL characters 136 to 156
```

Output (Rust):

```text
IBAN bytes 71-93
PHONE bytes 108-121
EMAIL bytes 136-156
```

There is one result for the category. `class_name` is not `safe`, so the message contains personal
data; it names one label (here `EMAIL`), not all of them. **Read `evidence_spans` for every
finding**: each span has the `label`, the matched `text`, a `score` and its position as
character offsets (`start_char`/`end_char`) and byte offsets (`start_byte`/`end_byte`). The
order number `4711` and the name `Jane Doe` are not reported: the first is not personal data, the
second has no fixed form (see Step 6).

In the default mode `strict`, every finding has `confidence` and `score` `1.0`: the rule and its
validator decide alone. Step 4 shows the scored modes.

## Step 2: Mask the findings before forwarding

The chatbot replaces every finding with its label and sends only the masked text to the language
model. Use character offsets with Python strings and byte offsets with Rust strings (they differ
as soon as the text has non-ASCII characters such as `ö`). Spans of different labels can overlap
(for example digits inside an IBAN that also pass another validator). `redact` from Ark Core
merges them into one replacement. In Rust it takes the report's `native` list as JSON, so add
`serde_json = "1"` to your `Cargo.toml`.

=== "Python"

    ```python
    from patronus_ark import SecurityGateway
    from patronus_ark_core import redact

    scanner = SecurityGateway({"categories": ["pii"], "max_level": "L1"})

    message = (
        "Hi, this is Jane Doe. My order 4711 never arrived. "
        "Please refund it to DE89370400440532013000 or call me at +49 30 901820. "
        "My e-mail is jane.doe@example.com."
    )
    print(redact(message, scanner.scan_all(message)))
    ```

=== "Rust"

    ```rust
    use patronus_ark::{GatewayConfig, SecurityGateway};
    use patronus_ark_core::{cascade::SecurityLevel, redaction::redact, SecurityCategory};

    fn main() {
        let config = GatewayConfig::new(vec![SecurityCategory::Pii], SecurityLevel::L1);
        let scanner = SecurityGateway::new(config).expect("valid config");

        let message = "Hi, this is Jane Doe. My order 4711 never arrived. \
                       Please refund it to DE89370400440532013000 or call me at +49 30 901820. \
                       My e-mail is jane.doe@example.com.";

        let native = serde_json::to_value(scanner.scan_all(message).native).expect("JSON");
        println!("{}", redact(message, &native, &["pii"], "[{label}]").expect("report of this text"));
    }
    ```

Output (Python and Rust):

```text
Hi, this is Jane Doe. My order 4711 never arrived. Please refund it to [IBAN] or call me at [PHONE]. My e-mail is [EMAIL].
```

The language model still sees what the customer wants, but not the identifiers. Keep the original
text only where you must (for example in your own ticket system), and log only the masked one.

## Step 3: Scan German messages

The rules and the context words they use are German and English, so the same gateway handles
both languages; there is no language setting. German identifiers such as the tax ID
(Steuer-ID), the tax number, the pension insurance number or the doctor number (LANR) have their
own rules with check digits.

```python
from patronus_ark import SecurityGateway

scanner = SecurityGateway({"categories": ["pii"], "max_level": "L1"})

message = (
    "Hallo, hier ist Erika Mustermann. Für die Rückerstattung: "
    "IBAN DE89370400440532013000, Steuer-ID 86095742719, Telefon 030 901820."
)
for result in scanner.scan_all(message)["native"]:
    for span in result["evidence_spans"]:
        print(span["label"], "characters", span["start_char"], "to", span["end_char"])
```

Output:

```text
IBAN characters 63 to 85
STEUERID characters 97 to 108
PHONE characters 118 to 128
```

The Steuer-ID is reported as `STEUERID` because it follows its field name and passes the check
digit. A German phone number without a country code, such as `030 901820`, needs a phone word
or phrase next to it (`Telefon`, `Tel.`, `erreichbar unter`, `Sie erreichen mich unter`,
`Meine Nummer ist`, `bitte melden:`, `gerne unter … anrufen`, `… ist meine Handynummer`); in a
phrasing without any of them it can stay unreported. Text in other languages still gets every identifier with a fixed form (an IBAN or a
card number looks the same in every language), but the field names and context words that some
rules need are German and English only.

## Step 4: Find numbers without a field name (`balanced`)

Customers do not always write the field name directly before the value. In the default mode
`strict`, many rules need it; in the mode `balanced` the scanner also scores a value by its
validator and by nearby words, and reports it when the score reaches 0.50. Set the mode with the
`pii_mode` key.

```python
from patronus_ark import SecurityGateway

message = "Meine Steuer-ID lautet 86 095 742 719, bitte für die Rechnung verwenden."

for mode in ["strict", "balanced"]:
    scanner = SecurityGateway({"categories": ["pii"], "max_level": "L1", "pii_mode": mode})
    for result in scanner.scan_all(message)["native"]:
        print(mode, result["class_name"], result["confidence"])
        for span in result["evidence_spans"]:
            print("  ", span["label"], "characters", span["start_char"], "to", span["end_char"], "score", span["score"])
```

Output:

```text
strict safe 1.0
balanced STEUERID 0.8
   STEUERID characters 23 to 37 score 0.8
```

`strict` does not report the grouped Steuer-ID, because the word `lautet` stands between field name
and value. `balanced` reports it with score 0.8: the check digit is valid and `Steuer-ID` is near.
In the scored modes `confidence` is the highest span score, so you can set your own cut-off on top.
`recall` reports more than `balanced`, including spelled-out forms such as
`jane [at] example [dot] com`; the threshold of each mode is in the
[PII mode table](../reference/result-schema.md#pii-score-and-modes).

How the score is computed (rule base, validator strength, context words and counter-words such as
"order number") is described in [PII and DLP scoring](../concepts/pii-and-dlp-scoring.md#the-pii-score).
In Rust, set `ScanGateMatrix { pii_mode: ScoreMode::Balanced, ..Default::default() }` and pass it
with `GatewayConfig::with_gates`.

## Step 5: Switch on bare number formats

Some identifiers are plain digits, or letters and digits, that look like any other number when
they stand alone: a US passport number, a nine-digit Canadian SIN or US SSN, a German BSNR. The
default rules, even in `balanced`, report them only with their field name or a word of their
label nearby, because a bare nine-digit number is usually an order, invoice or record number. For
data where such numbers do stand alone, each of these forms has an opt-in **bare rule**
(`<rule>_bare`), off in every mode.

The repository ships two ready-made gate files that switch them on:

| File | Contents |
| --- | --- |
| [`pii-bare-formats.gates.json`](pii-bare-formats.gates.json) | `pii_mode` `balanced` plus every bare rule (German Steuer-ID, tax number, LANR, BSNR and driver's licence; US SSN, ABA routing number and passport; Canadian SIN, Aadhaar, PAN, PESEL, UK and Indian plates, and more; the full list is in [Bare formats](../reference/configuration.md#bare-formats)). |
| [`pii-presidio-compat.gates.json`](pii-presidio-compat.gates.json) | The bare profile plus three compatibility rules that report values the default rules reject on purpose: loopback addresses such as `127.0.0.1` and never-assigned US SSNs. Meant for comparisons with Presidio, which reports such values. |

A gate file is plain JSON in the shape of the gateway's gate keys (`pii_mode`, `rules`). Download
it from the repository (for example
`curl -O https://raw.githubusercontent.com/patronus-protect/patronus-security/main/docs/how-to/pii-bare-formats.gates.json`)
and merge it into the gateway config:

=== "Python"

    ```python
    import json

    from patronus_ark import SecurityGateway

    with open("pii-bare-formats.gates.json") as f:
        bare_gates = json.load(f)

    messages = [
        "Please add A12803456 to my booking.",
        "Please put 435418165 on the form.",
    ]
    for name, gates in [("default", {}), ("bare formats", bare_gates)]:
        scanner = SecurityGateway({"categories": ["pii"], "max_level": "L1", **gates})
        for message in messages:
            for result in scanner.scan_all(message)["native"]:
                labels = [(s["label"], s["start_char"], s["end_char"], s["score"]) for s in result["evidence_spans"]]
                print(f"{name:<13}", result["class_name"], labels)
    ```

=== "Rust"

    ```rust
    use patronus_ark::{GatewayConfig, SecurityGateway};
    use patronus_ark_core::{cascade::{ScanGateMatrix, SecurityLevel}, SecurityCategory};

    fn main() {
        let json = std::fs::read_to_string("pii-bare-formats.gates.json").expect("gate file");
        let gates: ScanGateMatrix = serde_json::from_str(&json).expect("valid gates");

        let config = GatewayConfig::new(vec![SecurityCategory::Pii], SecurityLevel::L1).with_gates(gates);
        let scanner = SecurityGateway::new(config).expect("valid config");

        for message in ["Please add A12803456 to my booking.", "Please put 435418165 on the form."] {
            for result in scanner.scan_all(message).native {
                for span in &result.evidence_spans {
                    println!("{} bytes {}-{} score {:.2}", span.label, span.start_byte, span.end_byte, span.score);
                }
            }
        }
    }
    ```

    Add `serde_json` to `Cargo.toml` (`cargo add serde_json`).

Output (Python):

```text
default       safe []
default       safe []
bare formats  PASSPORT_NUMBER [('PASSPORT_NUMBER', 11, 20, 0.5)]
bare formats  FACILITY_NUMBER_BSNR [('FACILITY_NUMBER_BSNR', 11, 20, 0.5), ('SSN', 11, 20, 0.5), ('CA_SIN', 11, 20, 0.5)]
```

Output (Rust):

```text
PASSPORT_NUMBER bytes 11-20 score 0.50
FACILITY_NUMBER_BSNR bytes 11-20 score 0.50
SSN bytes 11-20 score 0.50
CA_SIN bytes 11-20 score 0.50
```

With the profile, the passport number is found without its field name. The second line shows
the price: nine bare digits fit three formats at once (a BSNR, a US SSN and a Canadian SIN), and
every bare finding scores exactly the `balanced` threshold 0.50. Bare rules still refuse values
inside longer numbers, under a key that names another value, or next to words such as "order" or
"invoice"; the exact rules are in [Bare formats](../reference/configuration.md#bare-formats).

Enable only the forms your data actually holds. One bare rule can be switched on by its id in
`rules`, without the rest of the profile and in any mode:

```python
from patronus_ark import SecurityGateway

scanner = SecurityGateway(
    {"categories": ["pii"], "max_level": "L1", "rules": {"pii_passport_number_us_bare": True}}
)
for result in scanner.scan_all("Please add A12803456 to my booking.")["native"]:
    print(result["class_name"], [(s["label"], s["start_char"], s["end_char"], s["score"]) for s in result["evidence_spans"]])
```

Output:

```text
PASSPORT_NUMBER [('PASSPORT_NUMBER', 11, 20, 1.0)]
```

In `strict` the finding scores `1.0`, like every `strict` finding.

## Step 6: Add names and addresses (`dynamic-pii`)

Names, cities and street addresses have no fixed form, so no rule can find them reliably.
`dynamic-pii` runs **mGLiNERx** at L3: a multilingual transformer that finds entities for labels
you choose at runtime (`person`, `city`, `street address`, `organization`, `date`, …). It runs
next to `pii`, which keeps finding the structured identifiers.

`dynamic-pii` needs `max_level` `l3` and its model files (about 320 MB plus about 6 MB per expert, downloaded once with
`"download": "missing"`). Call `warmup()` before the first scan; without the loaded model, Python
raises an error instead of silently returning no result.

=== "Python"

    ```python
    from patronus_ark import SecurityGateway

    scanner = SecurityGateway(
        {
            "categories": ["pii", "dynamic-pii"],
            "max_level": "L3",
            "download": "missing",
            "dynamic_pii": {"labels": ["person", "street address", "city"], "threshold": 0.5},
        }
    )
    scanner.warmup()

    messages = [
        "Hi, this is Jane Doe. My order 4711 never arrived at Example Street 12, Springfield. "
        "Please call me at +49 30 901820.",
        "Hallo, hier ist Erika Mustermann aus Köln, Musterstraße 5. Telefon: 030 901820.",
    ]
    for message in messages:
        print("---")
        for result in scanner.scan_all(message)["native"]:
            for span in result["evidence_spans"]:
                print(f'{result["category"]:<12} {span["label"]:<15} characters {span["start_char"]}-{span["end_char"]}  score {span["score"]:.3f}')
    ```

=== "Rust"

    ```rust
    use patronus_ark::{GatewayConfig, SecurityGateway};
    use patronus_ark_core::{cascade::SecurityLevel, DownloadPolicy, SecurityCategory};

    fn main() {
        let mut config = GatewayConfig::new(
            vec![SecurityCategory::Pii, SecurityCategory::DynamicPii],
            SecurityLevel::L3,
        );
        config.core.download = DownloadPolicy::Missing;
        config.core.dynamic_pii.labels = ["person", "street address", "city"].map(String::from).to_vec();
        config.core.dynamic_pii.threshold = 0.5;
        let mut scanner = SecurityGateway::new(config).expect("valid config");
        scanner.warmup().expect("warmup");

        let messages = [
            "Hi, this is Jane Doe. My order 4711 never arrived at Example Street 12, Springfield. \
             Please call me at +49 30 901820.",
            "Hallo, hier ist Erika Mustermann aus Köln, Musterstraße 5. Telefon: 030 901820.",
        ];
        for message in messages {
            println!("---");
            for result in scanner.scan_all(message).native {
                for span in &result.evidence_spans {
                    println!(
                        "{:<12} {:<15} bytes {}-{}  score {:.3}",
                        result.category, span.label, span.start_byte, span.end_byte, span.score
                    );
                }
            }
        }
    }
    ```

Output (Python):

```text
---
pii          PHONE           characters 103-116  score 1.000
dynamic-pii  person          characters 12-20  score 0.995
dynamic-pii  street address  characters 53-70  score 0.950
dynamic-pii  city            characters 72-83  score 0.952
---
pii          PHONE           characters 68-78  score 1.000
dynamic-pii  person          characters 16-32  score 0.996
dynamic-pii  city            characters 37-41  score 0.990
dynamic-pii  street address  characters 43-57  score 0.972
```

Output (Rust):

```text
---
pii          PHONE           bytes 103-116  score 1.000
dynamic-pii  person          bytes 12-20  score 0.995
dynamic-pii  street address  bytes 53-70  score 0.950
dynamic-pii  city            bytes 72-83  score 0.952
---
pii          PHONE           bytes 70-80  score 1.000
dynamic-pii  person          bytes 16-32  score 0.996
dynamic-pii  city            bytes 37-42  score 0.990
dynamic-pii  street address  bytes 44-59  score 0.972
```

The `dynamic-pii` result has the class `entities`; its spans carry your labels and the model's
score. The model handles English and German text. In the German message the byte offsets
(Rust) are larger than the character offsets (Python) after `Köln`, because `ö` takes two bytes.
Where `pii` and `dynamic-pii` cover the same range, masking merges the overlap; Step 7 shows how
to raise the threshold for one label.

**What it costs.** `pii` alone takes well under a millisecond per short chat message.
`dynamic-pii` runs a transformer on every text, so it takes far longer, needs a few seconds of
warmup and keeps its model in memory. Without experts (Step 8) it loads only its shared graph.
A repeated identical text is answered from the result cache (see
[Configure caching](configure-caching.md)). Use `dynamic-pii` where free-text entities matter, and
consider gating it: a conditional gate on `dynamic-pii` runs it only when another category's
result matches (example in [Dynamic PII](../reference/configuration.md#dynamic-pii)).

`labels` are the entity labels to find, `threshold` the lowest score to report, and
`label_thresholds` sets it per label (Step 7). Their defaults, chunking, size limits and timeouts
are in [Dynamic PII](../reference/configuration.md#dynamic-pii).

## Step 7: Tune false positives

A finding you do not want has one of three causes, each with its own fix.

**A rule matches something that is not personal data.** A section number with four parts looks
like an IPv4 address (version numbers after words such as `version`, `build`, `release` or
`updated the app to` are already left out). Find the rule id in the result's `matched_rules` and switch it off with
`rules`:

```python
from patronus_ark import SecurityGateway

message = "Section 10.2.0.1 of the handbook covers refunds."

scanner = SecurityGateway({"categories": ["pii"], "max_level": "L1"})
result = scanner.scan_all(message)["native"][0]
print(result["class_name"])
for rule in result["layers"][0]["details"]["matched_rules"]:
    print("  rule", rule["rule_id"], "bytes", rule["start_byte"], "to", rule["end_byte"])

tuned = SecurityGateway({"categories": ["pii"], "max_level": "L1", "rules": {"pii_ipv4": False}})
print("with pii_ipv4 off:", tuned.scan_all(message)["native"][0]["class_name"])
```

Output:

```text
IP_ADDRESS
  rule pii_ipv4 bytes 8 to 16
with pii_ipv4 off: safe
```

Switching a rule off removes it for every text, so do it only for labels your use case does not
need (a support chatbot for a shop may not care about IP addresses). The ids of all rules are in
the [L1 rule catalog](../reference/l1-rule-catalog.md#pii-rules). Rule switches can also be
sent per request (`enqueue(text, execution_gates={"rules": {...}})`).

**A scored mode or a bare rule reports too much.** Go back one step: from `recall` to `balanced`,
from `balanced` to `strict`, or enable fewer bare rules (Steps 4 and 5). `strict` with no bare
rules is the default because it has the fewest false positives.

**The model reports a wrong entity.** Raise the threshold of that label: a mention scoring below
it is dropped, the other labels keep `threshold`. With `"label_thresholds": {"city": 0.995}` the
German message of Step 6 loses its city (0.990) and keeps the rest:

```python
from patronus_ark import SecurityGateway

scanner = SecurityGateway(
    {
        "categories": ["pii", "dynamic-pii"],
        "max_level": "L3",
        "download": "missing",
        "dynamic_pii": {
            "labels": ["person", "street address", "city"],
            "threshold": 0.5,
            "label_thresholds": {"city": 0.995},
        },
    }
)
scanner.warmup()

message = "Hallo, hier ist Erika Mustermann aus Köln, Musterstraße 5. Telefon: 030 901820."
for result in scanner.scan_all(message)["native"]:
    for span in result["evidence_spans"]:
        print(f'{result["category"]:<12} {span["label"]:<15} characters {span["start_char"]}-{span["end_char"]}  score {span["score"]:.3f}')
```

Output:

```text
pii          PHONE           characters 68-78  score 1.000
dynamic-pii  person          characters 16-32  score 0.996
dynamic-pii  street address  characters 43-57  score 0.972
```

A threshold below 0.5 keeps mentions the model scores lower too: mGLiNERx decodes at each
label's own threshold.

**Something is missing.** If a value is not reported, check whether it has a field name or a
context word near it (Step 3), try `balanced` (Step 4), or enable its bare rule (Step 5). The
[accuracy per identifier](../reference/l1-capabilities.md#accuracy-per-identifier) shows where L1
is strong and where it is weak.

## Step 8: Switch on mGLiNERx experts (`experts`)

mGLiNERx has a shared span head that scores every label, and ten specialist experts that
rescore the labels they were trained for: `A` people, organizations, places, dates and personal
attributes; `B` medicine and health identifiers; `C` biology and genomics; `D` German legal texts;
`E` general entities; `F` places, addresses and vehicles; `G` media, entertainment and venues;
`H` science and technology; `I` dates, times, amounts and quantities; `K` occupations and
reference numbers. By default no expert runs. Name the ones you want in `experts`; the gateway
loads only those (and those of `conditional_experts`, Step 10).

1. List the labels and the experts:

    ```python
    from patronus_ark import SecurityGateway

    message = "Our nurse Jane Doe filed case number 2024-AZ-1187 at the Berlin office."
    for experts in ([], ["A", "K"]):
        scanner = SecurityGateway(
            {
                "categories": ["dynamic-pii"],
                "max_level": "L3",
                "download": "missing",
                "dynamic_pii": {"labels": ["person", "occupation", "case number"], "experts": experts},
            }
        )
        scanner.warmup()
        result = scanner.scan_all(message)["native"][0]
        print(f"--- experts {experts}")
        for span in result["evidence_spans"]:
            print(f'{span["label"]:<12} {span["text"]!r:<18} score {span["score"]:.3f}')
        for route in result["layers"][-1]["details"]["inference_groups"][0]["routing"]:
            print(f'  {route["label"]:<12} expert {route["expert"]}  tag {route["tag"]}')
    ```

2. Read the output. Each inference group's `routing` names, per label, the expert and BIO tag
   that rescored it, or `None` where the shared head scored it alone:

    ```text
    --- experts []
    occupation   'nurse'            score 0.785
    person       'Jane Doe'         score 0.992
    case number  '2024-AZ-1187'     score 0.992
      person       expert None  tag None
      occupation   expert None  tag None
      case number  expert None  tag None
    --- experts ['A', 'K']
    person       'Jane Doe'         score 0.992
    case number  '2024-AZ-1187'     score 0.992
      person       expert A  tag person
      occupation   expert K  tag occupation
      case number  expert K  tag case number
    ```

   A label goes to the first running expert, in the order `A` to `K`, that has a BIO tag of the
   same name. The experts change the result: here `K` does not keep `nurse` as an occupation.
   Compare both on your own texts before you switch experts on.

3. Keep an expert off for an API key or one request with its `models` gate, for example
   `"gates": {"models": {"mglinerx:K": false}}`: its labels go back to the shared head. A
   key's `false` cannot be turned on by a request.

## Step 9: Give a label to an expert's tag (`assignments`)

A label whose name no expert has as a tag goes to the shared head alone. `assignments` names
the expert and BIO tag for a label instead; the tags of each expert are listed in the model's
`experts.json`. Set, it replaces the match by name: a label it does not list goes to the shared
head alone.

1. Assign two labels:

    ```python
    from patronus_ark import SecurityGateway

    scanner = SecurityGateway(
        {
            "categories": ["dynamic-pii"],
            "max_level": "L3",
            "download": "missing",
            "dynamic_pii": {
                "labels": ["person", "employer", "booking"],
                "experts": ["A", "K"],
                "assignments": {
                    "employer": {"expert": "A", "tag": "organization"},
                    "booking": {"expert": "K", "tag": "travel booking reference"},
                },
            },
        }
    )
    scanner.warmup()

    message = "Jane Doe from Acme Corp changed her flight, booking code QX7P2L."
    result = scanner.scan_all(message)["native"][0]
    for span in result["evidence_spans"]:
        print(f'{span["label"]:<9} {span["text"]!r:<12} score {span["score"]:.3f}')
    for route in result["layers"][-1]["details"]["inference_groups"][0]["routing"]:
        print(f'  {route["label"]:<9} expert {route["expert"]}  tag {route["tag"]}')
    ```

2. Read the output:

    ```text
    person    'Jane Doe'   score 0.995
    employer  'Acme Corp'  score 0.975
    booking   'QX7P2L'     score 0.922
      person    expert None  tag None
      employer  expert A  tag organization
      booking   expert K  tag travel booking reference
    ```

   `person` is not listed in `assignments`, so the shared head scores it alone. An unknown
   expert or tag, an expert that does not run, a label that is not requested or one tag given to
   two labels is refused when the config or request is read.

## Step 10: Add experts for some texts (`conditional_experts`)

`conditional_experts` adds experts when another category's final result matches, as
`conditional_labels` adds labels. With routing on, `sensitive_document` comes from Orca's topics,
so the German legal expert `D` can run on legal texts only.

1. Add `D` for legal texts:

    ```python
    from patronus_ark import SecurityGateway

    scanner = SecurityGateway(
        {
            "categories": ["sensitive_document", "dynamic-pii"],
            "max_level": "L3",
            "download": "missing",
            "routing": {"enabled": True},
            "dynamic_pii": {
                "labels": ["person", "court"],
                "experts": ["A"],
                "conditional_experts": [
                    {"experts": ["D"], "when": {"pipeline": "sensitive_document", "classes": ["legal"]}}
                ],
            },
        }
    )
    scanner.warmup()

    messages = [
        "Hi team, Jane Doe will present the new product roadmap on Friday.",
        "Das Landgericht München I hat die Klage von Erika Mustermann gegen die Beklagte abgewiesen; "
        "die Berufung zum Oberlandesgericht ist zugelassen.",
    ]
    for message in messages:
        results = {result["category"]: result for result in scanner.scan_all(message)["native"]}
        pii = results["dynamic-pii"]
        print(f'--- sensitive_document: {results["sensitive_document"]["class_name"]}')
        for group in pii["layers"][-1]["details"]["inference_groups"]:
            print(f'  group experts {group["experts"]}')
        for span in pii["evidence_spans"]:
            print(f'{span["label"]:<7} {span["text"]!r:<26} score {span["score"]:.3f}')
    ```

2. Read the output:

    ```text
    --- sensitive_document: business_internal
      group experts ['A']
    person  'Jane Doe'                 score 0.994
    --- sensitive_document: legal
      group experts ['A', 'D']
    court   'Landgericht München I'    score 0.611
    person  'Erika Mustermann'         score 0.987
    court   'Oberlandesgericht'        score 0.564
    ```

   The gateway loads `A` and `D` at warmup; `D` runs only on the legal text. A rule that holds on
   some chunks of a long text runs the base labels again on those chunks with its experts added.
   A request may choose among the experts the gateway loads; one it does not load is refused.

## What's next

- [Find secrets and confidential data](find-secrets-and-confidential-data.md): API keys,
  passwords and classification markings with the `dlp` category.
- [Choose categories & levels](choose-categories-and-levels.md): combine `pii` with attack
  detection.
- [L1 coverage](../reference/l1-capabilities.md): accuracy and coverage of `pii` compared with
  Presidio.
- [Deploy the HTTP API](deploy-http-api.md): the same scans as a service.
