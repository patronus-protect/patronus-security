---
title: Presidio alternative for local PII detection
description: >-
  Patronus Ark and Microsoft Presidio compared for PII detection and redaction: features, F1 on public
  data, speed, where Presidio is the better choice, and how to move your code.
---

# Presidio alternative: Patronus Ark compared with Presidio

Patronus Ark and [Presidio](https://github.com/data-privacy-stack/presidio) both find and mask personal
data on your own machine. **Ark** is the better fit for identifiers with a fixed form (IBANs, tax IDs,
card numbers, phone numbers), for speed, and when the same scan should also find secrets and prompt
injection. **Presidio** is the better fit for images, tables, reversible encryption and recognizers you
write yourself in Python.

## When Presidio fits better

- **Images and tables.** Presidio redacts text in images (beta) and works on DataFrames and JSON. Ark
  reads text only.
- **Your own recognizers in Python.** Presidio takes a regex, a deny list or a Python class. In Ark, an
  own detector is a [Rust extension point](../how-to/external-l1-signals.md).
- **More ways to mask.** Presidio can replace, mask, hash, redact and encrypt a value, and decrypt it
  again. Ark replaces a finding with a text you choose; [putting values back](#step-3-put-the-values-back-into-the-answer)
  takes a few lines of your own.
- **PySpark jobs**, which Presidio documents.
- **German identifiers without a field name next to them**, if you tune Presidio for German: it then
  leads on the German rows of its own test data (93.0 against 71.2; Ark reaches 86.6 with its opt-in
  bare formats).

## Features

| | Patronus Ark | Presidio 2.2.366 |
| --- | --- | --- |
| Personal data with a fixed form | yes, [107 labels](../reference/l1-capabilities.md) | yes, [entities by country](https://data-privacy-stack.github.io/presidio/supported_entities/) |
| Check digits validated ¹ | 83 identifier types | 35 |
| Names, places, organisations | yes, with a GLiNER model (package `patronus-ark`) | yes, spaCy by default |
| Secrets: API keys, tokens, passwords | [139 formats](../how-to/find-secrets-and-confidential-data.md) | no secret detector ² |
| Prompt injection, jailbreaks, moderation | yes, [eleven classes](../reference/threat-classes.md) | – |
| Images | – | yes (beta) |
| Tables and JSON | text only | yes |
| Masking | replace | replace, mask, hash, redact, encrypt |
| Own detectors | Rust | Python, YAML |
| Languages out of the box | English and German context words | English; others by configuration |
| Use it from | Python, Rust, Node, HTTP | Python, PySpark, HTTP |
| License | Ark Core: MIT or Apache-2.0. Ark: AGPL-3.0 or commercial | MIT |

"–" means the tool is not built for it. ¹ Counted in Presidio 2.2.364. ² As shipped; you can add
recognizers of your own.

## Quality and speed

F1 in %, exact spans, every labelled value counts. Rules only on the Ark side, no model:

| Test data | Ark `strict` (default) | Ark `balanced` | Presidio default | Presidio tuned |
| --- | ---: | ---: | ---: | ---: |
| Public PII corpora (Gretel finance, ai4privacy) | 69.6 | **70.0** | 18.0 | 40.5 |
| Presidio's own test data | 65.4 | **78.7** | 63.6 | 77.6 |
| — of which German | 14.6 | 71.2 | 18.6 | **93.0** |

The public corpora label many identifier types that Presidio has no recognizer for. **On only the 13
entities both tools support**, the gap is smaller: 68.2 against 44.8 on public corpora and 85.6 against
73.1 on Presidio's own data. This run used a slightly different mix of texts, including ones we developed
against
([Haystack comparison](https://github.com/patronus-protect/patronus-security/blob/main/integrations/haystack/COMPARISON.md)).

| Speed | Ark (rules) | Presidio default |
| --- | ---: | ---: |
| 100 KiB text, 95th percentile | **9.8 ms** (Rust) · 15.0 ms (Python) | 13.6 s |
| Text of about 1,300 characters, median, inside Haystack | **0.43 ms** | 27.3 ms |

Presidio's time includes its spaCy model, which finds names; the Ark rules do not. With the GLiNER
model for names, Ark takes several times longer per text than Presidio. F1 for names, places and
organisations is in [How Ark compares](../benchmarks/comparison.md#pii-and-secrets).

## Move from Presidio to Ark

### Step 1: Replace the analyzer and the anonymizer

Before, with Presidio (`pip install presidio-analyzer presidio-anonymizer` and the spaCy model
`en_core_web_lg`):

```python
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

text = "Refund DE89370400440532013000, call +49 30 901820 or mail jane.doe@example.com."
results = analyzer.analyze(text=text, language="en")
print(anonymizer.anonymize(text=text, analyzer_results=results).text)
```

Output:

```text
Refund <IBAN_CODE>, call <PHONE_NUMBER> or mail <EMAIL_ADDRESS>.
```

After, with Ark Core (`pip install patronus-ark-core`, no model needed):

```python
from patronus_ark_core import Scanner, redact

scanner = Scanner({"categories": ["pii"]})

text = "Refund DE89370400440532013000, call +49 30 901820 or mail jane.doe@example.com."
report = scanner.scan(text)
for span in report["native"][0]["evidence_spans"]:
    print(span["label"], span["start_char"], span["end_char"], span["score"])
print(redact(text, report))
```

Output:

```text
IBAN 7 29 1.0
PHONE 36 49 1.0
EMAIL 58 78 1.0
Refund [IBAN], call [PHONE] or mail [EMAIL].
```

Build the scanner once and reuse it. The names of the findings differ:

| Presidio | Ark |
| --- | --- |
| `EMAIL_ADDRESS` | `EMAIL` |
| `PHONE_NUMBER` | `PHONE` |
| `IBAN_CODE` | `IBAN` |
| `CREDIT_CARD` | `CREDITCARD` |
| `US_SSN` | `SSN` |
| `IP_ADDRESS` | `IP_ADDRESS` |
| `PERSON`, `LOCATION` | your own labels, see step 2 |

Two behaviours differ too. Ark's default mode reports a finding or nothing, so there is no score
threshold to tune; `"pii_mode": "balanced"` adds [scores by context](../concepts/pii-and-dlp-scoring.md).
And `redact` accepts another replacement: `redact(text, report, replacement="<{label}>")`.

### Step 2: Add names and places

Names have no fixed form, so they need a model. It is part of the package `patronus-ark`:

```python
from patronus_ark import SecurityGateway
from patronus_ark_core import redact

scanner = SecurityGateway({
    "categories": ["pii", "dynamic-pii"],
    "max_level": "L3",
    "download": "missing",  # fetch the model once (about 130 MB)
    "dynamic_pii": {"labels": ["person", "city"], "threshold": 0.5},
})
scanner.warmup()

text = "Jane Doe from Berlin asks for a refund to DE89370400440532013000."
print(redact(text, scanner.scan_all(text), categories=["pii", "dynamic-pii"]))
```

Output:

```text
[person] from [city] asks for a refund to [IBAN].
```

Name `dynamic-pii` in `categories`: without it, `redact` masks only `pii` and `dlp`.

### Step 3: Put the values back into the answer

When a language model answers with a placeholder, you may want the real value back. Number the
placeholders and keep the values on your side:

```python
from patronus_ark_core import Scanner

scanner = Scanner({"categories": ["pii"]})


def mask(text):
    """Replace every finding with a numbered placeholder and keep the original values."""
    spans = [s for r in scanner.scan(text)["native"] for s in r["evidence_spans"]]
    values, parts, position = {}, [], 0
    for span in sorted(spans, key=lambda s: (s["start_char"], -s["end_char"])):
        if span["start_char"] < position:
            continue  # overlaps the finding before it
        placeholder = f'[{span["label"]}_{len(values) + 1}]'
        values[placeholder] = text[span["start_char"]:span["end_char"]]
        parts += [text[position:span["start_char"]], placeholder]
        position = span["end_char"]
    return "".join(parts) + text[position:], values


def restore(text, values):
    for placeholder, value in values.items():
        text = text.replace(placeholder, value)
    return text


masked, values = mask("Refund DE89370400440532013000 and confirm to jane.doe@example.com.")
print(masked)
answer = "Done, I sent the confirmation to [EMAIL_2]."  # what the language model returned
print(restore(answer, values))
```

Output:

```text
Refund [IBAN_1] and confirm to [EMAIL_2].
Done, I sent the confirmation to jane.doe@example.com.
```

## How this was measured

- **Accuracy:** 2026-11-08, Presidio 2.2.364 with its default recognizers and with a tuned profile
  (German recognizers and context words added). All modes, more data sets and false positives:
  [How Ark compares](../benchmarks/comparison.md#pii-and-secrets), per identifier:
  [L1 coverage](../reference/l1-capabilities.md).
- **100 KiB texts:** 2026-11-05 (Ark) and 2026-11-02 (Presidio), the same 6-vCPU machine.
- **13 shared entities and 1,300-character texts:** 2026-12-12, inside Haystack 3.6.0 with
  `presidio-haystack` 3.1.1, AWS c7i.4xlarge.
- **Code on this page:** run on 2026-12-24 with `patronus-ark` and `patronus-ark-core` 0.2.0 and
  Presidio 2.2.366, Python 3.12.
- **Reproduce it:** the scripts and the test data are in
  [`scripts/l1_presidio`](https://github.com/patronus-protect/patronus-security/tree/main/scripts/l1_presidio).

## Questions

**Is Ark a drop-in replacement for Presidio?** No. The calls and the names of the findings differ; the
steps above show the changes.

**Can I use both?** Yes. For example Ark in the request path and Presidio for images or tables.

**Does either tool find all personal data?** No, and neither project promises it. Test with your own
texts before you rely on it.

**Is Microsoft Presidio still maintained?** Yes. The project moved from `microsoft/presidio` to
[`data-privacy-stack/presidio`](https://github.com/data-privacy-stack/presidio); release 2.2.366 is from
October 2026.
