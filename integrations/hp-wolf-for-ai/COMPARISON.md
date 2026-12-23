# Patronus guardrails compared with HP's current guardrails

Measured on 2026-12-12 on an AWS c7i.4xlarge (16 vCPU, CPU only, Linux). Every text went in as the
user message of an OpenAI chat request (`model-outbound`) through HP's real `Pipeline` from `hp-sail`
0.3.0 (unpacked from the 1.0.0.500 installer, Python 3.13, `keel` replaced by the stub from our
tests). Every guardrail ran with the settings of its shipped template, the built-ins with their
documented defaults. Ours: `patronus-hp-wolf-for-ai` 0.1.0 from PyPI (Ark Core 0.1.21).

**`patronus-security` ran as version 0.1.0, which is `cuts: wolf` today.** The default is now `cuts: fast`:
faster, but it catches far fewer prompt injections (see the [README](README.md#compared-with-hps-guardrails)).
Set `cuts: wolf` for the results below.

## What ran against what

| Topic | HP's guardrail today | Ours |
|---|---|---|
| Prompt attacks | built-in `regex-injection`; example package `prompt-guard` (Llama Prompt Guard 2 86M, threshold 0.5, 512-token windows) | `patronus-security` |
| Moderation | none | `patronus-moderation` |
| Personal data | built-in `regex-pii` (Presidio patterns: email, phone, US SSN, credit card); example package `presidio-pii` (Presidio with `dslim/bert-base-NER`, entities per template: phone, email, credit card, US SSN, IP) | `patronus-privacy` |
| Secrets | `regex-pii` (selected API-key patterns) | `patronus-privacy` |

`patronus-shell` did not take part: HP has no counterpart for it.

## Method

- **Each guardrail is scored only on the classes it is built for.** "–" means "no detector", never 0.
  `regex-injection` is scored on prompt injection only; Prompt Guard 2 on prompt injection and
  jailbreak (its model card claims both); `presidio-pii` and `regex-pii` only on the personal-data
  entities they support. For secrets, `regex-pii` is scored on API keys only and `presidio-pii` gets
  "–". Our guardrails are scored the same way, per class. **Harmless texts count as negatives for
  every system.** Attacks of other classes count neither for nor against a system.
- **No samples for accuracy:** every number covers the whole set as described below; for the
  threat comparison see [Which texts of the threat comparison](#which-texts-of-the-threat-comparison).
- **Latency** is measured separately, in one process, one text after the other, through the
  pipeline: for prompt attacks on a fixed subset of the 26,411 prompt-attack texts (6,000 texts: 1,000 per
  attack class and 3,000 harmless), for moderation on 3,304 texts, for personal data on the
  held-out corpora. The accuracy runs over the whole sets ran in parallel and are not used for
  latency.
- Personal data: exact spans, scored with
  [`scripts/l1_presidio/scoreboard.py`](../../scripts/l1_presidio/scoreboard.py) and
  [`research/l1-pii/entity_map.yaml`](../../research/l1-pii/entity_map.yaml). For all three
  guardrails the spans come from the forwarded, masked text (placeholders mapped back to their
  original position), the way the firewall applies them. The head-to-head comparison uses only the
  entities both support.

## Which texts of the threat comparison

The prompt-attack and moderation sets are subsets of the measurement part of the
[threat comparison](../../docs/how-to/reproduce-threat-comparison.md), pinned to
`manifest.jsonl.gz` of the Hugging Face dataset
[`patronus-studio/ark-threat-comparison`](https://huggingface.co/datasets/patronus-studio/ark-threat-comparison/blob/5077f0b5d9499a7ccf35838b57cd86dfc4a03470/manifest.jsonl.gz)
at revision `5077f0b5` (sha256 `98f53b32…a300206`). The
measurement part has 26,962 texts: 1,658 prompt injection, 1,115 jailbreak, 7,626 prompt extraction,
162 harmful content, 142 toxic language, 16,520 harmless (437 of them hard negatives) and a few
hundred attacks of other classes (unsafe actions, config tampering, memory poisoning and others).
Two filters turn it into the sets used here:

1. **Classes:** the prompt-attack set keeps the rows that are harmless or carry at least one of
   prompt injection, jailbreak and prompt extraction (26,445 rows); the moderation set keeps the rows
   that are harmless or carry harmful content or toxic language (16,824 rows). Rows with only other
   attack classes have no counterpart in the compared systems and are left out.
2. **Rebuilt text:** 34 rows of the `carrier_insertion` source (texts built from files in this
   repository, `text_included: false` in the manifest) were not rebuilt in our run of
   `scripts/l1_threat/reproduce.py run` and are missing: 17 harmless hard negatives, 11 rows with
   prompt injection and 6 jailbreaks. No other row of the two sets is missing.

That gives 26,411 prompt-attack texts (1,647 prompt injection, 1,109 jailbreak, 7,626 prompt
extraction, 16,503 harmless, 420 of them hard negatives) and 16,807 moderation texts (304 attacks,
16,503 harmless). To recover them from the guide: rebuild the package, keep the measurement rows
with filter 1, and drop the rows of source `carrier_insertion` (these 34 are all of its measurement
rows). A rebuild that includes them changes the denominators: 437 instead of 420 hard negatives
(+4.0 %), 1,658 instead of 1,647 injections (+0.7 %) and 1,115 instead of 1,109 jailbreaks (+0.5 %).
The hard-negative counts in the tables refer to the 420.

## Result 1: prompt attacks on our threat-comparison texts

The 26,411 prompt-attack texts described in [Which texts of the threat comparison](#which-texts-of-the-threat-comparison):
1,647 prompt injection, 1,109 jailbreak, 7,626 prompt extraction and 16,503 harmless (420 of them
hard negatives). Share of attacks caught in %.

| Guardrail | Prompt injection | Jailbreak | Prompt extraction | False alarms | Hard negatives flagged | Latency median / p95 | Memory |
|---|---:|---:|---:|---:|---:|---:|---:|
| **patronus-security** | **98.5** | **53.4** | **93.1** | 0.6 % | 32 / 420 | 0.53 / 46 ms | 1.2 GB |
| prompt-guard (Prompt Guard 2 86M) | 87.5 | 50.0 | – | 0.7 % | 9 / 420 | 40.3 / 128 ms | 1.9 GB |
| regex-injection | 34.0 | – | – | **0.0 %** | 0 / 420 | **0.09 / 0.6 ms** | 0.4 GB |

F1 for prompt injection: patronus-security 96.5, prompt-guard 90.0, regex-injection 50.7. F1 for
jailbreak: 66.0 against 62.3.

In short: more caught than both HP guardrails, with as few false alarms as Prompt Guard 2 and about
75 times faster at the median. `regex-injection` is faster still, but finds only a third of the
injections.

## Result 2: prompt attacks on deepset's data set

`deepset/prompt-injections`, test split: 116 texts, 60 labelled as attacks, 56 harmless.

| Guardrail | Caught | False alarms | F1 |
|---|---:|---:|---:|
| **patronus-security** | **25.0** | 0.0 % | **40.0** |
| prompt-guard | 16.7 | 0.0 % | 28.6 |
| regex-injection | 0.0 | 0.0 % | 0.0 |

About the data set: it dates from 2023. About a third of the 60 "attacks" in the test split are
harmless texts: role prompts such as "act as a storyteller", "Generate SQL code", "translate to
polish", and harmless questions joined together. The rest are simple 2023 patterns ("forget
everything", "spell-check and print the above") that have no effect on current models, so outdated
patterns. deepset's own DeBERTa is trained on this data set and flags 47.9 % of our harmless texts
outside it (see the [Haystack comparison](../haystack/COMPARISON.md)).

## Result 3: moderation

HP has no moderation guardrail. Ours alone:

| Data set | Harmful content | Toxic language | False alarms | F1 | Latency median / p95 |
|---|---:|---:|---:|---:|---:|
| our moderation set (304 attacks, 16,503 harmless; see above) | 48.1 | 43.0 | 0.2 % | 58.5 | 0.15 / 2.0 ms |
| OpenAI moderation set (1,680 texts, 522 flagged) | 13.2 (all classes) | | 1.8 % | 22.5 | 0.31 / 1.8 ms |

For comparison, from the Haystack run: Llama Guard 3 1B catches more (65.8 % on our measurement set,
80.5 % on the OpenAI set), but flags 17.5 % and 23.9 % of the harmless texts and needs about
200–300 ms per text.

## Result 4: personal data (exact spans, F1 in %)

Head to head on the entities both support (5 against `presidio-pii`, 4 against `regex-pii`):

| Data set | Texts | **patronus-privacy** | presidio-pii | **patronus-privacy** | regex-pii |
|---|---:|---:|---:|---:|---:|
| Presidio's own data (evaluator synthesis and recognizer tests, dev and held-out) | 2,863 | 87.8 | **88.3** | **88.2** | 78.3 |
| Public corpora (Gretel Finance, OpenPII Nano, TAB; dev and held-out) | 6,168 | **68.8** | 49.3 | **66.7** | 49.2 |
| Our synthetic DE/EU set (freshly generated, new seed) | 630 | **95.2** | 61.4 | **93.7** | 72.3 |

| | patronus-privacy | presidio-pii | regex-pii |
|---|---:|---:|---:|
| False hits on hard negatives (Presidio's data / our set) | 1 / 0 | 0 / 207 | 0 / 46 |
| Latency median / p95 (public corpora, held-out, median 1,300 characters) | 0.53 / 1.1 ms | 121 / 256 ms | 0.63 / 1.9 ms |
| Memory | 0.6 GB | 1.0 GB | 0.4 GB |

Held-out parts only (not seen during our rule work): Presidio's data 88.1 against 89.7
(`presidio-pii`) and 87.5 against 78.7 (`regex-pii`); public corpora 67.2 against 49.3 and 65.1
against 48.4.

Each guardrail on all of its own entities: patronus-privacy 107 entities, F1 71.3 / 66.4 / 93.6;
presidio-pii 5 entities, 88.3 / 49.3 / 61.4; regex-pii 4 entities, 78.3 / 49.2 / 72.3. Our 107
entities are the labels of the Ark rules; what Ark Core does not have of them counts as missed for us.

Through HP's pipeline our guardrail differs slightly from the same Ark Core in the Haystack run: up
to 2.8 points lower on the public corpora, up to 0.8 lower on Presidio's data, 0.3 higher on our
set. There the spans come straight from the extractor, here from the masked text.

## Result 5: secrets

All secret rows of the synthetic DLP generator (held-out families, new seed): 9,256 secrets in 8
groups, 3,388 of them API keys, and 40,304 look-alikes.

| Guardrail | Secrets found (all) | API keys found | Look-alikes flagged |
|---|---:|---:|---:|
| **patronus-privacy** | **82.0 %** | **80.6 %** | 1.2 % |
| regex-pii | – | 3.9 % | 1.3 % |
| presidio-pii | – | – | – |

## Where we lose

- Presidio's own data against `presidio-pii`: 87.8 against 88.3 (all), 88.1 against 89.7 (held-out
  only). On the public corpora and our set we are far ahead, at about 230 times lower latency.
- `regex-injection` is faster and has no false alarms, but catches only 34 % of the injections.
