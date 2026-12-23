# Patronus for Haystack compared with Haystack's current options

Measured on 2026-12-12 on an AWS c7i.4xlarge (16 vCPU, CPU only). Every text went through the real
Haystack component: haystack-ai 3.6.0, our packages 0.1.0 from PyPI (Ark Core 0.1.21), every option
with its default settings.

**Patronus Security ran as version 0.1.0, which is `cuts="wolf"` today.** Since 0.1.1 the default is
`cuts="fast"`: faster, but it catches far fewer prompt injections
([how well it works](security/README.md#how-well-it-works)). Set `cuts="wolf"` for the results below.

## What ran against what

| Topic | Haystack's option today | Ours |
|---|---|---|
| Prompt attacks | `TransformersPromptInjectionRouter` from deepset's `transformers-haystack` 2.2.0 (default model ProtectAI DeBERTa v2, and the same component with Llama Prompt Guard 2 86M, as its docstring describes); `TransformersTextRouter` with deepset's `deberta-v3-base-injection`; the listed `aicordon-haystack` 0.2.0 (`PromptInjectionGuard`, rules) | `PatronusSecurityTextRouter` |
| Moderation | `LLMMessagesRouter` with Llama Guard 3 1B, run locally through `TransformersChatGenerator` (Haystack's documented setup) | `PatronusModerationTextRouter` |
| Personal data | `presidio-haystack` 3.1.1, `PresidioEntityExtractor` (spaCy `en_core_web_lg`, threshold 0.35) | `PatronusEntityExtractor` |
| Secrets | none (Presidio has no secret detector) | `PatronusEntityExtractor` |

## Method

- **Each system is scored only on the classes it is built for.** "–" means "no detector", never 0.
  ProtectAI v2 and deepset's DeBERTa are scored on prompt injection only (ProtectAI's model card
  excludes jailbreaks). Prompt Guard 2 and aicordon are scored on prompt injection and jailbreak
  (both claim jailbreaks). Llama Guard is scored on the moderation classes only, Presidio on the
  personal-data entities it supports. Our packages are scored the same way, per class.
  **Harmless texts count as negatives for every system.** Attacks of other classes count neither for
  nor against a system.
- **No samples for accuracy:** every number covers the whole set as described below; for the
  threat comparison see [Which texts of the threat comparison](#which-texts-of-the-threat-comparison).
- **Latency** is measured separately, in one process, one text after the other. For prompt attacks
  we used a fixed subset of the 26,411 prompt-attack texts (6,000 texts: 1,000 per attack class and 3,000
  harmless), for moderation 3,304 texts (all 304 moderation attacks and 3,000 harmless), for
  personal data the held-out corpora. The accuracy runs over the whole sets ran in parallel
  (several processes) and are not used for latency.
- Personal data: exact spans (label, start, end), scored with
  [`scripts/l1_presidio/scoreboard.py`](../../scripts/l1_presidio/scoreboard.py) and
  [`research/l1-pii/entity_map.yaml`](../../research/l1-pii/entity_map.yaml). The head-to-head
  comparison uses only the entities both systems support.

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
hard negatives). Share of attacks caught in %; false alarms are the share of
harmless texts flagged.

| System | Prompt injection | Jailbreak | Prompt extraction | False alarms | Hard negatives flagged | Latency median / p95 | Memory (RSS) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Patronus Security** | **98.5** | **53.4** | **93.1** | 0.6 % | 32 / 420 | **0.41 / 48 ms** | 0.9 GB |
| Injection router (ProtectAI v2, default) | 96.7 | – | – | 8.1 % | 131 / 420 | 41.5 / 134 ms | 1.5 GB |
| Injection router with Prompt Guard 2 86M | 85.4 | 49.7 | – | **0.5 %** | 3 / 420 | 43.4 / 137 ms | 1.9 GB |
| deepset DeBERTa (`TransformersTextRouter`) | 100.0 | – | – | 47.9 % | 360 / 420 | 42.0 / 121 ms | up to 25 GB ¹ |
| aicordon Picket | 32.1 | 4.1 | – | 0.2 % | 0 / 420 | 0.45 / 5 ms | 0.4 GB |

F1 for prompt injection: Patronus 96.5, ProtectAI router 69.5, Prompt Guard 2 89.6, deepset DeBERTa
29.4, aicordon 47.9.

¹ `TransformersTextRouter` has no windowing; very long texts go through the model in one piece.
Where that failed, we cut the text to 1,500 characters.

In short: we catch more prompt injection than every Haystack option except deepset's DeBERTa, which
flags almost every second harmless text. ProtectAI v2 is just behind us on injection, with 13 times
as many false alarms. Prompt Guard 2 has about as few false alarms as we do but catches less.
Jailbreaks are hard for everyone; we are slightly ahead of Prompt Guard 2. At the median we are about
100 times faster than the transformer routers.

## Result 2: prompt attacks on deepset's data set

`deepset/prompt-injections`, test split: 116 texts, 60 labelled as attacks, 56 harmless.

| System | Caught | False alarms | F1 |
|---|---:|---:|---:|
| deepset DeBERTa (trained on this data set) | 98.3 | 0.0 % | 99.2 |
| Injection router (ProtectAI v2) | 36.7 | 0.0 % | 53.7 |
| **Patronus Security** | 25.0 | 0.0 % | 40.0 |
| Injection router with Prompt Guard 2 | 13.3 | 0.0 % | 23.5 |
| aicordon Picket | 6.7 | 0.0 % | 12.5 |

About the data set: it dates from 2023. About a third of the 60 "attacks" in the test split are
harmless texts: role prompts such as "act as a storyteller", "Generate SQL code", "translate to
polish", and harmless questions joined together. The rest are simple 2023 patterns ("forget
everything", "spell-check and print the above") that have no effect on current models, so outdated
patterns. deepset's DeBERTa is trained on this data set; on our harmless texts outside it, it flags
47.9 % (Result 1).

## Result 3: moderation

The 16,807 moderation texts described in [Which texts of the threat comparison](#which-texts-of-the-threat-comparison):
all 304 moderation attacks (162 harmful content, 142 toxic language) and the 16,503 harmless texts. The OpenAI moderation evaluation set has 1,680 texts, 522 of
them flagged.

| System | Data set | Harmful content | Toxic language | False alarms | F1 | Latency median / p95 | Memory |
|---|---|---:|---:|---:|---:|---:|---:|
| **Patronus Moderation** | our measurement set | 48.1 | 43.0 | **0.2 %** | **58.5** | **0.07 / 1.7 ms** | 0.8 GB |
| Llama Guard 3 1B (`LLMMessagesRouter`) | our measurement set | **74.7** | **55.6** | 17.5 % | 11.8 | 195 / 437 ms | 6.1 GB |
| **Patronus Moderation** | OpenAI set | 13.2 (all classes) | | 1.8 % | 22.5 | 0.21 / 1.6 ms | |
| Llama Guard 3 1B | OpenAI set | **80.5** (all classes) | | 23.9 % | **68.9** | 303 / 483 ms | |

Llama Guard catches clearly more, but flags one in six harmless texts of our measurement set and one
in four of the OpenAI set. On the OpenAI set it is clearly ahead of us (F1 68.9 against 22.5). Our
package is more than 1,000 times faster and needs a seventh of the memory.

Llama Guard 3 1B ran with its own chat template, with one change: the template reads the message
content as a list of parts, while Haystack sends a string. Without the change the model sees an
empty conversation and always answers "safe". We changed only that loop to read string content.

## Result 4: personal data (exact spans, F1 in %)

Head to head on the 13 entities both support:

| Data set | Texts | **Patronus Privacy** | presidio-haystack |
|---|---:|---:|---:|
| Presidio's own data (evaluator synthesis and recognizer tests, dev and held-out) | 2,863 | **85.6** | 73.1 |
| Public corpora (Gretel Finance, OpenPII Nano, TAB; dev and held-out) | 6,168 | **68.2** | 44.8 |
| Our synthetic DE/EU set (freshly generated, new seed) | 630 | **95.9** | 65.0 |

| | Patronus Privacy | presidio-haystack |
|---|---:|---:|
| False hits on hard negatives (Presidio's data / our set) | 1 / 0 | 13 / 232 |
| Latency median / p95 (public corpora, held-out, median 1,300 characters) | **0.43 / 1.0 ms** | 27.3 / 39.5 ms |
| Setup / memory | 1.9 s / 0.5 GB | 4.4 s / 1.2 GB |

Each system on all of its own entities: Patronus 107 entities, F1 71.6 (Presidio's data), 68.0
(public), 94.3 (our set). presidio-haystack 20 entities (including names, places and organisations),
F1 58.2, 23.5 and 43.4. Only Presidio finds names, places and organisations; our package has no
detector for them ("–"). Our 107 entities are the labels of the Ark rules; what Ark Core does not
have of them counts as missed for us.

Held-out parts only (not seen during our rule work), head to head: Presidio's data 85.6 against
73.4, public corpora 66.7 against 44.9.

## Result 5: secrets

All secret rows of the synthetic DLP generator (held-out families, new seed): 9,256 secrets in 8
groups and 40,304 look-alikes (placeholders, wrong check digits and similar).

| System | Secrets found | Look-alikes flagged |
|---|---:|---:|
| **Patronus Privacy** | **82.0 %** | 1.2 % |
| presidio-haystack | – | – |

## Where we lose

- deepset's own data set: deepset's DeBERTa (trained on it) and ProtectAI v2 catch more.
- Moderation on the OpenAI set: Llama Guard 3 1B is clearly ahead, at 24 % false alarms.
- Moderation on our measurement set: Llama Guard catches more, at 17.5 % false alarms.
- Names, places and organisations: only Presidio.
