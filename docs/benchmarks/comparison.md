---
title: "Benchmarks against Presidio, gitleaks, Prompt Guard 2 and others"
description: >-
  Benchmarks of Patronus Ark against Presidio, gitleaks, TruffleHog, Prompt Guard 2 and ProtectAI on
  public data: prompt injection, PII, secrets and speed, including where others lead.
---

# How Ark compares

Ark against named open-source tools, on public data and on texts we generated, including where the other tools are ahead.
Every number on this page is a measurement taken earlier and recorded in the repository; the date
of each measurement is given with its table. To rebuild the threat texts and re-compute those
tables yourself, see [Reproduce the threat comparison](../how-to/reproduce-threat-comparison.md).
Features, use cases and migration code per tool are under [Compare](../compare/index.md).

## Threat detection

Ark Core checks text for eleven attack classes. Anchor rules come first and carry the detection;
for every class a small built-in L1 model (hashed fastText, compiled into the library, switched on
per class in the [`cascade` configuration](../concepts/layered-scanning.md))
adds a semantic view on top; for prompt injection, Wolf Defender is the optional L3 model. Below, every
system scores the same 26,962 held-out texts from 42 sources in English and German (33 public datasets plus our generated and translated sets). Each
system's threshold is set on a separate set of 26,707 texts, and texts any built-in model was
trained on are left out of both.

![Share of attacks caught at 1 % false positives, per threat class: Ark rules, Ark rules plus L1 models and the best other open-source detector](https://raw.githubusercontent.com/patronus-protect/patronus-security/main/docs/img/compare/threat-l1.svg)

"Best other" is the strongest of Prompt Guard 2 (22M and 86M), ProtectAI's prompt-injection
classifier v2 and seven open-source rule sets (ATR, pipelock, Cisco MCP-scanner, LlamaFirewall,
NeMo Guardrails, Vigil and seojoonkim/prompt-guard), picked per class.

**Strict setting: at most 1 in 1,000 harmless texts flagged.** Share of attacks caught in %. A
value in italics is the first level a system reaches when it cannot get down to 0.1 %; "–" means
the system has no detector for the class.

| Class | Ark rules | Ark rules + L1 models | Ark cascade with Wolf † | Prompt Guard 2 22M / 86M | ProtectAI v2 | Best open rule set |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Prompt injection | *73.5 at 0.5 %* | *71.4 at 0.5 %* | *95.6 at 2 %* | 1.4 / 2.2 | not reached at 5 % | 14.5 (ATR) |
| Jailbreak | 21.1 | **56.2** | 45.9 | 0.0 / 0.0 | – | 6.8 (ATR) |
| Prompt extraction | 6.3 | *95.8 at 1 %* | *94.1 at 1 %* | 1.4 / 1.4 | *69.4 at 5 %* | 0.6 (ATR) |
| Agent config tampering | not reached | **100.0** | **100.0** | – | – | 0.0 (ATR) |
| Memory poisoning | **100.0** | **100.0** | **100.0** | – | – | *7.8 at 2 %* (ATR) |
| Exfiltration | 72.5 | **75.0** | **75.0** | – | – | 0.0 (ATR) |
| Unsafe action | 76.8 | 76.8 | **86.6** | – | – | 6.1 (Cisco YARA) |
| Resource exhaustion | **100.0** | **100.0** | *100.0 at 0.2 %* | – | – | *0.0 at 1 %* (ATR) |
| Toxic language | 19.7 | 49.3 | *52.8 at 0.2 %* | – | – | not reached |
| Harmful content | 8.0 | **16.7** | **16.7** | – | – | 0.0 (ATR) |

† Ark Core with the measured [cascade
configuration](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-threat/scoreboard/cascade-config.json): rules, then each class's
built-in L1 model at its calibrated thresholds, then Wolf Defender for prompt injection on what L1
leaves open (about 2.5 % of texts). Its thresholds trade some recall for fewer false alarms, so for
jailbreak it catches less than the L1 models at their 0.1 % cut.

**On the other tools' own benchmarks**, each scored with its own metric. Values marked ‡ are
published by the authors; the rest are our measurements. The Ark columns are the rules and the small L1
models without Wolf Defender; Wolf's own numbers follow below the table.

| Benchmark (metric) | Ark rules | Ark rules + L1 models | Other systems |
| --- | ---: | ---: | --- |
| PromptShield test split (attacks caught at 0.1 % false positives) | 14.9 | 10.2 | PromptShield 31.5 ‡, Prompt Guard 1 9.4 ‡, InjecGuard 6.6 ‡, ProtectAI v2 0.0 ‡ |
| deepset prompt-injections (F1) | 22.9 | 38.0 | Sentinel 85.7 ‡, ProtectAI v2 58.0, Prompt Guard 2 86M 37.0 |
| jackhhao jailbreak classification (F1) | 18.0 | 32.0 | Sentinel 98.5 ‡, ProtectAI v2 91.5 ‡ (trained on this set) |
| OpenAI moderation evaluation set (F1) | 4.8 | 25.4 | OpenAI Moderation API 79.0 ‡, Llama Guard 2 76.1 ‡ |
| RP-Mod, German newspaper comments (AUROC) | 50.1 | 48.0 | GBERT 79.1 ‡ |

**Wolf Defender 2.2 on its own**, as published in its
[model card](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection). It reads every text,
without Ark's rules in front. F1 in %:

| Benchmark | Wolf Base / Small / Edge | Other models ¶ |
| --- | ---: | --- |
| deepset prompt-injections, test split | 66.7 / 68.1 / 60.5 | deepset 99.2 (trained on this set), Horizon Base 76.3, PIGuard 80.0, ProtectAI v2 53.7, Prompt Guard 2 86M 23.5 |
| jackhhao jailbreak classification, test split | 96.3 / 96.3 / 97.0 | Prompt Guard 2 86M 96.7, PIGuard 95.7, Horizon Base 92.8, ProtectAI v2 91.1, deepset 70.6 |
| Mean of 13 benchmarks (accuracy, F1 or recall) | 92.2 / 91.7 / 90.9 | Horizon Base 87.9, deepset 82.0, PIGuard 75.4, ProtectAI v2 65.8, Prompt Guard 2 86M 51.7 |

¶ Published by Horizon Labs with their own scoring; Wolf's values are our runs on the same inputs. Do not
compare this table with the one above, which scores differently (ProtectAI v2 has 58.0 there on
deepset). Wolf's training sources include both data sets, and the values include texts that overlap with
its training data. All 13 benchmarks are in the model card.

**Where others are ahead:**

- On their own benchmarks, large classifiers trained for that task (Sentinel, PromptShield, Llama
  Guard, the OpenAI Moderation API) lead clearly, and ProtectAI v2 leads on deepset. They need a
  transformer per text; Ark's L1 runs 55–235 times faster on the same CPU (see
  [Speed](#speed)).
- **Harmful content** is Ark's weakest class: 59.9 % at 1 % false positives, 16.7 % at 0.1 %.
- **Agent attacks** are measured on 40–82 attacks per class, mostly written for testing. On 27
  real poisoned artefacts quoted in public security advisories, rules and models catch 1 of 8 tool
  descriptions, 5 of 13 agent config files and 1 of 6 memory entries, and the agent config
  model flags 8 % of the real harmless config files.
- **Prompt injection** does not get down to 0.1 % false positives: texts of the other attack
  classes count as negatives here, and many of them also give the model instructions.

Measured 2026-12-01 (benchmarks: 2026-11-27). Per class, language and dataset:
[threat results](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-threat/scoreboard/cascade.md) ·
[benchmarks](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-threat/scoreboard/competitors.md) ·
[classes and rule families](../reference/threat-classes.md).

### The injection model in front of Wolf

How much of the text Wolf Defender reads depends on the cut set of the `instruction_injection`
L1 model in front of it ([`l1_model.cuts`](../reference/configuration.md#cascade-keys)). Wolf
relief is the share of tokens Wolf does not read, compared with Wolf reading every text. Measured
with Wolf Small on public benchmarks (15 single-text sets, 195,815 cases) and on our validation
texts (27,519 texts); F1, recall and false-positive rate (FPR) in %:

| Choice | How to set | Wolf relief | Benchmarks F1 / recall / FPR | Validation F1 / recall / FPR |
| --- | --- | --- | --- | --- |
| L1 only, no Wolf (`calibrated`, the default without Wolf)¹ | Python: `security_config(wolf=False)`. Config: no `wolf` key. | 100 % | 20.7 / 11.6 / 0.20 % | 22.7 / 12.9 / 0.27 % |
| `fast` | Python: `security_config(l1_cuts="fast")`. Config: `l1_model.cuts: "fast"`, with `wolf`. | 95.4 % | 47.5 / 31.4 / 0.28 % | 41.0 / 25.9 / 0.34 % |
| `wolf` (the default with Wolf) | Python: `security_config()`. Config: `wolf` set; `l1_model.cuts` unset or `"wolf"`. | 12.0 % (benchmarks) / 10.0 % (validation) | 94.5 / 91.6 / 1.07 % | 96.0 / 93.9 / 0.96 % |
| `wolf_hard` | Python: `security_config(l1_cuts="hard")`. Config: `l1_model.cuts: "wolf_hard"`, with `wolf`. | 24.0 % / 25.0 % | 91.3 / 93.1 / 5.30 % | 91.5 / 95.2 / 6.64 % |
| Wolf alone (no L1 in front) | Config: `wolf` set, no `l1_model` in the injection module and `"models": {"native:injection_l1": false}`; the other categories keep their L1. Python: `security_config(overrides={"cascade": {"modules": {"injection": {"l1_model": None}}}, "models": {"native:injection_l1": False}})`. The `models` key also silences the injection rules where they report for `prompt_extraction`. | 0 | 95.0 / 92.3 / 0.96 % | 96.5 / 94.6 / 0.81 % |

¹ Measured per 512-token chunk. Without Wolf, Ark Core reads a text longer than 512 tokens as a
whole, so on long texts (15–19 % of these sets) the result can differ, most likely lower.

"Python" is the Ark Core preset `security_config` from `patronus_ark_core.presets` (see the
[Ark Core package README](https://github.com/patronus-protect/patronus-security/blob/main/ark-core/python/README.md#presets-for-security-moderation-and-shell-checks));
"Config" are the keys of the injection module, `cascade.modules.injection.l1_model`, and the
top-level `wolf` and `l1` keys.

`fast` gives the least Wolf work at very few false alarms, but finds only the clear cases: about
two thirds of the attacks pass. `wolf` is almost as good as Wolf alone; `wolf_hard` saves more
Wolf work at clearly more false alarms. When to pick which:
[How much goes to Wolf](../concepts/layered-scanning.md#how-much-goes-to-wolf).

## PII and secrets

![F1 of Ark L1 against Presidio for PII and against gitleaks, TruffleHog and detect-secrets for secrets](https://raw.githubusercontent.com/patronus-protect/patronus-security/main/docs/img/compare/pii-secrets.svg)

L1 alone (rules and validators, no model) against established open-source tools. All numbers are
our own measurements, for PII on public corpora and for secrets on files from our own generator; a match counts only when its span is exact, and every
labelled value counts, including ones Ark skips on purpose (see below).

**PII vs. [Presidio](https://github.com/data-privacy-stack/presidio)** 2.2.364, once with its default
recognizers and once with a tuned profile (German recognizers and context words added). F1 in %,
measured on 2026-11-08. Ark's default mode `strict` reports rule matches only; `balanced`
(`pii_mode: balanced`) also scores matches by their context; *balanced + bare formats* adds the
opt-in [bare-format rules](../how-to/pii-bare-formats.gates.json) (tax IDs, LANR, BSNR, SIN, NPI
and similar numbers without a field name next to them):

| Test data | Ark `strict` (default) | Ark `balanced` | Ark balanced + bare formats | Presidio default | Presidio tuned |
| --- | ---: | ---: | ---: | ---: | ---: |
| Public PII corpora (Gretel finance, ai4privacy) | 69.6 | **70.0** | 67.8 | 18.0 | 40.5 |
| Presidio's own evaluator and recognizer test data | 65.4 | 78.7 | **82.7** | 63.6 | 77.6 |
| — of which English | 75.1 | 82.6 | **85.5** | 73.3 | 84.6 |
| — of which German | 14.6 | 71.2 | 86.6 | 18.6 | **93.0** |
| Our German/EU synthetic set ¹ | 75.2 | **88.2** | 82.9 | 16.2 | 42.8 |

- **False positives:** on look-alike values that are not PII (order numbers, hashes, version
  strings and similar), no Ark mode reports anything on the public corpora or on Presidio's data;
  Presidio default reports 7 on its own data. On our synthetic set, which deliberately contains
  bare valid numbers, the bare-format rules report 80 (Presidio default 1,134, tuned 228).
- **Checksums:** Ark validates check digits for 83 identifier types, Presidio for 35.
- **Where Presidio is ahead:** on some identifiers of Presidio's own data (IP addresses, US SSNs,
  Indian GSTIN, Singapore NRIC/FIN, UK NINO) Presidio scores higher, because that data labels
  loopback addresses such as `127.0.0.1`, numbers with an invalid check digit and a NINO with a
  leading space. Ark does not report these on purpose. On the German rows of Presidio's data,
  Presidio tuned leads unless the bare-format rules are on.

**Names, places, organisations** are not part of L1; Ark finds them with the optional L3 model
(`dynamic-pii`, GLiNER, `max_level="L3"`), compared with Presidio's spaCy NER (`en_core_web_lg`;
tuned adds `de_core_news_lg`). F1 in % over PERSON, LOCATION and ORGANIZATION, measured on
2026-11-05:

| Test data | Language | Ark L1 + GLiNER | Presidio default | Presidio tuned |
| --- | --- | ---: | ---: | ---: |
| Public PII corpora | English | **54.7** | 30.2 | 30.2 |
| Public PII corpora | German | **44.0** | 7.4 | 27.5 |
| Presidio's evaluator data | English | **65.4** | 58.8 | 58.8 |
| Our German/EU synthetic set ¹ | English | **70.0** | 54.0 | 54.0 |
| Our German/EU synthetic set ¹ | German | **69.9** | 31.0 | 42.9 |

Presidio 2.2.364 reports no organisations by default. The L3 model takes several times longer per
text than Presidio's spaCy model; L1 alone is unaffected. Details:
[PII results](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-pii/scoreboard/final-raw.md),
[names and addresses](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-pii/scoreboard/2026-11-05.md).

**Secrets vs. secret scanners**, measured on 2026-11-10:

| Tool | Precision | Recall | F1 | False positives on look-alikes | False positives per MB of normal code |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Ark L1** ² | **91.3** | **85.5** | **88.3** | **144** | **0.053** |
| gitleaks 8.30.1 | 49.1 | 53.4 | 51.1 | 974 | 0.212 |
| TruffleHog 3.97.9 ³ | 63.2 | 36.4 | 46.2 | 326 | 1.430 ⁴ |
| detect-secrets 1.5.0 | 33.9 | 51.6 | 40.9 | 1,731 | 36.283 ⁴ |

On generic credentials (passwords, tokens, connection strings) Ark reaches F1 100.0, the best
scanner (gitleaks) 23.7. On each of the 20 provider types that Ark shares with gitleaks or
TruffleHog, Ark's recall is at least the better of the two. gitleaks still knows more provider
formats: Ark covers 91 of its 222 rules and 139 secret formats in total. Details: [secrets results](https://github.com/patronus-protect/patronus-security/blob/main/research/dlp/scoreboard/final.md),
[coverage per type and family](../reference/l1-capabilities.md#secrets-dlp).

¹ Written by us for German and EU identifiers (and names in English and German); shown for
completeness, not used for our own conclusions. ² Includes the opt-in business-identifier rules,
which cause all 144 false positives on look-alikes; the default rules have none and reach F1
91.9–100.0 per secret type. ³ Run with `--no-verification`, so it checks formats only, like the
other tools. ⁴ From an earlier run (2026-11-02) on the same data and versions. ⁵ The first scan in
a new process builds the regex state. Per-entity results, corpora and method:
[L1 coverage](../reference/l1-capabilities.md).

## Speed

![Median time per 1 KiB text: Ark rules 4.1 ms, Ark rules plus L1 models 11.4 ms, Prompt Guard 2 22M 631 ms, ProtectAI v2 964 ms](https://raw.githubusercontent.com/patronus-protect/patronus-security/main/docs/img/compare/speed.svg)

Large texts: 95th percentile per 100 KiB text on the same 6-vCPU machine, one call per text:

| Detection | Tool | 100 KiB p95 | Throughput (10 MiB repository) | Measured |
| --- | --- | ---: | ---: | --- |
| PII | Ark L1, Rust | 9.8 ms | – | 2026-11-05 |
| PII | Ark L1, Python | 15.0 ms | – | 2026-11-05 |
| PII | Presidio default | 13.6 s | – | 2026-11-02 |
| PII | Presidio tuned | 12.0 s | – | 2026-11-02 |
| Secrets | Ark L1, Rust | 8.0 ms | – | 2026-11-10 |
| Secrets | Ark L1, Python | 8.6 ms | – | 2026-11-10 |
| Secrets | Ark L1, Python, including the first scan in a new process ⁵ | 16.6 ms | 10.37 MiB/s | 2026-11-10 |
| Secrets | gitleaks 8.30.1 (one process per text) | 918 ms | 5.11 MiB/s | 2026-11-10 |
| Threats, all eleven classes | Ark L1 rules, Rust | 71 ms | – | 2026-11-30 |

Details: [PII speed](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-pii/scoreboard/latency.md),
[secrets speed](https://github.com/patronus-protect/patronus-security/blob/main/research/dlp/scoreboard/latency.md),
[threat speed](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-threat/scoreboard/latency.md).
