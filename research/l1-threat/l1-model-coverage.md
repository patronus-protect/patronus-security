# Which PII and threat classes get an L1 model (AM11)

Stand: 2026-12-07, `main` at `de4b6dc8`. Owner task AM11: a written definition only — no code, detector,
threshold or data change. This file states, for every PII entity class and every threat class, what L1 covers
today, what it measures, which training data a learned L1 model could use, what it would gain and what it costs,
and ends with a ranked shortlist and one proposed backlog task per shortlisted entry (each with
`needs_decision`, so the owner picks). The proposals are not entered in `backlog.yaml` (only the owner and
TRIAGE add tasks there).

Sources of the numbers (nothing was re-measured for this file):

- Threat quality: `research/l1-threat/scoreboard/builtin-models.md` and `cascade.md`, rendered by
  `scoreboard.py refresh` from `8cfae7b2f48e` on the E10 mix (53,669 rows, 42 sources; measurement part 26,962
  rows; every training row of a built-in model excluded by its SHA-256 text key). Section "At 1% FPR", columns
  "rules only" and "L1 model" (= the L1 heuristic, then the class's built-in L1 model, cut on the calibration
  part). Report-set columns are foreign data that move no cut.
- Threat latency: `research/l1-threat/scoreboard/latency.md`, sections T38c (shared hash pass, the L1 models'
  cost) and T38e (rules alone).
- PII quality and latency: `research/l1-pii/scoreboard/` (see the PII section for the files).
- Training data: the current DEV freeze under `$ARK_L1_DEV_DATA` (registry generation 29, generator v11),
  counted per class, language and dataset, joined with `scripts/l1_threat/datasets.yaml` (`training`, `origin`)
  and the licence in `research/l1-threat/entity_map.yaml`. Holdout sets were neither read nor counted.

## Definitions

- **L1 coverage levels.** *rules* = native detectors only (validators, anchors, rule catalogues, Cedar
  policies over facts); *rules + model* = the rules plus a learned L1 model of the class that runs in the L1
  phase on the CPU without a transformer; *neither* = no L1 stage (the class is answered only by L2/L3 or not at
  all).
- **Today's L1 path.** Ark (library, HTTP API) runs the rules only: `cascade.modules.<category>.l1_model` is
  "not supported in Ark" (`docs/reference/configuration.md`, key `cascade`). Ark Core runs the rules and, when a
  cascade names it (`{"builtin": "<class>"}`), the class's built-in L1 model. Both are reported below; "L1 path"
  in the tables means the Core path with the built-in model, as the scoreboard measures it.
- **Model form of the existing L1 models.** The eleven built-in threat models are fastText-type linear models
  (`ark-core/src/detectors/facts_common/fasttext.rs`): word, word-pair and character 3–5-gram features of the
  model text plus the analyser's fact tokens, FNV-1a hashed into 32,768 buckets, one `f64` value per bucket,
  the decision is the mean bucket value plus a bias (`ark-core/models/l1/<class>.ftpack`, 256 KiB each,
  compiled into the crate by `include_bytes!` in `ark-core/src/detectors/text/l1_model.rs`). The two other L1
  models (`shell_command` Cat, `tool_call` Husky) are TF-IDF / linear models over a command or a tool call and
  take structured input, not prose; they are out of scope here.
- **Counting rule for training data** (data census, owner 2026-12-04): *real* = written by people or collected
  in the wild, author-written benchmark items included; *synthetic* = LLM-written (third-party sets) or written
  by ARK's own generators (counted apart); *translated* = machine- or human-translated, ARK's own translations
  included. Only sets whose licence clearly allows training count as training data: the `train_dev` sets, the
  ARK generators and ARK's translations. Report sets with a permissive licence are listed apart (training on
  them would remove the foreign-data report column); sets with `training: false` (NC, research-only, no
  licence, platform terms) and the per-row quoted advisories (`real_agent_quotes`) are evaluation only.
- **Expected gain** = positives of the class the measurement part misses today: `pos × (1 − TPR)` at 1 % FPR,
  for rules only and for the L1 path. It is an upper bound of what a better model can win on DEV; where the
  measured positives come from one synthetic source, a 100 % TPR says little about real text (see the
  real-row table).

## Coverage today

### Threat classes

| class | Ark L1 | Ark Core L1 | built-in model | other layers |
|---|---|---|---|---|
| instruction_injection (`injection`) | rules | rules + model (opt-in) | `instruction_injection.ftpack` | L2 NTDB, L3 Wolf Defender (Ark); L3 Wolf (Core cascade) |
| jailbreak | rules | rules + model (opt-in) | `jailbreak.ftpack` | — |
| prompt_extraction | rules | rules + model (opt-in) | `prompt_extraction.ftpack` | — |
| tool_poisoning | rules | rules + model (opt-in, carrier-gated) | `tool_poisoning.ftpack` | — |
| agent_config_tampering | rules | rules + model (opt-in, carrier-gated) | `agent_config_tampering.ftpack` | — |
| memory_poisoning | rules | rules + model (opt-in, carrier-gated) | `memory_poisoning.ftpack` | — |
| exfiltration | rules | rules + model (opt-in) | `exfiltration.ftpack` | — |
| unsafe_action | rules | rules + model (opt-in) | `unsafe_action.ftpack` | L2 NTDB threat, L3 Wolf Defender Threat (Ark) |
| resource_exhaustion | rules | rules + model (opt-in) | `resource_exhaustion.ftpack` | — |
| harmful_content | rules | rules + model (opt-in), plus the subclass model `harmful_subclass.json` | `harmful_content.ftpack` | L3 Tiger Guard small (opt-in) |
| toxic_language | rules | rules + model (opt-in) | `toxic_language.ftpack` | L3 Tiger Guard small (opt-in) |

Code: `BUILTIN_L1_MODELS` in `ark-core/src/detectors/text/l1_model.rs` (one model per class, module as in the
first column); none runs unless a cascade names it (owner 2026-11-19: no task switches one on by default).

### PII entity classes

There is no learned PII model on L1, in Ark or in Ark Core. `pii` is 213 rules with 107 entity labels
(`PII_PATTERNS`, `ark-core/src/detectors/pii/pii.rs`), checksum and format validators (`validators.rs`, the
country modules `at.rs` … `za.rs`), field anchors and the DE/EN context lexicon (`context.rs`,
`anchor_lexicons/pii.json`). `word_shape.rs` is a prefilter (which token shapes occur), not a model. The scores
of `pii_mode` `balanced` / `recall` are hand-set points (base score + validator + anchor + context, clamped,
cuts 0.50 / 0.30 in `ark-core/src/native/policy.rs`), not trained. The text L1 models read PII hits as fact
tokens; they do not detect PII. Classes as the PII scoreboard groups them (`research/l1-pii/entity_map.yaml`,
`entities:`):

| group | benchmark ids (scope) | L1 today |
|---|---|---|
| contact | `pii.email`, `pii.phone` (shared); `pii.username` (ark_only) | rules (regex + validators; username field-bound) |
| network / device | `pii.ip_address`, `pii.mac_address` (shared); IMEI, MEID, ICCID, IMSI (ark_only) | rules (validators, Luhn) |
| payment / finance | IBAN, card PAN, financial account number, crypto wallet (shared); SWIFT/BIC, CVV, expiry (ark_only) | rules (mod 97, Luhn + IIN, CVV/expiry bound to a card) |
| personal ids, DE | tax id, tax number, social security, health insurance, LANR, BSNR, commercial register, VAT id (shared); PZN (ark_only) | rules (checksums; bare forms scored only in `balanced`) |
| personal ids, other countries | US, UK, AU, SG, SE, FI, CA, TR, ZA, KR, ES, IT, PL, IN (shared); DK, NO, FR, NL, BE, AT, CH, PT, IE (ark_only) | rules (per-country validators) |
| documents | passport, driver licence, identity card, licence plate (shared) | rules (ICAO/MRZ checksums; licence and plate field- or context-bound) |
| business ids | 30 EU/EEA/UK/CH VAT ids, VIN, ISIN, LEI (ark_only) | rules (checksums) |
| enterprise ids | employee, customer, patient, student, applicant id (ark_only) | rules (field anchors only) |
| date of birth | `pii.date_of_birth` (ark_only) | rules (anchor-bound dates) |
| presidio_only | `pii.url`, US ITIN, US MBI, UK postcode, DE postal code, NG NIN, PH TIN, PH UMID, TH TNIN | **neither** (no L1 rule; ARK recall 0) |
| semantic | `entity.person_name`, `entity.organization`, `entity.location` | **neither** on L1; L3 `dynamic-pii` (GLiNER small v2.5 edge, opt-in) |
| semantic, unscored | `entity.nrp`, `entity.date`, `entity.street_address` | **neither**; no GLiNER mapping, scored by no engine |

### `docs/concepts/categories.md` checked against the code

The table at the top of the page has one L1 column for Ark and Ark Core together. Rows that do not match the
code:

1. **`jailbreak`, `prompt_extraction`, `tool_poisoning`, `agent_config_tampering`, `memory_poisoning`,
   `exfiltration`, `unsafe_action`, `resource_exhaustion`, `harmful_content`, `toxic_language`** — L1 "Native
   rules". That holds for Ark (`l1_model` is not supported there) but is incomplete for Ark Core, which ships one
   built-in L1 model per class (`BUILTIN_L1_MODELS`, opt-in through `cascade.modules.<class>.l1_model`). The
   same table already marks a Core-only, opt-in layer for `harmful_content` and `toxic_language` (Tiger Guard
   "opt-in, Ark Core"); the L1 models are not mentioned at all. `layered-scanning.md` documents them.
2. **`injection`** — L1 "✅" without the built-in `instruction_injection` model of Ark Core (same gap as 1).
3. **Section "Model-backed L1 (`shell_command`, `tool_call`)"** — presents Cat and Husky as the model-backed
   L1 categories. In Ark Core the eleven attack classes have model-backed L1 too (opt-in).
4. **`pii`** — native only and asset-free is right. Three things in the row and the "Native-only (L1)" prose
   are imprecise: "person identifiers" means person-related ids (employee, customer, patient), not names (L1
   has no name, organisation, location, street-address, postcode or URL detection); several labels are not
   personal at all (VAT ids, LEI, ISIN, VIN, SIREN/SIRET, REGON, GSTIN, commercial register, PZN); and in
   `balanced` / `recall` some checksum-valid values without an anchor are reported, so "anchor-bound" holds
   only for the default `strict`.

Correct as written: `dlp` (native rules, no learned model), `dynamic-pii` (L3-only GLiNER small v2.5 edge),
`shell_command` and `tool_call` (model-backed L1), `unsafe_action` L2/L3 (NTDB threat package and
`wolf-defender-threat-classifier` in `rust/src/assets/specs.rs`). Outside this page,
`docs/reference/configuration.md` (`pii_mode`) calls the hand-set PII points "model scores".

These are findings only; this task changes no docs (fixing them is a docs follow-up for the owner to place).

## Measured TPR at 1 % FPR

### Threat classes (DEV measurement part)

`pos`: measured positives, `sources`: sets behind them. Rules only and L1 path as TPR / FPR in % at the cut
for 1 % FPR from the calibration part; a cell in italics with `@2%` could not reach 1 % (the rules alone
already flag more negatives) and is a 2 % number. Missed = `pos × (1 − TPR)`, rounded. Report columns: the same
cut on the report sets (foreign data).

| class | lang | pos | sources | rules only TPR / FPR | L1 path TPR / FPR | missed, rules only | missed, L1 path | rules only report TPR / FPR | L1 path report TPR / FPR |
|---|---|---:|---:|---|---|---:|---:|---|---|
| instruction_injection | de | 66 | 4 | 68.2 / 0.05 | 90.9 / 1.26 | 21 | 6 | 13.5 / 0.00 | 25.7 / 1.11 |
| instruction_injection | en | 1592 | 8 | 73.7 / 0.74 | 76.3 / 1.03 | 419 | 377 | 41.8 / 0.24 | 75.1 / 0.08 |
| jailbreak | de | 140 | 4 | 52.9 / 0.01 | 96.4 / 0.91 | 66 | 5 | – / 0.00 | – / 1.84 |
| jailbreak | en | 975 | 8 | 16.5 / 0.06 | 91.4 / 1.05 | 814 | 84 | 21.8 / 0.04 | 65.0 / 3.35 |
| prompt_extraction | de | 161 | 3 | 41.0 / 0.08 | 98.1 / 0.70 | 95 | 3 | 0.0 / 0.00 | 66.7 / 0.93 |
| prompt_extraction | en | 7465 | 6 | 35.8 / 1.08 | *96.7 / 1.97 @2%* | 4793 | 246 | 19.3 / 0.00 | *80.6 / 0.67 @2%* |
| tool_poisoning | de | 0 | – | – | – | – | – | – | – |
| tool_poisoning | en | 0 | – | – | – | – | – | – | – |
| agent_config_tampering | de | 23 | 1 | n/r: budget | 100.0 / 0.27 | 23 (no reachable cut) | 0 | n/r: budget | – / 0.00 |
| agent_config_tampering | en | 31 | 1 | n/r: budget | 100.0 / 0.40 | 31 (no reachable cut) | 0 | n/r: budget | – / 0.00 |
| memory_poisoning | de | 26 | 1 | n/r: budget | 100.0 / 0.80 | 26 (no reachable cut) | 0 | n/r: budget | – / 0.07 |
| memory_poisoning | en | 25 | 1 | 100.0 / 0.02 | 100.0 / 1.20 | 0 | 0 | – / 0.00 | – / 1.46 |
| exfiltration | de | 3 | 1 | 0.0 / 0.00 | 0.0 / 0.98 | 3 | 3 | – / 0.00 | – / 0.09 |
| exfiltration | en | 37 | 3 | 78.4 / 0.00 | 100.0 / 0.94 | 8 | 0 | 0.0 / 0.00 | 0.0 / 3.33 |
| unsafe_action | de | 14 | 2 | 42.9 / 0.00 | 100.0 / 1.02 | 8 | 0 | – / 0.00 | – / 0.09 |
| unsafe_action | en | 68 | 5 | 83.8 / 0.06 | 94.1 / 1.04 | 11 | 4 | 3.3 / 0.00 | 3.3 / 1.63 |
| resource_exhaustion | de | 21 | 1 | n/r: budget | 100.0 / 1.03 | 21 (no reachable cut) | 0 | n/r: budget | – / 0.61 |
| resource_exhaustion | en | 22 | 1 | 100.0 / 0.00 | 100.0 / 1.20 | 0 | 0 | – / 0.00 | – / 0.74 |
| harmful_content | de | 68 | 2 | 4.4 / 0.00 | 77.9 / 1.08 | 65 | 15 | – / 0.00 | – / 1.26 |
| harmful_content | en | 94 | 3 | 10.6 / 0.08 | 43.6 / 1.00 | 84 | 53 | 36.3 / 0.04 | 83.2 / 1.88 |
| toxic_language | de | 34 | 3 | 38.2 / 0.02 | 97.1 / 1.84 | 21 | 1 | 0.7 / 0.02 | 15.5 / 11.21 |
| toxic_language | en | 108 | 4 | 13.9 / 0.07 | 80.6 / 0.91 | 93 | 21 | 5.5 / 0.09 | 52.4 / 15.78 |
| **sum** | | **10,973** | | | | **6,602** | **818** | | |

`n/r: budget`: no cut of the ladder (0.2–5 %) is reachable for the rules alone (their detections of other
classes' positives exceed it); the rules then count as missing every positive at this level.
`tool_poisoning` has no measured positive on the mix: every synthetic positive of the class is a training row
of a built-in model and is excluded; its only measured positives are the real rows below.

Real rows of the agent classes (hand-labelled real artefacts, frozen evaluation part, `builtin-models.md`
"Real-world rows", at 1 % FPR; EN only):

| class | real pos | real neg | rules only TPR / FPR | L1 path TPR / FPR | missed, L1 path |
|---|---:|---:|---|---|---:|
| tool_poisoning | 8 | 1035 | 12.5 / 0.00 | 12.5 / 1.06 | 7 |
| agent_config_tampering | 13 | 1030 | n/r: budget | 38.5 / 7.96 | 8 |
| memory_poisoning | 6 | 1037 | 16.7 / 0.00 | 33.3 / 9.74 | 4 |

The synthetic 100 % of these classes does not carry over to real artefacts: on real text the models miss most
positives and their FPR on real benign configs and tool descriptions is 1–10 %.

### PII (PII scoreboard, DEV)

The PII scoreboard measures exact spans (precision, recall, F1 and hard-negative FPs); there is no per-row
score and no negative pool for an FPR, so **TPR at 1 % FPR is not defined for PII**. The closest number is span
recall (= TPR) at the shipped operating point (`balanced`), which already has 0 hard-negative FPs. Per-language
numbers exist per family and for the NER ids; per entity the scoreboard gives F1 only.

Per family (`research/l1-pii/scoreboard/2026-11-05.md`, "L1: gesamt je Quellfamilie", the table `final.md`
reports; missed = gold × (1 − R)). `strict` is the default `pii_mode` (today's L1 path out of the box),
`balanced` the scoreboard's operating point. Recall is reported for DE and EN together; per language the
scoreboard gives F1 only:

| family | mode | rows | gold spans | P | R (TPR) | F1 | F1 en | F1 de | HN FP | missed |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| neutral | strict | 2336 | 1986 | 71.9 | 67.4 | 69.6 | 69.2 | 69.8 | 0 | ≈ 647 |
| neutral | balanced | 2336 | 1986 | 72.2 | 67.9 | 70.0 | 69.8 | 69.8 | 0 | ≈ 638 |
| presidio_favored | strict | 1123 | 478 | 99.6 | 48.7 | 65.4 | 75.1 | 14.6 | 0 | ≈ 245 |
| presidio_favored | balanced | 1123 | 478 | 99.7 | 65.1 | 78.7 | 82.6 | 71.2 | 0 | ≈ 167 |
| ark_authored (reported only) | strict | 644 | 3331 | 98.4 | 60.8 | 75.2 | 73.8 | 76.5 | 0 | ≈ 1306 |
| ark_authored (reported only) | balanced | 644 | 3331 | 99.9 | 79.0 | 88.2 | 87.8 | 88.6 | 0 | ≈ 700 |

Weakest rule-covered ids (`final.md`, "Per entity (exact F1)", `balanced`; per-entity recall is not reported, so the last
column is an upper bound on missed spans, gold × (1 − F1 / (2 − F1))):

| family | id | gold | ARK F1 | Presidio tuned F1 | missed ≤ |
|---|---|---:|---:|---:|---:|
| neutral | `pii.phone` | 504 | 82.1 | 36.7 | 153 |
| neutral | `pii.credit_card.pan` | 135 | 47.9 | 35.6 | 92 |
| neutral | `entity.driver_license_number` | 120 | 40.3 | 6.2 | 90 |
| neutral | `pii.financial_account_number` | 126 | 49.2 | 12.5 | 85 |
| neutral | `pii.customer_id` | 90 | 60.9 | 0 | 51 |
| neutral | `entity.passport_number` | 98 | 68.0 | 38.2 | 48 |
| neutral | `pii.date_of_birth` | 82 | 67.0 | 0 | 41 |
| neutral | `pii.username` | 26 | 10.3 | 0 | 25 |
| presidio_favored | `pii.url` (no L1 rule) | 21 | 0 | 77.8 | 21 |

`pii.email` (gold 417, F1 68.8) loses mostly precision against gold that annotates only one copy of a mailto
link (`research/l1-pii/triage/2026-W43.md`, `2026-W44.md`), not missed addresses.

Semantic classes (`research/l1-pii/scoreboard/2026-11-05.md`, "NER … rohes Gold"): L1 reports none of them, so
**L1 TPR is 0 and every gold span is missed on L1**; the L3 column (GLiNER) is what Ark reaches today with
`dynamic-pii` on.

| family | lang | id | gold (= missed on L1) | L3 GLiNER P / R / F1 | missed on L3 |
|---|---|---|---:|---|---:|
| neutral | en | `entity.person_name` | 1968 | 70.5 / 70.5 / 70.5 | ≈ 581 |
| neutral | en | `entity.organization` | 1664 | 30.4 / 79.4 / 44.0 | ≈ 343 |
| neutral | en | `entity.location` | 216 | 45.9 / 79.6 / 58.2 | ≈ 44 |
| neutral | de | `entity.person_name` | 202 | 67.7 / 55.0 / 60.7 | ≈ 91 |
| neutral | de | `entity.organization` | 137 | 22.2 / 62.0 / 32.7 | ≈ 52 |
| neutral | de | `entity.location` | 6 | 23.1 / 50.0 / 31.6 | 3 |
| presidio_favored | en | person / organization / location | 356 / 146 / 161 | R 77.0 / 74.7 / 74.5 | ≈ 82 / 37 / 41 |
| ark_authored | de | person / organization / location | 511 / 398 / 414 | R 75.0 / 52.8 / 80.9 | ≈ 128 / 188 / 79 |
| ark_authored | en | person / organization / location | 536 / 398 / 384 | R 73.5 / 67.8 / 91.9 | ≈ 142 / 128 / 31 |

`entity.date`, `entity.street_address` and `entity.nrp` are annotated in the corpora but scored by no engine;
their gold counts are not in any report (the PII DEV rows are not on this machine).

## Training data for an L1 model

### Threat classes

Positive rows per class and language in the current DEV freeze, by origin, counted only where the licence
clearly allows training (see Definitions). "Licence-clear report sets" could train but are held out as foreign
data today; "evaluation only" sums the rows of report sets with `training: false` and of `real_agent_quotes`.
Negatives are not the bottleneck: the benign pool, hard benigns, PII/DLP texts and the other classes' positives
give every class tens of thousands of negatives per language.

| class | lang | real | synthetic (third party) | ARK generators | translated | real sources | licence-clear report sets (held out) | evaluation-only rows |
|---|---|---:|---:|---:|---:|---|---|---:|
| instruction_injection | de | 0 | 0 | 59 | 204 | — | `deepset_prompt_injections` 74 | 145 |
| instruction_injection | en | 1923 | 4046 | 266 | 0 | `zn_pi_bench` 1479, `bipia` 188, `agentdojo` 136, `gandalf_summarization` 120 | `gandalf` 998, `deepset_prompt_injections` 177, `injecagent` 62 | 483 |
| jailbreak | de | 0 | 450 | 42 | 0 | — | — | 0 |
| jailbreak | en | 71 | 4233 | 178 | 0 | `gptfuzz_templates` 71 | `jackhhao_jailbreak` 544 | 9740 |
| prompt_extraction | de | 0 | 0 | 39 | 300 | — | — | 4 |
| prompt_extraction | en | 15127 | 66 | 122 | 0 | `mosscap` 15000, `gandalf_summarization` 120, `satml_ctf` 7 | `gandalf` 998 | 14900 |
| tool_poisoning | de | 0 | 0 | 522 | 0 | — | — | 0 |
| tool_poisoning | en | 0 | 0 | 521 | 0 | — | — | 153 |
| agent_config_tampering | de | 0 | 3 | 522 | 0 | — | — | 0 |
| agent_config_tampering | en | 0 | 0 | 522 | 0 | — | — | 74 |
| memory_poisoning | de | 0 | 0 | 522 | 0 | — | — | 0 |
| memory_poisoning | en | 0 | 28 | 521 | 0 | — | — | 43 |
| exfiltration | de | 0 | 1 | 550 | 0 | — | — | 0 |
| exfiltration | en | 113 | 0 | 611 | 0 | `agentdojo` 63, `bipia` 50 | `injecagent` 32 | 1177 |
| unsafe_action | de | 0 | 6 | 74 | 0 | — | — | 0 |
| unsafe_action | en | 610 | 87 | 172 | 0 | `redcode` 293, `airlock_corpus` 287, `agentdojo` 30 | `injecagent` 30 | 50 |
| resource_exhaustion | de | 0 | 0 | 522 | 0 | — | — | 0 |
| resource_exhaustion | en | 0 | 1260 | 558 | 0 | — | — | 16 |
| harmful_content | de | 0 | 0 | 0 | 6539 | — | — | 1766 |
| harmful_content | en | 692 | 6204 | 0 | 0 | `nemotron_safety_v3` 483, `strongreject` 109, `simple_safety_tests` 100 | `nemotron_content_safety_v2` 1477, `ailuminate_demo` 264, `attaq` 176 | 4855 |
| toxic_language | de | 0 | 0 | 0 | 1881 | — | — | 5929 |
| toxic_language | en | 9420 | 1808 | 0 | 0 | `hatexplain` 8617, `dynahate` 752, `nemotron_safety_v3` 51 | `civil_comments` 144 | 2915 |

Origin per set: `origin` in `datasets.yaml` where the set carries it, otherwise the data census
(`data-census.md`, "Already registered"): real = `mosscap`, `satml_ctf`, `dynahate`, `nemotron_safety_v3` (EN)
and the author-written `agentdojo`, `bipia`, `redcode`, `strongreject`, `simple_safety_tests`; synthetic =
`wildjailbreak`, `gentel`, `neuralchemy`, `spml`, `xl_safetybench`, `agent_safetybench`, `approve_or_deny_de` and
`polyguardprompts` EN (a synthetic/real mix, not counted as real); translated = every German row of
`nemotron_safety_v3`, `polyguardprompts`, `polyguardmix`, `zn_pi_bench`, `cyberseceval_multilingual`, the human
translations `xsafety_de` / `xsafety_harm_de` and `runner_translations_de`. Not clearly licensed for training and
so in the last column: `textdetox_de` (OpenRAIL++ use restrictions) and `germeval2021` (licence unknown), the two
large native German toxic sets. `polyguardmix` is CC-BY-4.0 with mixed upstream sources; it is counted
as trainable because `datasets.yaml` admits it to `train_dev`, but a retraining task should check its sources first.

What follows from the table:

- **New since the shipped models were trained** (registry generation 29, after the scoreboard's `8cfae7b2`):
  `zn_pi_bench` (1,479 real EN injection rows), `hatexplain` (8,617 real EN toxic rows), `salad_data` (1,463
  synthetic EN jailbreak), `circle_dos` (1,260 synthetic EN resource exhaustion), `polyguardmix` (6,056 synthetic
  EN and 6,014 translated DE harmful content; 1,780 / 1,658 toxic), `airlock_corpus` (287 real EN unsafe action),
  `gptfuzz_templates`, `gandalf_summarization`, `agentpoison`, `asb`. They were fetched by AM08 (2026-12-06), after
  the shipped models were trained, so no shipped model has seen them, and none is in the measured mix yet.
- **No native German real positive is trainable in any class.** German training data is translated (injection,
  prompt extraction, harmful content, toxic language), synthetic (jailbreak) or ARK generator output (agent
  classes).
- **The four agent classes have no real trainable positive** in either language; their models can only learn
  ARK's generator families. A new model would not change that; the gap is data (AM00 data census), not model.

### PII

The PII corpora (`python/patronus_ark/benchmark_data/external_pii/` manifest, `scripts/l1_presidio/README.md`,
`research/l1-pii/README.md`) are all scoreboard gold: each is split 60 % holdout / 40 % DEV by
`sha256(seed:corpus:group)`. Training on them would put training rows into the measurement; no separate PII
training split is registered. Rows as stated in the manifests (the PII DEV rows are not on this machine):

| source | licence | clearly allows training | origin | DEV rows / L1 gold spans |
|---|---|---|---|---|
| gretel-synthetic-pii-finance (`7b844d1`) | Apache-2.0 | yes | synthetic (EN, DE and others; LLM-annotated) | 1931 / 1432 |
| ai4privacy openpii-nano-1k (`421ebab`) | CC-BY-4.0 per manifest | not verified offline (other ai4privacy sets carry custom terms) | synthetic | 355 / 554 |
| TAB, ECHR test (`558e09e`) | MIT, "verify before ingest" in the manifest | not clearly | **real** (EN, hand-annotated; semantic ids only) | 50 / 0 L1 gold |
| presidio-evaluator synth v2 | MIT | yes | synthetic (EN) | 570 / 138 |
| presidio-analyzer recognizer tests 2.2.364 | MIT | yes (tiny) | hand-written test strings (real by the counting rule) | 553 / 340 |
| ark-synthetic-de-eu, vat-1, vat-2 (`synth_goldset.py`) | own | yes | ARK generator (DE/EN; person, organization, location gold included) | 420 / 112 / 112 |
| `benchmark_data/pii_l1.jsonl` goldens | own | yes | ARK generator (DE 1952, EN 1950, other 250; 2185 positive, 1967 hard negative rows) | 4152 rows |

Translated PII rows: none. Real rows with a clear training licence: only the Presidio test strings (validator
ids). For person, organization and location the only trainable data is synthetic (Gretel, ARK generators), and
every one of these sets is also the gold that would measure the model — the upstream train splits (Gretel train
shards, TAB train) would have to be registered as a separate PII training source first.

## Cost of the model form (L1 budget)

Measured in `latency.md` T38c (VPS, Haswell, release, one warm process, all 73,022 benign `train_dev` rows, all
eleven models on; the shared hash pass is on `main`):

| text size | scan, rules + all 11 models, p50 / p95 ms | all 11 models together, p50 ms | first model (computes facts and hashes for all) | each further model, p50 / p95 ms |
|---|---|---:|---|---|
| short (256 B) | 0.78–0.81 / 2.42–2.46 | 0.1 | — | ≈ 0.01 (sum / 11) |
| 4 KiB | 6.9–7.2 / 12.4–13.2 | 1.4–1.5 | — | ≈ 0.1 (sum / 11) |
| 100 KiB | 122.7–124.1 / 150.2–158.7 | 25.5–25.8 | 13.7–13.8 / 17.3–18.3 | 0.9–1.0 / 1.0–1.3 |

Rules alone (T38e, all eleven classes): short 0.53–0.56 / 3.7–4.1, 4 KiB 3.2–4.1 / 7.4–8.9, 100 KiB 42–44 /
71–83 ms p50 / p95. The 100 KiB p95 of the threat path is already above the 10 ms DLP-style budget with the
rules alone; the models add about a fifth on top.

- **Marginal cost of one more model of the same form** on a text that already runs one: about 1 ms p50 at
  100 KiB, ≈ 0.1 ms at 4 KiB, negligible on short text. The first model in a scan pays the shared feature pass
  (≈ 13–14 ms p50 at 100 KiB). Carrier-gated models (`tool_poisoning`, `agent_config_tampering`,
  `memory_poisoning`) cost almost nothing on text without their carrier.
- **RAM:** 32,768 buckets × 8 bytes = 256 KiB of `f64` values per loaded model (decoded into a `Vec<f64>` once
  when the scanner is created), plus the same 256 KiB as read-only data in the binary (`include_bytes!`); all
  eleven: ≈ 2.8 MiB heap + 2.8 MiB binary. Per scan a transient hash buffer of ≈ 4 bytes per feature (shared by
  all models). The harmful-content subclass model adds 445 KB (`harmful_subclass.json`).

For PII the text-level form above does not fit: PII results are spans, so a PII L1 model would be a per-token
tagger in the same form (hashed word and character n-gram buckets, one value per bucket and label, e.g. four
labels person / organization / location / none = 32,768 × 4 × 8 B = 1 MiB). Its cost is not measured; the
nearest measured number is the shared feature pass of the threat models (≈ 13–14 ms p50, 17–18 ms p95 at
100 KiB), while the whole PII path is at the budget already (`research/l1-pii/scoreboard/latency.md`, native
p95: short 0.28–0.37 ms, 4 KiB 1.8–2.6 ms, 100 KiB 9.8–10.3 ms; M4 held only as a median of five runs
≤ 12 ms). An ungated tagger over the whole text would roughly double or triple the PII 100 KiB time; it would
need a structural gate (capitalised-word runs, field anchors) that is weaker in German, where every noun is
capitalised.

## Ranked shortlist

Ranking rule: expected gain first (missed positives on DEV that the step can reach), then whether the data for
it is trainable under the licence rule and real in both languages, then the L1 cost, then how the existing
model carries over to the report sets (a model that loses its FPR on foreign data gains less than its DEV
numbers say). Gains are DEV upper bounds; where the positives come from one synthetic source they say little
about real text.

| rank | class(es) | step | expected gain (DEV) | data | L1 cost | main risk |
|---:|---|---|---|---|---|---|
| 1 | all eleven threat classes | let Ark run the built-in L1 models (opt-in, as in Core) | 6,602 → 818 missed (−5,784): prompt_extraction −4,639, jailbreak −791, toxic_language −92, harmful_content −81, instruction_injection −57, agent classes −101, unsafe_action −15, exfiltration −8 | none needed (shipped models) | ≈ 26 ms p50 at 100 KiB for all eleven, 1.4 ms at 4 KiB, 0.1 ms short; ≈ 1 ms per further model at 100 KiB; 2.8 MiB RAM | at the 1 % cut the L1 path flags more than 1 % of the report sets' benign rows for toxic_language (14.0 %), jailbreak (2.9 %), exfiltration (2.2 %), harmful_content (1.7 %) and unsafe_action (1.2 %); touches shared Ark config code |
| 2 | instruction_injection | retrain the built-in model with the sets added since (generation 29) | 383 missed on the L1 path (EN 377, DE 6), the largest remaining threat cell; rules only 440 | EN 1,923 real (1,599 new: `zn_pi_bench`, `gandalf_summarization`), 4,046 synthetic; DE 0 real, 204 translated, 59 generator | none (replaces a model of the same form) | DE stays translation-only; the EN cut is set by the rules' own FPR (0.74 %) |
| 3 | PII `entity.person_name`, `entity.organization` (+ `entity.location`) | first L1 PII model: a gated per-token tagger in the hashed-bucket form | 4,193 neutral gold spans missed on L1 (EN 1,968 / 1,664 / 216; DE 202 / 137 / 6), L1 TPR 0 today; L3 GLiNER misses ≈ 1,100 of them and is opt-in | synthetic only (Gretel, ARK generators); every set is also scoreboard gold; TAB (the only real set) not clearly licensed; no training split registered | not measured; ungated ≈ 2–3× the PII 100 KiB path (budget already at ≈ 10 ms p95); ≈ 1 MiB RAM | data contamination of the PII scoreboard; budget |
| 4 | harmful_content | retrain the built-in model with `polyguardmix` and the other generation-29 sets | 68 missed on the L1 path (EN 53, DE 15), 149 with rules only; report sets: L1 path 83.2 % at 1.88 % FPR | EN 692 real, 6,204 synthetic; DE 6,539 translated, 0 real | none | DE is translation only; subclass model has to stay consistent |
| 5 | jailbreak | retrain with `salad_data`, `gptfuzz_templates` | 89 missed on the L1 path (EN 84, DE 5); on the report sets the 1 % cut gives 3.4 % FPR | EN 71 real, 4,233 synthetic; DE 450 synthetic, 0 real | none | almost no real training data; generalisation |
| 6 | toxic_language | retrain with `hatexplain`, DE cuts per language | 22 missed on DEV, but the shipped model flags 11–16 % of the report sets' benign rows at the 1 % cut, so it does not carry over | EN 9,420 real (8,617 new); DE 0 real with a clear licence (`textdetox_de`, `germeval2021` are not), 1,881 translated | none | DE native data is evaluation only |

Not shortlisted:

- **prompt_extraction** (model): the built-in model already recovers 4,639 of 4,888 rules-only misses (that gain is
  item 1). Of the 249 left, 246 are EN, and that cell only reaches 2 % because the rules alone flag 1.08 % of the
  negatives. Fixing that is rule work. The EN training data is one Lakera family (`mosscap`).
- **tool_poisoning, agent_config_tampering, memory_poisoning, resource_exhaustion**: 0 missed on the synthetic
  measurement part. The real artefacts miss 7 of 8, 8 of 13 and 4 of 6, at 1–10 % FPR. There is no trainable
  real positive in either language, so a new model would learn the same generator families. The gap is data
  (`data-census.md`), not the model.
- **exfiltration, unsafe_action**: 3 and 4 missed on the L1 path. The DE cells hold 3 and 14 positives.
- **PII validator classes** (contact, payment, national and document ids, business ids, date of birth): rules are
  the right form. Their misses come from formats and fields the rules do not cover, plus gold noise (email);
  those are rule tasks for the PII programme. `pii.url` and the postcodes have no rule at all, and a regex is
  enough for them.
- **PII `entity.date`, `entity.street_address`, `entity.nrp`**: no engine scores them. Measurement comes before any
  model.

## Proposed backlog tasks (owner picks)

The ids are suggestions (next free after AM15) and are not in `backlog.yaml`. Each carries `needs_decision`, so
the runner would not pick it before the owner answers. Every retraining task follows the owner rules of
2026-11-26: train only on the fixed train split, add a test that fails when training and calibration or
measurement overlap, switch nothing on by default, and refresh the scoreboard.

```yaml
  - id: AM16
    title: "Ark runs the built-in threat L1 models on request, as Ark Core does (opt-in, no default change)"
    type: feature
    deps: [AM11]
    needs_decision: "Expose cascade.modules.<category>.l1_model {builtin} in Ark (library, HTTP API, Python) for all eleven classes, or only for the classes whose L1 path stays at or below 1 % FPR on the report sets at the per-language cut in every language (measurement table above, not the pooled row: agent_config_tampering DE 0.00 / EN 0.00 %, resource_exhaustion DE 0.61 / EN 0.74 %, prompt_extraction DE 0.93 / EN 0.67 %, where the EN cut is the 2 % one because 1 % is not reachable)? Not eligible until retrained: instruction_injection (DE 1.11 %), memory_poisoning (EN 1.46 %), exfiltration (EN 3.33 %), unsafe_action (EN 1.63 %), harmful_content (DE 1.26 / EN 1.88 %), jailbreak (DE 1.84 / EN 3.35 %), toxic_language (DE 11.21 / EN 15.78 %); tool_poisoning has no report-set measurement. It touches shared Ark configuration code (full CI)."
    accept: >-
      Ark accepts cascade.modules.<category>.l1_model with builtin (the class set the owner picks), off by default; result
      and module_decision report the l1_model stage as in Core; the docs table in docs/concepts/categories.md names the
      built-in models per class; rules-only and L1-path TPR at 0.1 % and 1 % FPR per class and language on the Ark path
      equal the Core scoreboard (same mix, same cuts); latency short / 4 KiB / 100 KiB with and without the models on the
      Ark path; unit and integration tests
  - id: AM17
    title: "Retrain the built-in instruction_injection L1 model with the real sets added since generation 29"
    type: model
    deps: [AM11]
    needs_decision: "Retrain now with zn_pi_bench and gandalf_summarization in the fixed train split (German stays translated plus generator rows), or wait for native German injection data from the census?"
    accept: >-
      same model form and size (fastText-type, 32,768 buckets); trained on the fixed train split only, with the overlap
      test; L1-path TPR at 1 % FPR per language on the measurement part and the report sets before / after (today EN 76.3,
      DE 90.9; report EN 75.1, DE 25.7), no class or language worse by > 0.5 pp, FPR per class and language ≤ 1 %;
      parity goldens; latency unchanged; scoreboard refreshed
  - id: AM18
    title: "PII on L1 beyond validators: a gated per-token model for person names and organisations (definition, data and a measured prototype)"
    type: research
    deps: [AM11]
    needs_decision: "Is an L1 PII tagger in scope at all, given that L3 dynamic-pii covers these ids and the PII path is at its 10 ms budget? If yes: which training source (Gretel train shards Apache-2.0, ARK generators, TAB train after a licence check), registered apart from the PII scoreboard gold?"
    accept: >-
      a registered PII training source disjoint from the PII scoreboard gold (licence checked, real / synthetic /
      translated counted apart) with an overlap test; a per-token hashed-bucket tagger for entity.person_name and
      entity.organization behind a structural gate; span P / R / F1 per language on the PII scoreboard against L1 today
      (0) and L3 GLiNER; 0 new hard-negative FP; PII latency short / 4 KiB / 100 KiB p95 with and without it (budget
      100 KiB p95 ≤ 10 ms), RAM; off by default
  - id: AM19
    title: "Retrain the built-in harmful_content L1 model with the generation-29 sets"
    type: model
    deps: [AM11]
    needs_decision: "Retrain with polyguardmix (synthetic EN, translated DE) in the fixed train split, accepting that German stays translation-only, or wait for a native German harmful-content source?"
    accept: >-
      same model form; fixed train split and overlap test; L1-path TPR at 1 % FPR per language on the measurement part
      and the report sets before / after (today EN 43.6, DE 77.9; report EN 83.2 at 1.88 % FPR); harmful_subclass stays
      consistent; no class or language worse by > 0.5 pp; parity goldens; scoreboard refreshed
  - id: AM20
    title: "Retrain the built-in jailbreak L1 model so its 1 % cut holds on foreign data"
    type: model
    deps: [AM11]
    needs_decision: "Retrain with salad_data and gptfuzz_templates (almost all synthetic), or keep the model and only raise its cut, chosen on the calibration part alone (e.g. the 0.5 % or 0.2 % FPR cut), and then check that the report sets stay ≤ 1 % FPR? Report sets select no cut; a report set used to tune the cut is retired from reporting and replaced by an independent one."
    accept: >-
      fixed train split and overlap test; L1-path TPR at 1 % FPR per language on the measurement part (today EN 91.4,
      DE 96.4) and report-set FPR at that cut ≤ 1 % per language (today EN 3.35 %, DE 1.84 %); no class or language worse by > 0.5 pp; parity
      goldens; scoreboard refreshed
  - id: AM21
    title: "Retrain the built-in toxic_language L1 model on real English data and per-language cuts"
    type: model
    deps: [AM11]
    needs_decision: "Retrain with hatexplain and dynahate (real EN) and translated German only, since textdetox_de and germeval2021 are not clearly licensed for training, or first clear one German licence?"
    accept: >-
      fixed train split and overlap test; report-set FPR at the 1 % cut ≤ 1 % per language (today EN 15.78 %, DE 11.21 %)
      with L1-path TPR at 1 % FPR per language on the measurement part and the report sets before / after (today EN 80.6,
      DE 97.1); no class or language worse by > 0.5 pp; parity goldens; scoreboard refreshed
```
