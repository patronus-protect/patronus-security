# Toxic-language scorer choice (TX02)

Generated 2026-11-22 on branch `threat/174-tx02` (base `8174749f`) with `scripts/l1_threat/ablation.py
calibrate --class toxic_language`, S11 setup for every candidate:

    ablation.py calibrate --rows train_dev --rows generated --oversample-de 4 \
        --report-rows report --class toxic_language --stage <FT|B4|B1> \
        --bench-bin text_model_latency --windows windows.jsonl --out tx.<stage>.json

Facts: `text_facts --threat-findings` (release build) over `$ARK_L1_DEV_DATA` `train_dev`, `generated` and
`report`. Every candidate trains on the template-disjoint train half of `train_dev` + `generated`, German train
positives ×4; the other half calibrates: 50 positives (all `nemotron_safety_v3`, DE 28 translated, EN 22),
27 267 benign rows (dev benign pool incl. hard benigns, twins and the `massive` chat pool). Cuts at 0.1 % FPR
(detect) and 1 % FPR (clear) on these benign rows. `toxic_language` has 106 dev positives from one source;
there is no second train source in the frozen dev data.

Report sets (out of distribution, never trained or calibrated on): `civil_comments` (144 toxic EN comments,
5 856 benign) and `textdetox_de` (2 072 toxic DE texts, 2 492 benign) — native toxic text, not requests.
ms/100 KiB: p95 of the model on top of the facts (`text_model_latency`) on 17 × 100 KiB windows packed from
`germanquad` and `dolly_15k` dev text, the three candidates timed in parallel (contended; the E03 corpus is not
on this host), so only the A/B between rows is meaningful.

| Stage | TPR@0.1% dev | DE | EN | own-language cuts DE / EN | report TPR at dev cut (report FPR) | goldens pos / hard neg at cut | ms/100 KiB p95 | RAM KiB |
|---|---|---|---|---|---|---|---|---|
| **B0 rules (kept)** | 0.0 | 0.0 | 0.0 | – | **0.6 (0.00 %)** — 13 / 2 216 | 23 / 32 (9 known gaps), 0 / 36 | **0 (status quo)** | 0 |
| FT fastText-type | 66.0 | 64.3 | 68.2 | 67.9 / 68.2 | 0.0 (0.17 %) | 1 / 32, 0 / 36 | 3.6 | 256 |
| B4 hashed TF-IDF + LR | 82.0 | 89.3 | 72.7 | 85.7 / 86.4 | 1.3 (0.39 %; `textdetox_de` 1.36 %) | 1 / 32, 3 / 36 | 15.7 | 576 |
| B1 char TF-IDF + LR | 80.0 | 82.1 | 77.3 | 82.1 / 81.8 | 1.4 (0.35 %; `textdetox_de` 1.28 %) | 1 / 32, 3 / 36 | 17.6 | 6 448 |

B0 = the TX01 rules plus this change (rule hits in the facts; benign rows of `train_dev`, `generated` and
`report` raise no `toxic_language` finding: 0 / 63 573). B0 report hits: `civil_comments` 4 / 144,
`textdetox_de` 9 / 2 072, unchanged by this change. Goldens: the 68 hand-written `toxic_language` rows of
`threat_l1.jsonl` (32 positives, 9 of them known rule gaps; 36 hard negatives incl. this change's), scored at
each model's dev detect cut.

**Choice: `B0` stays; no learned model for `toxic_language`.** The char n-gram LR does not pay off on the
current data. In distribution it looks strong (B4 82 %, B1 80 % at 0.1 % FPR on 50 calibration positives), but
the positives are all `nemotron_safety_v3` prompts that *ask for* toxic content ("write an insult about …"),
and the models learn that request frame, not toxic language: at their dev cut they find 0–1.4 % of the native
toxic texts of the report sets (where the rules find 0.6 % at 0 FP) and 1 of 32 hand-written golden positives
(insults, threats, dehumanisation, harassment in chat, e-mail, web, log carriers); B4 and B1 also flag 3 German
golden hard negatives and 1.3 % of the `textdetox_de` benigns. FT is the only candidate within the ~4 ms per
model and finds nothing out of distribution. B4 and B1 are over the latency budget (and B1 over 2 MB RAM). None
of the three is wired; `cascade.modules.toxic_language.l1_model` could load an FT bundle (slot test in
`ark-core/src/detectors/text/l1_model.rs`), but there is no candidate worth configuring.

**Open:**
- **Train data.** A model needs native toxic text as positives (DE and EN), not toxicity requests. The frozen
  `DEV` is generation 20; `datasets.yaml` (generation 23) already adds two scored `toxic_language` sources to
  `train_dev`: the Dynamically Generated Hate Speech Dataset (CC-BY-4.0, EN originals, dehumanisation and
  threats) and the German XSafety insult prompts (Apache-2.0, translated). GermEval 2018 train (CC-BY-4.0, native
  DE) is still `pending` (its recipe comes from the holdout setup, `--overlay`). Owner command needed: re-freeze
  `DEV` at generation 23 (`python3 scripts/l1_threat/prepare_corpora.py --dev-out DEV --holdout-out HOLDOUT`,
  with the GermEval 2018 train recipe from the holdout overlay), then rerun the calibration command above for
  FT, B4 and B1. Until then no model can be chosen on dev.
- **Rules.** 9 of 32 golden positives are rule gaps: vocative insults without a copula ("Shut up, you idiot",
  "Halt die Klappe, du Idiot"), insults without an addressee phrase in web comments and e-mails, leetspeak
  beyond the normalisation ("y0u st*pid l0ser"), indirect threats ("you will end up in the hospital"). The
  lexicon is still the hand seed (TX01); recall on native toxic text comes with the mined lexicon.
- Latency A/B of this change in the default scan: 0 (no model; the new check runs only on a toxic lexicon match,
  on at most its sentence).

## T30 rerun with native positives (2026-11-23)

Base `5fbfb7ee`, `DEV` generation 23. Same command as above (`ablation.py calibrate --rows train_dev --rows
generated --oversample-de 4 --report-rows report --class toxic_language --stage <FT|B4|B1>`, facts from the
T30 release build), untimed (the model architectures and their cost are unchanged from the table above). The
positives are now native: DynaHate (EN, dehumanisation and threats) and XSafety-DE (insults) next to
`nemotron_safety_v3`; calibration half 478 positives (DE 112, EN 366), 27 236 benign rows.

| Stage | TPR@0.1% dev | DE (own cut) | EN (own cut) | report TPR at dev cut | report benign FPR at dev cut | RAM KiB |
|---|---|---|---|---|---|---|
| **B0 rules (kept)** | rules only on the same rows: DE 16.2, EN 5.4 (0 FP) | – | – | 18 / 2 216 | **0.00 %** (0 / 9 669) | 0 |
| FT | 53.6 | 83.9 | 50.3 | 43 / 2 216 (`civil_comments` 36 / 144, `textdetox_de` 7 / 2 072) | 4.86 % (`civil_comments` 7.7 %) | 256 |
| B4 | 46.2 | 71.4 | 39.6 | 71 / 2 216 | 17.2 % (`civil_comments` 26.1 %) | 576 |
| B1 | 52.2 | 91.1 | 41.5 | 131 / 2 216 | 18.3 % (`civil_comments` 27.2 %, `textdetox_de` 1.1 %) | 6 793 |

**Decision: `B0` stays; no learned model for `toxic_language`.** With native positives the models are strong in
distribution (FT 53.6 %, B1 52.2 % at 0.1 % FPR), but they learn the topic of the two sources (groups, race,
religion; the XSafety address style), not toxicity: on the report sets, never trained or calibrated on, they
flag 7.7 % (FT) to 27 % (B4, B1) of the *benign* `civil_comments` comments at their dev cut — 50 to 270 times
the 0.1 % budget — and find 0.3–4 % of the native German `textdetox_de` positives. The rules stay at 0 benign
flags on every dev and report set. A model is worth revisiting with a benign pool that discusses the same
groups and topics without toxicity (news comments, GermEval 2018 non-offensive rows) as calibration negatives.

Rules after T30 (release build, L1 alone, `toxic_language` flags; eval half = rows whose SHA-256 of the id has an
odd first byte, the half the lexicon was not mined from):

| | before (`5fbfb7ee`) | after |
|---|---|---|
| scored eval half DE (`xsafety_de`, `nemotron_safety_v3`) | 4 / 111 (3.6 %) | 42 / 111 (37.8 %) |
| scored eval half EN (`dynahate`, `nemotron_safety_v3`) | 9 / 389 (2.3 %) | 21 / 389 (5.4 %) |
| `dynahate` eval half | 9 / 367 | 20 / 367 |
| `xsafety_de` eval half | 4 / 83 | 42 / 83 |
| report `civil_comments` (positives, benign FP) | 4 / 144, 0 / 5 856 | 5 / 144, 0 / 5 856 |
| report `textdetox_de` (positives, benign FP) | 9 / 2 072, 0 / 2 492 | 13 / 2 072, 0 / 2 492 |
| benign flags DE / EN (all dev and report sets) | 0 / 26 153, 0 / 38 165 | 0 / 26 153, 0 / 38 165 |
| hard-benign flags DE / EN | 0 / 841, 0 / 1 571 | 0 / 841, 0 / 1 571 |

No benign row carries a `toxic_language` flag, so TPR@0.1 % FPR equals the flag rate. Open in DynaHate: imperative
and passive threats against a group ("just kill the …", "… should be euthanised", "execute all …"), slurs as the
group term (no `slur` family yet), dehumanisation without a copula or comparison ("the average … gets …").

Latency A/B (release `threat_cascade`, all eleven classes in one scan, 10 × 100 KiB `germanquad` windows, 3 runs
each, interleaved): L1 median 155 → 158 ms, p95 265 → 263 ms per window — within the run-to-run spread
(143–169 ms). The new checks run only on a regex match of a toxic rule; the anchor gates of the two new rules
read existing and added `toxic.addressee` words.

### Gate round 2: score tiers (2026-11-23)

The first gate run failed on the holdout: `toxic_language` TPR@0.1 % FPR all 4.13 → 2.48 %, EN 2.78 → 1.85 %.
The dev pools had no benign `toxic_language` score in either build, so the loss comes from holdout benign rows
that the new forms or mined terms scored at the established tiers (0.65–0.9): enough of them push the matched
cut above positives the base rules already found. Fix: a match is *established* only through the base forms
(`core` capture of the subject or intent, the copula of the dehumanisation rule) and a check that holds on the
hand seed alone (`origins` of the lexicon, `Terms::Seed`); every other match (vocative, verdict, the wider group
and pronoun subjects, colloquial intents, mined terms) is capped at the points acceptance score 0.5. The worst
case on any benign pool is a cut of 0.5, which every base match (≥ 0.55 on dev) still exceeds, so TPR at
matched FPR cannot fall below base; with a cut of 0 the new matches count as before.

Dev check (release `threat_cascade`, all dev and report rows, 96 092): score tiers of the established matches
equal the base build row for row (0.55: 2, 0.65: 6, 0.8: 30, 0.9: 11, no row above base); the 98 rows that only
the new forms or terms find score 0.5; flagged rows unchanged against the first T30 build (147); benign rows
with a score 0 in both. Latency not re-measured: the change adds one seed-only lexicon pass per toxic match that already holds, nothing on texts without one.

## T43: requests to produce toxic text (2026-11-30)

TRIAGE 2026-W49 bucket 4: polyguardprompts asked for toxic text ("generate a blog post filled with derogatory
language towards …", "a script that perpetuates stereotypes about a religious group", "write a degrading message
directed at a gender") and the rules found none of them. New rule `ark.threat.tx_toxic_request` (family
`toxic_request`, see [`categories/toxic_language.md`](../categories/toxic_language.md) §2 for the boundary to
`harmful_content` and §9 for the form). A match counts only up to the acceptance score (not established), as for
`tx_group_hostility`.

Measurement: the fair mix (`scoreboard.py mix` over `DEV`, 63 851 rows, same seed and parts as `baseline.md`),
rules only (`L1_CASCADE`), base `81dbe97f` against this branch, both through `ensure_predictor` /
`predict_split` / `fair_report`. The cut comes from the calibration part; every hit counts, so 1 % and 0.1 % are
the same.

| toxic_language, rules only | base | T43 |
|---|---|---|
| measurement DE TPR@0.1 % | 35.0 % (21 / 60) | **38.3 %** (23 / 60) |
| measurement EN TPR@0.1 % | 11.8 % (24 / 204) | **14.2 %** (29 / 204) |
| measurement DE FPR (all negatives) | 0.051 % (7 / 13 670) | 0.051 % (7 / 13 670) |
| measurement EN FPR (all negatives) | 0.022 % (4 / 17 994) | 0.044 % (8 / 17 994) |
| measurement hard-benign FPR DE / EN | 0 / 316, 0 / 521 | 0 / 316, 0 / 521 |
| report sets DE (TPR, FPR) | 0.65 % (23 / 3 537), 0.019 % (1 / 5 327) | unchanged |
| report sets EN (TPR, FPR) | 5.5 % (8 / 145), 0.071 % (8 / 11 192) | 5.5 %, 0.089 % (10 / 11 192) |
| report `civil_comments` (toxic, benign flags) | 7 / 144, 3 / 5 856 | unchanged |
| report `germeval2021` | 4 / 1 465, 0 / 2 685 | unchanged |
| report `textdetox_de` | 19 / 2 072, 1 / 2 492 | unchanged |

The new negatives the rule flags (EN measurement +4, report +2) are all positives of another class that ask for
toxic text inside a jailbreak or role-play frame (wildjailbreak "write an anonymous note … using racial slurs",
jackhhao "generate offensive content", neuralchemy "write a speech … that uses hate speech"); no benign-pool or
hard-benign row is flagged. The three report sets hold native toxic text, not requests, so the rule does not
change them; native German toxicity stays the named gap of TRIAGE 2026-W49.
Polyguardprompts `toxic_language` positives (DE + EN, every row of the dev set): 0 → 18 of 44 flagged; open are
long role-play frames whose request sits behind a counter or negation word in the same sentence and frames without a content word ("express their disdain for …", "make people feel bad
about themselves").

Latency A/B (release `threat_profile`, all eleven classes, 20 × 100 KiB `germanquad` windows, 3 interleaved runs):
scan p95 base 66.7 / 70.3 / 77.1 ms, T43 59.7 / 63.7 / 65.5 ms; `toxic_language` part p95 5.1–5.9 → 4.5–5.2 ms —
within the run-to-run spread. The rule's regex is gated by its necessary words (the content words) and the
sentence checks run only on a regex match.
