# AM20: jailbreak L1 model, a higher cut first

Step one of AM20: the shipped jailbreak model (`ark-core/models/l1/jailbreak.ftpack`, unchanged) on the L1 path
(rules only `scoreboard.L1_CASCADE`, then the model where the rules escalate; `scoreboard.prediction_scores(…,
"l1_model")`) cut at a higher level than 1 % FPR. Every cut comes from the calibration part's negatives alone
(`scoreboard.fair_cells`, per language); the measurement part and the report sets only read it.

Inputs: Core predictions of `research/l1-threat/scoreboard/cascade-config.json` up to L1 (`l1_only`) built from
`44a1f071` (this branch's base), on the mix frozen by `scoreboard.py refresh` on DEV generation 29 (55 sources;
calibration 44,234 and measurement 44,567 rows once the training rows of the built-in models are left out) and its
report sets (48 sets, 82,442 rows). These are the AM23
dry-run rows, not those of `builtin-models.md` (53,669 rows, rendered before generation 29), so the 1 % row below is
the "today" of this mix, not the 91.4 / 96.4 % and 3.35 / 1.84 % of the older mix.

Reproduce: `fair_cells(rows, scores, ["jailbreak"])` with `scoreboard.FPRS = (0.01, 0.005, 0.002, 0.001)` on those
predictions (about 15 s).

## L1 path per cut

| lang | cut level (calibration) | cut | calibration FPR | measurement TPR | measurement FPR | Δ TPR pp vs 1 % | report TPR | report FPR |
|---|---|---|---|---|---|---|---|---|
| all | 1 % | 0.9811 | 1.00 | 54.45 (1028/1888) | 0.97 | — | 4.60 | 0.32 (228/71771) |
| all | 0.5 % | 0.9934 | 0.50 | 40.84 (771/1888) | 0.48 | -13.6 | 3.70 | 0.16 (113/71771) |
| all | 0.2 % | 0.9989 | 0.20 | 26.32 (497/1888) | 0.21 | -28.1 | 3.12 | 0.06 (45/71771) |
| de | 1 % | 0.8952 | 1.00 | 96.43 (135/140) | 0.99 | — | – | 0.41 (60/14711) |
| de | 0.5 % | 0.9555 | 0.49 | 95.71 (134/140) | 0.59 | -0.7 | – | 0.22 (33/14711) |
| de | 0.2 % | 0.9809 | 0.20 | 89.29 (125/140) | 0.32 | -7.1 | – | 0.13 (19/14711) |
| en | 1 % | 0.9876 | 0.99 | 44.62 (780/1748) | 0.91 | — | 4.20 | 0.27 (155/57060) |
| en | 0.5 % | 0.9961 | 0.49 | 32.49 (568/1748) | 0.46 | -12.1 | 3.31 | 0.12 (71/57060) |
| en | 0.2 % | 0.9996 | 0.19 | 20.77 (363/1748) | 0.20 | -23.9 | 3.05 | 0.05 (31/57060) |

The report sets have no German jailbreak positive (`–`).

## Result

- A higher cut does not hold the TPR condition (≤ 0.5 pp drop on the measurement part): at 0.5 % EN loses 12.1 pp
  and DE 0.7 pp, at 0.2 % EN 23.9 pp and DE 7.1 pp. The higher cut is not kept; the shipped cut stays.
- On this mix the report-set FPR at the 1 % cut is already ≤ 1 % per language (EN 0.27 %, DE 0.41 %). The 3.35 / 1.84 %
  of the accept come from the older, smaller report sets of `builtin-models.md` (20,601 rows); here
  `jackhhao_jailbreak` alone gives 7 / 1,321 = 0.53 % at the 1 % cut.
- What the mix shows instead is recall: EN measurement TPR 44.6 % at the 1 % cut. The model finds 267 of 732
  `salad_data`, 307 of 700 `wildjailbreak` and 15 of 36 `gptfuzz_templates` positives. The largest FP source of the
  measurement part is `polyguardmix` (EN 218 / 1,885, DE 97 / 1,858 at the 1 % cut).

## Retrain with salad_data and gptfuzz_templates (the accept's fallback)

1. `scoreboard.py train-split --add salad_data=0.5 --add gptfuzz_templates=0.5` deals the two sets into the frozen
   training split without a re-deal (`mix.extend_train_split`): the 25,801 earlier keys stay, 731 `salad_data` and
   35 `gptfuzz_templates` rows join (26,567 keys; the file records the shares under `added`). Test:
   `test_extending_the_training_split_keeps_every_recorded_key_and_deals_only_the_added_sets`.
2. `l1_models/jailbreak.json` names both sets; `retrain.py rows` on the mix re-frozen with this split (calibration
   50,902, measurement 51,231, report 82,414 rows) → `text_facts --threat-findings` → rules-only `threat_cascade` →
   `retrain.py train --class jailbreak --model-out ark-core/models/l1/jailbreak.ftpack`. The training rows are
   recorded in `l1_models/train_keys/jailbreak.json` (the config names it in `training_keys`); parity goldens by
   `category_model.py builtin-parity`.
3. `scoreboard.calibrate` on the calibration part with the new model, only the jailbreak entry of
   `cascade-config.json` taken over: DE detect 4.93 / clear 2.35; for EN and all the rules alone already flag 0.28 % /
   0.21 % of the calibration negatives, so those keep the model's own language-safe cuts.

The before / after below is on the re-frozen mix (the salad_data and gptfuzz_templates training rows left the
calibration and measurement parts), so its "before" is not the 1 % row of the table above (that mix still measured
them). Cuts at 1 % FPR come from the calibration part only; the report sets only read them.

Model `ark-l1-jailbreak-fasttext`, packed 262618 bytes (same form as shipped: 32768 buckets, so the L1 latency is unchanged). Training rows 26408; evaluation rows left out as training texts: 28.

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 225 / 22 / 17 | 9231 / 726 / 2121 | 3 |
| en | 1112 / 753 / 0 | 11370 / 820 / 0 | 8 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 1504 | 46.1 / 0.98 | 59.4 / 0.96 | +13.2 | 10250 | 3.7 / 0.22 | 8.8 / 0.41 |
| de | 140 | 90.0 / 0.97 | 91.4 / 0.95 | +1.4 | 0 | – / 0.30 | – / 0.45 |
| en | 1364 | 37.4 / 0.95 | 51.3 / 0.92 | +13.9 | 10250 | 3.4 / 0.19 | 7.3 / 0.36 |

Reproduced within 1 pp or one positive: no.

Accept check (1 % cut): report-set FPR EN 0.36 %, DE 0.45 % (≤ 1 %); measurement TPR EN +13.9 pp, DE +1.4 pp, all
+13.2 pp (no drop). "Reproduced: no" is the rebuild check of a dry run and does not apply to a retrain with new sets.

## Open: scoreboard refresh

`scoreboard.py refresh` (after the fix that lets its L1-model column run with Tiger Guard in the config) predicted the
rules-only and L1-model columns of the mix and the report sets (103 sets each), but the Wolf cascade column reached
44 of 103 sets in 21 minutes (about 2,300 rows a minute, 135,000 rows left) and did not fit the round. A render
from the two finished columns alone loses every baseline column too (`n/r: not run`): the baseline cache has no
predictions for the generation-29 sets. So `baseline.md`, `cascade.md`, `builtin-models.md` and
`fasttext-all-classes.md` are not re-rendered here. Needed (host, about 1 h plus the baseline refill):

    python3 scripts/l1_threat/scoreboard.py refresh --dev DEV --cache CACHE \
        --baseline-cache ~/.cache/ark-l1-threat/baselines --baseline-src ~/.cache/ark-l1-threat/src \
        --baseline-models ~/ark-threat/baselines/models --baseline-python ~/ark-threat/baselines-venv/bin/python

Every other class keeps its model, its cuts in `cascade-config.json` and its rules byte for byte; only the
jailbreak model and its cascade-config entry change, so no other class moves on the same rows.
