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

## What a retrain would need (not shipped, see the owner decision below)

The accept's fallback is a retrain with `salad_data` and `gptfuzz_templates` through the AM23 chain. Neither set
is in the frozen training split (`labels/train_split.json`, 35 sources), and `scoreboard.py train-split` can only
re-deal the whole split (`--force`), which would move the training rows of every built-in model. The retrain needs:

1. a way to add sets to the frozen split without re-dealing the existing ones (a share per added set, like
   `shares` today), with a test that the old keys stay unchanged, in `mix.py`;
2. `salad_data` and `gptfuzz_templates` in `l1_models/jailbreak.json` `sources`;
3. `retrain.py rows` → `text_facts --threat-findings` → rules-only `threat_cascade` → `retrain.py train --class
   jailbreak --model-out ark-core/models/l1/jailbreak.ftpack`, then `category_model.py builtin-parity` for the parity
   goldens;
4. the same table as above for the new model (1 % cut from calibration; report FPR ≤ 1 % per language, EN and DE
   measurement TPR not below the 1 % row here by > 0.5 pp), every other class unchanged, and `scoreboard.py refresh`
   (about 50 minutes on this host).

## Owner decision (2026-12-10, PR #635): AM20 ends with this measurement

The shipped jailbreak model already holds the report-set condition at its 1 % cut on the generation-29 mix (EN 0.27 %,
DE 0.41 % FPR, both ≤ 1 %). AM20 therefore ends here: no retrain and no model change. The model, its parity goldens and
its cuts in `cascade-config.json` stay as shipped; the accept points on the retrain, the parity goldens and the class
comparison are met as not applicable (nothing changes, so no class or language moves on any row). The scoreboard
refresh of AM17–AM21 runs on the host by the supervisor after the merge (the sandbox has no access to the baseline
cache).

A retrain with `salad_data` and `gptfuzz_templates` was tried in this branch (L1-path TPR at 1 % FPR on the
measurement part EN 37.4 → 51.3, DE 90.0 → 91.4; report-set FPR EN 0.36 %, DE 0.45 %; measured on a mix re-frozen
with both sets in the training split, so its "before" differs from the 1 % row of the table above) and reverted under this
decision. Kept from it: `scoreboard.l1_only` now drops Tiger Guard as well as Wolf, so `scoreboard.py refresh` can
predict its L1-model column with the checked-in cascade config.
