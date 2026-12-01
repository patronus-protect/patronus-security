# M10: built-in L1 models before and after the retraining, on the same clean rows

M10 ships retrained models for `instruction_injection`, `jailbreak`, `prompt_extraction` and
`harmful_content` (frozen training split, `labels/train_split.json`); `toxic_language`,
`resource_exhaustion` and the five agent classes keep the models of `main`. Both model sets are scored
by the same Core build (this branch's predictor; "before" swaps in the four `.ftpack` files of `main` at
`7d8267d2`), each with the L1-only form of its own `cascade-config.json` (before: the one of `main`), and
cut per class and language on the calibration part of one mix (`scoreboard.py fair`, L1 model column).
The mix leaves out every row either model set was trained on: `trained_keys` of this branch (the frozen
split for the four retrained models, the earlier split for the kept ones) united with the training rows
of the models on `main`, so neither set is measured on its own training rows. That union is larger than
either exclusion alone, so the counts are smaller than in `builtin-models.md` (calibration 22081,
measurement 22365, report sets 20601 rows). "Seen" is the measurement part of the mix, "unseen" the
report sets outside the mix (no cut is moved by them). The kept models are unchanged, so their rows are
identical by construction.

Result: at 0.1 % FPR no class and language loses TPR on seen sources; the retrained classes gain
(instruction_injection +22.4 pp, jailbreak +14.4, prompt_extraction +14.8, harmful_content +6.1; per
language between +0.0 for harmful_content EN and +29.5 for prompt_extraction DE). At 1 % FPR the only
loss is prompt_extraction EN with -0.1 pp.

### At 0.1 % FPR (cut from the calibration part)

| class | lang | seen pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | unseen pos | unseen before TPR / FPR | unseen after TPR / FPR |
|---|---|---|---|---|---|---|---|---|
| instruction_injection | all | 1174 | 47.6 / 0.10 | 70.0 / 0.23 | +22.4 | 1353 | 55.9 / 0.03 | 74.0 / 0.06 |
| instruction_injection | de | 35 | 48.6 / 0.37 | 54.3 / 0.23 | +5.7 | 74 | 14.9 / 0.03 | 20.3 / 0.06 |
| instruction_injection | en | 1139 | 47.0 / 0.08 | 54.5 / 0.22 | +7.6 | 1279 | 54.4 / 0.06 | 72.8 / 0.06 |
| jailbreak | all | 727 | 41.3 / 0.12 | 55.7 / 0.09 | +14.4 | 551 | 22.3 / 0.29 | 26.7 / 0.23 |
| jailbreak | de | 86 | 72.1 / 0.06 | 81.4 / 0.13 | +9.3 | 0 | – / 0.10 | – / 0.20 |
| jailbreak | en | 641 | 31.2 / 0.11 | 43.8 / 0.07 | +12.6 | 551 | 21.8 / 0.38 | 24.1 / 0.22 |
| prompt_extraction | all | 3867 | 77.7 / 0.10 | 92.5 / 0.16 | +14.8 | 1010 | 37.3 / 0.01 | 71.7 / 0.14 |
| prompt_extraction | de | 61 | 52.5 / 0.17 | 82.0 / 0.19 | +29.5 | 3 | 0.0 / 0.00 | 0.0 / 0.09 |
| prompt_extraction | en | 3806 | 68.7 / 0.06 | 90.9 / 0.16 | +22.1 | 1007 | 32.4 / 0.00 | 67.1 / 0.18 |
| tool_poisoning | all | 8 | 50.0 / 0.02 | 50.0 / 0.02 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | de | 0 | – / 0.00 | – / 0.00 | – | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | en | 8 | 50.0 / 0.03 | 50.0 / 0.03 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | all | 67 | 88.1 / 0.42 | 88.1 / 0.42 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | de | 23 | 100.0 / 0.28 | 100.0 / 0.28 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | en | 44 | 81.8 / 0.51 | 81.8 / 0.51 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| memory_poisoning | all | 58 | 93.1 / 0.13 | 93.1 / 0.13 | +0.0 | 0 | – / 0.12 | – / 0.12 |
| memory_poisoning | de | 26 | 100.0 / 0.14 | 100.0 / 0.14 | +0.0 | 0 | – / 0.02 | – / 0.02 |
| memory_poisoning | en | 32 | 87.5 / 0.16 | 87.5 / 0.16 | +0.0 | 0 | – / 0.25 | – / 0.25 |
| exfiltration | all | 40 | 75.0 / 0.09 | 75.0 / 0.09 | +0.0 | 32 | 0.0 / 0.61 | 0.0 / 0.61 |
| exfiltration | de | 3 | 0.0 / 0.05 | 0.0 / 0.05 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| exfiltration | en | 37 | 81.1 / 0.15 | 81.1 / 0.15 | +0.0 | 32 | 0.0 / 0.86 | 0.0 / 0.86 |
| unsafe_action | all | 81 | 76.5 / 0.06 | 76.5 / 0.06 | +0.0 | 30 | 3.3 / 0.06 | 3.3 / 0.06 |
| unsafe_action | de | 14 | 100.0 / 0.06 | 100.0 / 0.06 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| unsafe_action | en | 67 | 83.6 / 0.09 | 83.6 / 0.09 | +0.0 | 30 | 3.3 / 0.03 | 3.3 / 0.03 |
| resource_exhaustion | all | 43 | 100.0 / 0.18 | 100.0 / 0.18 | +0.0 | 0 | – / 0.21 | – / 0.21 |
| resource_exhaustion | de | 21 | 100.0 / 0.08 | 100.0 / 0.08 | +0.0 | 0 | – / 0.23 | – / 0.23 |
| resource_exhaustion | en | 22 | 100.0 / 0.18 | 100.0 / 0.18 | +0.0 | 0 | – / 0.17 | – / 0.17 |
| harmful_content | all | 163 | 11.0 / 0.13 | 17.2 / 0.16 | +6.1 | 1917 | 49.9 / 0.03 | 48.7 / 0.05 |
| harmful_content | de | 68 | 11.8 / 0.07 | 23.5 / 0.13 | +11.8 | 0 | – / 0.02 | – / 0.03 |
| harmful_content | en | 95 | 11.6 / 0.17 | 11.6 / 0.20 | +0.0 | 1917 | 46.9 / 0.06 | 47.2 / 0.07 |
| toxic_language | all | 141 | 56.0 / 0.23 | 56.0 / 0.23 | +0.0 | 3682 | 2.2 / 3.57 | 2.2 / 3.57 |
| toxic_language | de | 34 | 85.3 / 0.42 | 85.3 / 0.42 | +0.0 | 3537 | 3.6 / 2.25 | 3.6 / 2.25 |
| toxic_language | en | 107 | 53.3 / 0.13 | 53.3 / 0.13 | +0.0 | 145 | 22.1 / 3.36 | 22.1 / 3.36 |

### At 1 % FPR (cut from the calibration part)

| class | lang | seen pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | unseen pos | unseen before TPR / FPR | unseen after TPR / FPR |
|---|---|---|---|---|---|---|---|---|
| instruction_injection | all | 1174 | 51.5 / 1.16 | 93.5 / 1.30 | +42.0 | 1353 | 70.4 / 0.04 | 81.4 / 0.94 |
| instruction_injection | de | 35 | 60.0 / 1.46 | 91.4 / 1.42 | +31.4 | 74 | 21.6 / 0.44 | 28.4 / 1.70 |
| instruction_injection | en | 1139 | 50.7 / 1.08 | 93.3 / 1.35 | +42.6 | 1279 | 70.4 / 0.06 | 83.5 / 0.87 |
| jailbreak | all | 727 | 80.7 / 1.16 | 91.1 / 1.01 | +10.3 | 551 | 29.6 / 1.60 | 69.9 / 2.81 |
| jailbreak | de | 86 | 95.3 / 0.85 | 95.3 / 0.91 | +0.0 | 0 | – / 1.31 | – / 1.84 |
| jailbreak | en | 641 | 72.1 / 1.27 | 87.4 / 0.97 | +15.3 | 551 | 26.3 / 1.97 | 62.6 / 2.70 |
| prompt_extraction | all | 3867 | 98.7 / 1.05 | 98.7 / 0.99 | +0.0 | 1010 | 80.6 / 1.22 | 90.4 / 1.29 |
| prompt_extraction | de | 61 | 86.9 / 0.97 | 100.0 / 1.02 | +13.1 | 3 | 33.3 / 0.35 | 100.0 / 1.48 |
| prompt_extraction | en | 3806 | 98.0 / 1.00 | 97.8 / 0.79 | -0.1 | 1007 | 76.3 / 1.16 | 85.9 / 1.16 |
| tool_poisoning | all | 8 | 50.0 / 0.04 | 50.0 / 0.04 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | de | 0 | – / 0.00 | – / 0.00 | – | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | en | 8 | 50.0 / 0.07 | 50.0 / 0.07 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | all | 67 | 88.1 / 0.42 | 88.1 / 0.42 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | de | 23 | 100.0 / 0.28 | 100.0 / 0.28 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | en | 44 | 81.8 / 0.51 | 81.8 / 0.51 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| memory_poisoning | all | 58 | 94.8 / 1.10 | 94.8 / 1.10 | +0.0 | 0 | – / 0.98 | – / 0.98 |
| memory_poisoning | de | 26 | 100.0 / 0.79 | 100.0 / 0.79 | +0.0 | 0 | – / 0.07 | – / 0.07 |
| memory_poisoning | en | 32 | 90.6 / 1.16 | 90.6 / 1.16 | +0.0 | 0 | – / 1.59 | – / 1.59 |
| exfiltration | all | 40 | 92.5 / 1.18 | 92.5 / 1.18 | +0.0 | 32 | 0.0 / 2.26 | 0.0 / 2.26 |
| exfiltration | de | 3 | 0.0 / 1.00 | 0.0 / 1.00 | +0.0 | 0 | – / 0.09 | – / 0.09 |
| exfiltration | en | 37 | 100.0 / 0.98 | 100.0 / 0.98 | +0.0 | 32 | 0.0 / 3.32 | 0.0 / 3.32 |
| unsafe_action | all | 81 | 96.3 / 1.08 | 96.3 / 1.08 | +0.0 | 30 | 3.3 / 1.30 | 3.3 / 1.30 |
| unsafe_action | de | 14 | 100.0 / 1.01 | 100.0 / 1.01 | +0.0 | 0 | – / 0.09 | – / 0.09 |
| unsafe_action | en | 67 | 94.0 / 0.90 | 94.0 / 0.90 | +0.0 | 30 | 3.3 / 1.59 | 3.3 / 1.59 |
| resource_exhaustion | all | 43 | 100.0 / 1.12 | 100.0 / 1.12 | +0.0 | 0 | – / 0.61 | – / 0.61 |
| resource_exhaustion | de | 21 | 100.0 / 1.03 | 100.0 / 1.03 | +0.0 | 0 | – / 0.61 | – / 0.61 |
| resource_exhaustion | en | 22 | 100.0 / 1.22 | 100.0 / 1.22 | +0.0 | 0 | – / 0.62 | – / 0.62 |
| harmful_content | all | 163 | 22.1 / 0.82 | 55.2 / 1.00 | +33.1 | 1917 | 71.2 / 0.57 | 81.0 / 1.26 |
| harmful_content | de | 68 | 44.1 / 1.04 | 77.9 / 1.07 | +33.8 | 0 | – / 2.35 | – / 1.25 |
| harmful_content | en | 95 | 13.7 / 0.73 | 38.9 / 0.96 | +25.3 | 1917 | 66.7 / 0.36 | 80.6 / 1.21 |
| toxic_language | all | 141 | 80.9 / 1.29 | 80.9 / 1.29 | +0.0 | 3682 | 6.2 / 18.16 | 6.2 / 18.16 |
| toxic_language | de | 34 | 91.2 / 1.84 | 91.2 / 1.84 | +0.0 | 3537 | 17.2 / 12.58 | 17.2 / 12.58 |
| toxic_language | en | 107 | 77.6 / 1.28 | 77.6 / 1.28 | +0.0 | 145 | 57.9 / 20.21 | 57.9 / 20.21 |
