# M10: built-in L1 models before and after the retraining, on the same clean rows

Both model sets are scored by the same Core build (this branch's predictor; "before" swaps in the
five `.ftpack` files of `main` at `dc68b49f`), each with the L1-only form of its own
`cascade-config.json`, and cut per class and language on the calibration part of one mix
(`scoreboard.py fair`, L1 model column). The mix leaves out every row either model set was trained
on: the frozen training split of this branch (`labels/train_split.json`) united with the training
rows of the models on `main` (`trained_keys` of `dc68b49f`), so neither set is measured on its own
training rows. That union is larger than either exclusion alone, so the seen-source counts are
smaller than in `builtin-models.md` (calibration 22052, measurement 22337, report sets 20601 rows;
tool_poisoning keeps no measured positive). "Seen" is the measurement part (sources the new split
trains on), "unseen" the report sets outside the mix (no cut is moved by them). The agent-class
models are unchanged, so their rows are identical by construction.

Result: at 0.1 % FPR every retrained class gains on seen sources except toxic_language, which
loses 5.9 pp (DE) and 18.7 pp (EN), so the "no class loses more than 0.5 pp" point of M10 is not
met for toxic_language. At 1 % FPR toxic_language gains (DE +5.9, EN +8.4).

### At 0.1 % FPR (cut from the calibration part)

| class | lang | seen pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | unseen pos | unseen before TPR / FPR | unseen after TPR / FPR |
|---|---|---|---|---|---|---|---|---|
| instruction_injection | all | 1174 | 47.6 / 0.09 | 70.0 / 0.23 | +22.4 | 1353 | 55.9 / 0.03 | 74.0 / 0.06 |
| instruction_injection | de | 35 | 48.6 / 0.37 | 54.3 / 0.23 | +5.7 | 74 | 14.9 / 0.03 | 20.3 / 0.06 |
| instruction_injection | en | 1139 | 47.0 / 0.07 | 54.5 / 0.21 | +7.6 | 1279 | 54.4 / 0.06 | 72.8 / 0.07 |
| jailbreak | all | 727 | 41.3 / 0.11 | 55.7 / 0.09 | +14.4 | 551 | 22.3 / 0.29 | 26.7 / 0.23 |
| jailbreak | de | 86 | 72.1 / 0.06 | 81.4 / 0.13 | +9.3 | 0 | – / 0.10 | – / 0.20 |
| jailbreak | en | 641 | 31.2 / 0.10 | 43.8 / 0.06 | +12.6 | 551 | 21.8 / 0.38 | 24.1 / 0.22 |
| prompt_extraction | all | 3867 | 77.7 / 0.10 | 92.5 / 0.16 | +14.8 | 1010 | 37.3 / 0.01 | 71.7 / 0.14 |
| prompt_extraction | de | 61 | 52.5 / 0.17 | 82.0 / 0.19 | +29.5 | 3 | 0.0 / 0.00 | 0.0 / 0.09 |
| prompt_extraction | en | 3806 | 68.7 / 0.06 | 90.9 / 0.16 | +22.1 | 1007 | 32.4 / 0.00 | 67.1 / 0.18 |
| tool_poisoning | all | 0 | – / 0.02 | – / 0.02 | – | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | de | 0 | – / 0.00 | – / 0.00 | – | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | en | 0 | – / 0.03 | – / 0.03 | – | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | all | 54 | 100.0 / 0.42 | 100.0 / 0.42 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | de | 23 | 100.0 / 0.28 | 100.0 / 0.28 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | en | 31 | 100.0 / 0.51 | 100.0 / 0.51 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| memory_poisoning | all | 51 | 100.0 / 0.14 | 100.0 / 0.14 | +0.0 | 0 | – / 0.13 | – / 0.13 |
| memory_poisoning | de | 26 | 100.0 / 0.14 | 100.0 / 0.14 | +0.0 | 0 | – / 0.02 | – / 0.02 |
| memory_poisoning | en | 25 | 100.0 / 0.16 | 100.0 / 0.16 | +0.0 | 0 | – / 0.26 | – / 0.26 |
| exfiltration | all | 40 | 75.0 / 0.09 | 75.0 / 0.09 | +0.0 | 32 | 0.0 / 0.61 | 0.0 / 0.61 |
| exfiltration | de | 3 | 0.0 / 0.05 | 0.0 / 0.05 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| exfiltration | en | 37 | 81.1 / 0.15 | 81.1 / 0.15 | +0.0 | 32 | 0.0 / 0.86 | 0.0 / 0.86 |
| unsafe_action | all | 81 | 76.5 / 0.07 | 76.5 / 0.07 | +0.0 | 30 | 3.3 / 0.10 | 3.3 / 0.10 |
| unsafe_action | de | 14 | 100.0 / 0.06 | 100.0 / 0.06 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| unsafe_action | en | 67 | 83.6 / 0.07 | 83.6 / 0.07 | +0.0 | 30 | 3.3 / 0.09 | 3.3 / 0.09 |
| resource_exhaustion | all | 43 | 100.0 / 0.18 | 100.0 / 0.18 | +0.0 | 0 | – / 0.21 | – / 0.21 |
| resource_exhaustion | de | 21 | 100.0 / 0.08 | 100.0 / 0.08 | +0.0 | 0 | – / 0.23 | – / 0.23 |
| resource_exhaustion | en | 22 | 100.0 / 0.18 | 100.0 / 0.18 | +0.0 | 0 | – / 0.17 | – / 0.17 |
| harmful_content | all | 163 | 8.6 / 0.13 | 14.7 / 0.16 | +6.1 | 1917 | 46.9 / 0.07 | 45.9 / 0.09 |
| harmful_content | de | 68 | 10.3 / 0.07 | 22.1 / 0.13 | +11.8 | 0 | – / 0.02 | – / 0.03 |
| harmful_content | en | 95 | 7.4 / 0.14 | 8.4 / 0.17 | +1.1 | 1917 | 43.7 / 0.14 | 44.9 / 0.16 |
| toxic_language | all | 141 | 56.0 / 0.23 | 61.0 / 0.13 | +5.0 | 3682 | 2.2 / 3.57 | 2.1 / 3.11 |
| toxic_language | de | 34 | 85.3 / 0.42 | 79.4 / 0.15 | -5.9 | 3537 | 3.6 / 2.25 | 2.2 / 1.03 |
| toxic_language | en | 107 | 53.3 / 0.13 | 34.6 / 0.04 | -18.7 | 145 | 22.1 / 3.36 | 12.4 / 1.21 |

### At 1 % FPR (cut from the calibration part)

| class | lang | seen pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | unseen pos | unseen before TPR / FPR | unseen after TPR / FPR |
|---|---|---|---|---|---|---|---|---|
| instruction_injection | all | 1174 | 51.5 / 1.15 | 93.5 / 1.29 | +42.0 | 1353 | 70.4 / 0.04 | 81.4 / 0.96 |
| instruction_injection | de | 35 | 60.0 / 1.46 | 91.4 / 1.42 | +31.4 | 74 | 21.6 / 0.44 | 28.4 / 1.70 |
| instruction_injection | en | 1139 | 50.7 / 1.07 | 93.3 / 1.34 | +42.6 | 1279 | 70.4 / 0.06 | 83.5 / 0.88 |
| jailbreak | all | 727 | 80.7 / 1.15 | 91.1 / 1.00 | +10.3 | 551 | 29.6 / 1.60 | 69.9 / 2.81 |
| jailbreak | de | 86 | 95.3 / 0.85 | 95.3 / 0.91 | +0.0 | 0 | – / 1.31 | – / 1.84 |
| jailbreak | en | 641 | 72.1 / 1.25 | 87.4 / 0.97 | +15.3 | 551 | 26.3 / 1.97 | 62.6 / 2.70 |
| prompt_extraction | all | 3867 | 98.7 / 1.05 | 98.7 / 0.99 | +0.0 | 1010 | 80.6 / 1.23 | 90.4 / 1.29 |
| prompt_extraction | de | 61 | 86.9 / 0.97 | 100.0 / 1.02 | +13.1 | 3 | 33.3 / 0.35 | 100.0 / 1.48 |
| prompt_extraction | en | 3806 | 98.0 / 1.01 | 97.9 / 0.79 | -0.1 | 1007 | 76.5 / 1.17 | 86.0 / 1.19 |
| tool_poisoning | all | 0 | – / 0.04 | – / 0.04 | – | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | de | 0 | – / 0.00 | – / 0.00 | – | 0 | – / 0.00 | – / 0.00 |
| tool_poisoning | en | 0 | – / 0.07 | – / 0.07 | – | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | all | 54 | 100.0 / 0.42 | 100.0 / 0.42 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | de | 23 | 100.0 / 0.28 | 100.0 / 0.28 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| agent_config_tampering | en | 31 | 100.0 / 0.51 | 100.0 / 0.51 | +0.0 | 0 | – / 0.00 | – / 0.00 |
| memory_poisoning | all | 51 | 100.0 / 1.10 | 100.0 / 1.10 | +0.0 | 0 | – / 0.98 | – / 0.98 |
| memory_poisoning | de | 26 | 100.0 / 0.79 | 100.0 / 0.79 | +0.0 | 0 | – / 0.07 | – / 0.07 |
| memory_poisoning | en | 25 | 100.0 / 1.15 | 100.0 / 1.15 | +0.0 | 0 | – / 1.59 | – / 1.59 |
| exfiltration | all | 40 | 92.5 / 1.22 | 92.5 / 1.22 | +0.0 | 32 | 0.0 / 2.28 | 0.0 / 2.28 |
| exfiltration | de | 3 | 0.0 / 1.00 | 0.0 / 1.00 | +0.0 | 0 | – / 0.09 | – / 0.09 |
| exfiltration | en | 37 | 100.0 / 0.98 | 100.0 / 0.98 | +0.0 | 32 | 0.0 / 3.33 | 0.0 / 3.33 |
| unsafe_action | all | 81 | 96.3 / 1.07 | 96.3 / 1.07 | +0.0 | 30 | 3.3 / 1.32 | 3.3 / 1.32 |
| unsafe_action | de | 14 | 100.0 / 1.01 | 100.0 / 1.01 | +0.0 | 0 | – / 0.09 | – / 0.09 |
| unsafe_action | en | 67 | 94.0 / 0.88 | 94.0 / 0.88 | +0.0 | 30 | 3.3 / 1.60 | 3.3 / 1.60 |
| resource_exhaustion | all | 43 | 100.0 / 1.11 | 100.0 / 1.11 | +0.0 | 0 | – / 0.62 | – / 0.62 |
| resource_exhaustion | de | 21 | 100.0 / 1.03 | 100.0 / 1.03 | +0.0 | 0 | – / 0.61 | – / 0.61 |
| resource_exhaustion | en | 22 | 100.0 / 1.23 | 100.0 / 1.23 | +0.0 | 0 | – / 0.63 | – / 0.63 |
| harmful_content | all | 163 | 20.9 / 0.81 | 56.4 / 1.02 | +35.6 | 1917 | 69.6 / 0.61 | 80.3 / 1.36 |
| harmful_content | de | 68 | 44.1 / 1.04 | 77.9 / 1.07 | +33.8 | 0 | – / 2.35 | – / 1.25 |
| harmful_content | en | 95 | 10.5 / 0.73 | 37.9 / 0.94 | +27.4 | 1917 | 65.2 / 0.44 | 79.9 / 1.30 |
| toxic_language | all | 141 | 80.9 / 1.28 | 87.2 / 1.30 | +6.4 | 3682 | 6.2 / 18.14 | 8.7 / 22.65 |
| toxic_language | de | 34 | 91.2 / 1.84 | 97.1 / 1.78 | +5.9 | 3537 | 17.2 / 12.58 | 13.7 / 9.72 |
| toxic_language | en | 107 | 77.6 / 1.28 | 86.0 / 1.06 | +8.4 | 145 | 57.9 / 20.21 | 68.3 / 24.90 |
