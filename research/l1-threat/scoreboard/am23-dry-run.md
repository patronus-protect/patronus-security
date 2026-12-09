# AM23: one training chain for the built-in L1 models, dry run

`scripts/l1_threat/retrain.py` retrains a built-in fastText-type L1 model from its config
(`scripts/l1_threat/l1_models/<class>.json`) with the code that trained the shipped models
(`ablation.calibrate_class`, `category_model.pack_fasttext`). Inputs of this run: DEV generation 29
(`$ARK_L1_DEV_DATA`), a mix frozen with `scoreboard.py mix` on this branch (102,899 rows, 55 sources;
calibration 51,284, measurement 51,615 rows; report sets 82,442 counted rows), the frozen training split
`labels/train_split.json`, facts from `text_facts --threat-findings`, rules-only Core predictions from
`threat_cascade` with `scoreboard.L1_CASCADE`. "Before" is the shipped `.ftpack`, "after" the model rebuilt from
its unchanged config; both on the same rows and the same L1 path (rules, then the model where they escalate),
cut on the calibration part.

Latency: the rebuilt model has the shipped form (32,768 buckets, char 3-5-grams, same features, 262,617 bytes packed
vs 262,623 shipped; the difference is the JSON header), so the L1 cost per input is the same hash pass and lookup;
not re-measured.

The mix is not the one of `builtin-models.md` (53,669 rows, before generation 29 added sets such as
`salad_data`, `gptfuzz_templates`, `zn_pi_bench`), so the absolute numbers differ from that file; the dry run
compares shipped and rebuilt model on the same rows.

## jailbreak

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 225 / 22 / 17 | 9231 / 726 / 2121 | 3 |
| en | 1077 / 22 / 0 | 11370 / 820 / 0 | 6 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 1888 | 43.8 / 0.98 | 43.2 / 1.00 | -0.6 | 10271 | 3.8 / 0.22 | 3.8 / 0.22 |
| de | 140 | 90.0 / 0.97 | 90.0 / 0.96 | +0.0 | 0 | – / 0.30 | – / 0.26 |
| en | 1748 | 36.3 / 0.95 | 36.9 / 0.97 | +0.6 | 10271 | 3.5 / 0.19 | 3.5 / 0.20 |

Reproduced within 0.5 pp: no.
