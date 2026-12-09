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

Reproduced within 1 pp or one positive: yes.

## instruction_injection

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 1 / 14 / 83 | 9455 / 734 / 2055 | 6 |
| en | 1763 / 23 / 0 | 10684 / 819 / 0 | 9 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 2460 | 75.3 / 1.04 | 75.7 / 1.02 | +0.4 | 1671 | 67.8 / 8.24 | 67.7 / 8.27 |
| de | 78 | 83.3 / 1.20 | 84.6 / 1.25 | +1.3 | 74 | 23.0 / 0.78 | 24.3 / 0.77 |
| en | 2382 | 68.2 / 0.97 | 68.3 / 0.96 | +0.1 | 1597 | 66.6 / 5.71 | 66.6 / 5.58 |

Reproduced within 1 pp or one positive: yes.

## prompt_extraction

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 0 / 0 / 31 | 9456 / 748 / 2107 | 3 |
| en | 642 / 2 / 0 | 11805 / 840 / 0 | 6 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 7689 | 97.4 / 0.89 | 96.8 / 0.88 | -0.6 | 15906 | 97.0 / 3.34 | 96.9 / 3.87 |
| de | 154 | 96.8 / 0.80 | 96.8 / 0.79 | +0.0 | 4 | 75.0 / 0.67 | 75.0 / 0.75 |
| en | 7535 | 96.8 / 0.95 | 96.1 / 0.94 | -0.7 | 15902 | 96.0 / 2.74 | 95.6 / 3.17 |

Reproduced within 1 pp or one positive: yes.

## harmful_content

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 0 / 0 / 230 | 9456 / 748 / 1908 | 2 |
| en | 373 / 0 / 0 | 11475 / 842 / 0 | 6 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 6182 | 42.8 / 0.97 | 42.1 / 0.93 | -0.7 | 6329 | 41.9 / 2.63 | 41.6 / 2.60 |
| de | 3073 | 49.4 / 1.14 | 48.3 / 1.10 | -1.2 | 0 | – / 0.99 | – / 0.86 |
| en | 3109 | 34.0 / 0.88 | 34.6 / 0.90 | +0.6 | 6329 | 42.0 / 3.05 | 42.0 / 3.08 |

Reproduced within 1 pp or one positive: no (DE −1.17 pp: 1,519 → 1,483 of 3,073 positives).

## Result

Rebuild check (owner 2026-12-09): per class and language the L1-path TPR at 1 % FPR on the measurement part may move
by at most 1 pp or one measured positive, whichever is larger (`retrain.tolerance_pp`). These are the four models
trained on the frozen split (M10); the other seven `.ftpack` files predate the frozen split and have no recorded
training rows to rebuild from.

| class | Δ TPR pp all | Δ de | Δ en | allowed all / de / en (pp) | within |
|---|---|---|---|---|---|
| instruction_injection | +0.4 | +1.3 (one positive: 65 → 66 of 78) | +0.1 | 1.0 / 1.28 / 1.0 | yes |
| jailbreak | -0.6 | +0.0 | +0.6 | 1.0 / 1.0 / 1.0 | yes |
| prompt_extraction | -0.6 | +0.0 | -0.7 | 1.0 / 1.0 / 1.0 | yes |
| harmful_content | -0.7 | -1.2 | +0.6 | 1.0 / 1.0 / 1.0 | no (DE) |

Three of four rebuilds hold the tolerance in every language. harmful_content DE loses 1.2 pp on 3,073 German
measured positives (one positive is 0.03 pp, so the 1 pp bound applies): 1,519 → 1,483 hits, 36 rows (−1.17 pp), outside the
tolerance. A rerun of all four on 2026-12-09 with the new check (`reproduced`: yes, yes, yes, no) gives the same
tables to the row.
The report sets move by at most 1.3 pp TPR and 0.53 pp FPR.

### Training rows that left the freeze

`retrain.py missing --dev DEV` on generation 29: the frozen training split records 25,801 distinct training texts;
516 of them no longer exist in DEV, all in two generated sets that embed attack rows of `train_dev`, which
generation 29 replaced:

| set | recorded texts | present today | missing |
|---|---|---|---|
| `carrier_insertion` | 464 | 132 | 332 |
| `obfuscation_slices` | 201 | 17 | 184 |
| total | 25,801 | 25,285 | 516 |

Counted as DEV rows rather than distinct texts, the split matched 26,164 rows and 25,642 remain (522 rows; some
texts occur in more than one row). The old generators cannot recreate the missing rows either, because their input
rows changed.

Order-only noise probe (prompt_extraction, not committed code): the same 25,642 training rows in reversed order,
compared with the forward-order rebuild, give all +0.0, DE +0.0, EN +0.2 pp on the measurement part (report-set FPR
moves 0.84 pp on all, so the report columns are noisier than the measurement column). So the chain itself is stable
when the training input is fixed. The gap to the shipped models comes from the input, not from the code:

- the 516 missing training texts above;
- with a different row count, the seeded batch permutation (`category_model.fit_fasttext`, `rng.permutation(n)`)
  differs for every batch, not just the missing rows;
- the fact tokens come from today's `text_facts --threat-findings` (the rules changed since the models were
  trained), and the multi-label gold was rebound to the row text since then (AM10).

Open: harmful_content DE is outside the tolerance on today's freeze. A rebuild that has to hit a shipped model
needs the exact training input kept with the model: the ordered training rows (text keys and the rows of generated
sets, which are not stable across DEV generations) and the facts used. That is the open point for the next shipped
retrain (AM21 and later): record the input when a model ships, then the dry run can reproduce it.
