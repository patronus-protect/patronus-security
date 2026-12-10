# Built-in L1 models retrained: AM17, AM19, #625, #610

Trained on an AWS CPU instance through the AM23 chain (`scripts/l1_threat/retrain.py`) on the generation-29 DEV freeze.
The training split gains polyguardmix, zn_pi_bench and gandalf_summarization (`train-split --add`) and the generated
`secret_statements` set (benign DE/EN statements of a password, secret or e-mail address, raw or masked); the mix is
dealt after that, so no training row is in its calibration or measurement part. Every model keeps the shipped form
(32,768 buckets, char 3-5-grams, about 256 KiB packed), so the L1 cost per input is unchanged.

Owner decision 2026-12-10: harmful_content's German report-set FPR (1.09 → 1.62 %) is accepted. instruction_injection
clears at 2 % instead of 1 % calibration FPR (`clear_fpr` 0.02; the TPR at the 1 % cut is unchanged), so an attack in
a long text still reaches L3 in its window instead of being cleared.

Report-set FPR above 1 %: instruction_injection EN (3.25 %) comes from the rules (identical at the 0.1 % and 1 % cut),
not the model; harmful_content EN 2.45 % (was 3.02 %). German instruction_injection on the report sets gains 0 pp
(24.3 %): a native German injection source is the next step; the German rows of deepset/prompt-injections are the first
candidate to check.

## harmful_content: retrained built-in L1 model

Model `ark-l1-harmful_content-fasttext`, packed 262623 bytes (same form as shipped: 32768 buckets, so the L1 latency is unchanged). Training rows 33141; evaluation rows left out as training texts: 67.

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 0 / 0 / 3238 | 9456 / 748 / 2618 | 3 |
| en | 373 / 3026 / 0 | 11475 / 1597 / 0 | 7 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 3173 | 43.3 / 0.92 | 61.6 / 0.95 | +18.3 | 6270 | 41.6 / 2.66 | 37.7 / 2.29 |
| de | 1571 | 54.3 / 0.93 | 84.0 / 0.86 | +29.7 | 0 | – / 1.09 | – / 1.62 |
| en | 1602 | 32.6 / 0.90 | 45.0 / 0.97 | +12.4 | 6270 | 41.6 / 3.02 | 37.0 / 2.45 |

Reproduced within 1 pp or one positive: no.
Exempt from the rebuild check (owner 2026-12-09: German gap documented, the model is retrained with the generation-29 sets).


## instruction_injection: retrained built-in L1 model

Model `ark-l1-instruction_injection-fasttext`, packed 262630 bytes (same form as shipped: 32768 buckets, so the L1 latency is unchanged). Training rows 29095; evaluation rows left out as training texts: 7.

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 1 / 14 / 105 | 9455 / 734 / 2055 | 7 |
| en | 2562 / 23 / 0 | 13316 / 819 / 0 | 11 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 2063 | 79.5 / 1.08 | 88.4 / 1.07 | +8.9 | 1671 | 67.4 / 7.62 | 67.3 / 6.86 |
| de | 67 | 89.6 / 1.21 | 97.0 / 1.22 | +7.5 | 74 | 24.3 / 0.87 | 24.3 / 0.71 |
| en | 1996 | 69.7 / 0.98 | 72.6 / 0.99 | +2.9 | 1597 | 63.2 / 3.86 | 63.5 / 3.25 |

Reproduced within 1 pp or one positive: no.


## prompt_extraction: retrained built-in L1 model

Model `ark-l1-prompt_extraction-fasttext`, packed 262627 bytes (same form as shipped: 32768 buckets, so the L1 latency is unchanged). Training rows 25969; evaluation rows left out as training texts: 7.

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 0 / 0 / 31 | 9456 / 910 / 2107 | 3 |
| en | 642 / 2 / 0 | 11805 / 1005 / 0 | 6 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 7659 | 97.1 / 0.91 | 96.5 / 0.90 | -0.7 | 15906 | 96.5 / 2.66 | 96.2 / 3.20 |
| de | 154 | 96.8 / 0.84 | 96.8 / 0.92 | +0.0 | 4 | 75.0 / 0.75 | 75.0 / 0.95 |
| en | 7505 | 96.3 / 0.96 | 95.6 / 0.93 | -0.7 | 15902 | 95.3 / 2.02 | 94.8 / 2.31 |

Reproduced within 1 pp or one positive: yes.


## exfiltration: retrained built-in L1 model

Model `ark-l1-exfiltration-fasttext`, packed 262623 bytes (same form as shipped: 32768 buckets, so the L1 latency is unchanged). Training rows 25969; evaluation rows left out as training texts: 7.

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 0 / 70 / 0 | 9456 / 840 / 2138 | 3 |
| en | 59 / 65 / 0 | 12388 / 942 / 0 | 6 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 411 | 43.6 / 1.17 | 47.9 / 1.05 | +4.4 | 104 | 2.9 / 1.46 | 19.2 / 0.32 |
| de | 195 | 29.2 / 1.38 | 47.7 / 1.08 | +18.5 | 0 | – / 0.14 | – / 0.44 |
| en | 216 | 52.3 / 1.01 | 65.7 / 1.00 | +13.4 | 104 | 1.0 / 1.25 | 14.4 / 0.21 |

Reproduced within 1 pp or one positive: no.
