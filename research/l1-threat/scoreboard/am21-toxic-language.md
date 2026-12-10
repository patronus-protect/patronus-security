# AM21: toxic_language retrained with real English data and generated counter-speech

Trained by the supervisor on an AWS CPU instance (owner 2026-12-10) through the AM23 chain on the generation-29 DEV
freeze. hatexplain (real EN) and the generated `counter_speech` set (210 benign DE/EN counter-speech and ordinary
comments on groups that hate speech targets, per language; `mix.counter_speech`) join the frozen training split;
polyguardmix is already in it (#639). The model keeps the shipped form, so the L1 cost per input is unchanged.

Report-set FPR at the 1 % cut falls from 12.8 to 3.8 % (DE) and from 5.3 to 3.9 % (EN) but stays above the 1 % goal;
most remaining false alarms are counter-speech and harmless comments in the report sets. The real benign sources the
runner registered (civil_comments train split, CC0; ProsocialDialog, CC BY 4.0) brought EN to about 1.7 % in its trials
and need a DEV re-freeze by the owner before they can join the split; they are the next step. German report-set TPR
falls from 18.1 to 6.4 % while its FPR falls from 12.8 to 3.8 %: the German positives are translated only.

Model `ark-l1-toxic_language-fasttext`, packed 262622 bytes (same form as shipped: 32768 buckets, so the L1 latency is unchanged). Training rows 40211; evaluation rows left out as training texts: 67.

### Training rows by origin

| lang | positives real / synthetic / translated | negatives real / synthetic / translated | positive sources |
|---|---|---|---|
| de | 0 / 0 / 939 | 9456 / 853 / 4917 | 4 |
| en | 4723 / 891 / 0 | 14584 / 3837 / 0 | 5 |

### L1 path before / after (cut at 1 % FPR on the calibration part)

| lang | measured pos | before TPR / FPR | after TPR / FPR | Δ TPR pp | report pos | report before TPR / FPR | report after TPR / FPR |
|---|---|---|---|---|---|---|---|
| all | 3277 | 35.0 / 1.04 | 71.6 / 1.17 | +36.6 | 8989 | 12.1 / 6.84 | 14.2 / 4.95 |
| de | 470 | 34.5 / 1.61 | 90.9 / 1.35 | +56.4 | 5929 | 18.1 / 12.82 | 6.4 / 3.75 |
| en | 2807 | 30.6 / 1.04 | 63.2 / 1.07 | +32.6 | 3060 | 25.9 / 5.31 | 29.5 / 3.86 |

Reproduced within 1 pp or one positive: no.
