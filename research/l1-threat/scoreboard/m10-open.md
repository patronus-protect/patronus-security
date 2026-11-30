# M10: what is still open and the host-side job that closes it

Status 2026-11-30: two accept points of M10 are not met; both need a retrain plus a new mix, a
recalibration and the before/after and leave-one-source-out runs. That chain ran host-side for the
shipped model set (many hours) and does not fit a runner round.

## 1. The frozen training split lacks the two sources added to the dev split

The dev split was regenerated on 2026-11-30 02:43 UTC with two new licensed harmful_content sources,
`strongreject` and `xsafety_harm_de` (both `commercial: true` in `datasets.yaml`). The frozen split
(`labels/train_split.json`, 35 sources) predates them. Re-dealing with the same seed and shares
(`scoreboard.py train-split --dev $DEV --out <tmp>`) is additive: every one of the 35 sources keeps
exactly its frozen keys, and only 54 `strongreject` and 32 `xsafety_harm_de` rows join (37 sources).
The split cannot be re-frozen without retraining: the record must list exactly the rows the shipped
models trained on.

## 2. toxic_language loses on seen sources

`m10-before-after.md`: at 0.1 % FPR toxic_language DE 85.3 -> 79.4 (-5.9 pp, 34 positives) and
EN 53.3 -> 34.6 (-18.7 pp, 107 positives); every other retrained class gains. See the diagnosis
below for the training variant the host job should use.

### Diagnosis (2026-11-30, Python reference, not the gate measure)

Same calibration facts as the host-side training (`cal_rows`, calibration part of the mix), the
measurement part of the same mix through `text_facts --threat-findings`, every row either the old or
the new toxic_language model trained on left out (new split keys united with `trained_keys` of
`dc68b49f`). Each model is scored by `category_model.py`'s reference inference, cut per language at
0.1 % FPR on the calibration part's negatives (benign rows and other classes' positives), TPR and
FPR on the measurement part.

| toxic_language model | DE TPR / FPR (35 pos) | EN TPR / FPR (112 pos) |
|---|---|---|
| before (`main` at `dc68b49f`) | 77.1 / 0.35 | 42.9 / 0.08 |
| shipped (this branch) | 68.6 / 0.12 | 54.5 / 0.13 |
| same split, positives x2 | 71.4 / 0.09 | 61.6 / 0.13 |
| same split, positives x3 | 71.4 / 0.09 | 62.5 / 0.13 |

Training variants on the same split, held-out calibration TPR at the 0.1 % cut (DE / EN):
shipped recipe 60.7 / 30.2; benign-only negatives 62.5 / 36.2; without harmful_content and jailbreak
positives as negatives 60.7 / 34.7; positives x2 66.1 / 42.2; positives x3 62.5 / 45.7.

Findings:

- The other classes' positives as negatives are not the main cause (dropping them gains at most
  6 pp EN and is excluded by the accept anyway); the class weight of the positives is: toxic EN
  trains on 415 positives against ~26k negatives, and up-weighting them (x2) lifts EN by 12 pp and
  DE by 5 pp on the calibration part.
- In the reference view the shipped model already gains on EN (+11.6 pp); the -18.7 pp of
  `m10-before-after.md` comes from the Core L1-model column of `scoreboard.py fair` on a smaller
  row set (union of all models' training rows left out). The gap between the two views is not
  explained yet; the host job must reconcile it before claiming the point.
- DE stays below the old model (77.1 vs 71.4 at x2, 35 positives: one row is 2.9 pp), although
  the old model's DE cut does not hold its budget on the measurement part (FPR 0.35 %).

Recipe for the host job: train toxic_language with its positives x2 (`--oversample-pos 2` next to
the kept `--oversample-de 4`, so a German positive counts 8 times; option and unit tests in
`ablation.py` / `test_l1_threat_ablation.py` since 2026-11-30), then measure as in step 7. The
leave-one-source-out model in `loso.py` trains with `oversample_de=4` only; if toxic_language ships
with `--oversample-pos 2`, its LOSO row must use the same recipe.

## Host-side job (owner command)

Run on the VPS host in a checkout of this branch, with `DEV=~/ark-threat/data/dev`,
`P=~/refresh-venv/bin/python` and the release examples `threat_cascade`, `threat_profile`,
`text_facts` built with `--features wolf`:

1. `$P scripts/l1_threat/scoreboard.py train-split --dev $DEV --force` — re-freeze the split with
   the two new sources (additive, see above).
2. `$P scripts/l1_threat/scoreboard.py mix --dev $DEV --out $MIX --force` — re-deal the mix
   without the new training rows.
3. Export the mix and report rows with their part (`export_rows`-style: id, text, classes, benign,
   language, dataset, part) and run `text_facts --threat-findings` over them.
4. For each of `instruction_injection jailbreak prompt_extraction harmful_content toxic_language`:
   `$P scripts/l1_threat/ablation.py calibrate --stage FT --train-split research/l1-threat/labels/train_split.json
   --rows <mix rows with facts> --oversample-de 4 --class <cls> --model-out <cls>.model.json --out <cls>.cal.json`
   (toxic_language adds `--oversample-pos 2`, see the diagnosis above),
   then `category_model.py pack --model <cls>.model.json --out ark-core/models/l1/<cls>.ftpack
   --name ark-l1-<cls>-fasttext --language-safe-cuts`. The five agent-class
   `.ftpack` files stay byte-identical to `main`.
5. `$P scripts/l1_threat/category_model.py builtin-parity` (parity goldens), then
   `scoreboard.py predict` (dev and mix, L1-only config) and `scoreboard.py calibrate` for the
   cascade cuts.
6. Checks: `cargo test -p patronus-ark-core -p patronus-ark`, `13_l1_golden_eval -- all`,
   `pytest scripts/tests -q`.
7. Before/after on the same clean rows (`m10-before-after.md`: "before" = the five `.ftpack` of
   `main`, mix without either model set's training rows, `scoreboard.py fair`), latency
   (`threat_profile`, 100 KiB windows, before vs after), `scoreboard.py refresh`, and
   `loso.py --model` for `loso.md`.

The task is done only if step 7 shows no retrained class losing more than 0.5 pp at 0.1 % FPR on
seen sources (per class and language).
