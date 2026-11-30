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
   --rows <mix rows with facts> --oversample-de 4 --class <cls> --model-out <cls>.model.json --out <cls>.cal.json`,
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
