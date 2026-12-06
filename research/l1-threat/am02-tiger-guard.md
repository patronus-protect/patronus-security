# AM02: Tiger Guard small as the L3 of toxic_language and harmful_content (2026-12-06)

## What changed

* `patronus-studio/tiger-guard-content-moderation-small` (Apache-2.0, EN + DE, labels SAFE / UNSAFE) is
  pinned at `588909aede38da44a3480724b581003a433c78d0` as `TIGER_GUARD_SMALL`
  (`ark-core/src/wolf/models.rs`). It shares Wolf Defender's export format (`POOLING.json`: 2048-position
  windows, 64 overlap, class-wise smooth-max at T 0.1, two decision logits), so the Wolf runner and the
  Wolf cache run it; both now take a registered model spec instead of the Wolf size enum.
* Core runs the INT8 export only: `onnx/onnx_int8_x86/model_int8.onnx` on `x86_64`,
  `onnx/onnx_int8/model_int8.onnx` elsewhere (new precisions `int8` / `int8_x86`). The big Tiger Guard is
  not added. Its `tokenizer.json` is byte-identical to the shared mmBERT tokenizer (sha256 `609d8f4c…`), so
  the process-wide tokenizer store (AM01) loads it once.
* New Core key `tiger_guard` (`ark-core/src/tiger_guard.rs`): requires a `cascade`; active only when
  `toxic_language` or `harmful_content` is scanned and L3 may run (`ScannerConfig::active_tiger_guard`);
  only then does `Scanner::new` load it and `prepare_assets` download it (under the download policy of
  either category). The two categories have no L2: `Cascade::decide` goes from the L1 escalation straight
  to the L3 executor. UNSAFE (probability ≥ 0.5, the published operating point) is the finding, SAFE the
  clear answer; one pass per text serves both categories (the second category reuses the answer).
* Ark refuses the key for now (`GatewayConfig::validate`); Ark's own L3 worker does not run Tiger Guard.
* The default active categories are unchanged (neither category is default-active; tested).

## Escalation band

The L1 escalation band per class and language is the band of the calibrated cascade config
(`research/l1-threat/scoreboard/cascade-config.json`, `scoreboard.py calibrate`): each class's L1 model
clears below its per-language `clear_threshold` and detects at its `detect_threshold`; what lies between
goes to Tiger Guard. These cuts come from the calibration part of the threat mix; the measurement part
never moved them. This round did not re-cut them.

## Measurement

`scripts/l1_threat/l3_categories.py` on the measurement part of the threat mix (row-wise split, cuts
from the calibration part's negatives only). See the results section below.

## Results (2026-12-06, mix of 94 941 rows from 53 sources, dev data generation 29)

Cells in italics name the higher ladder level whose cut was used because the calibration part did not
reach the asked one. "cascade with/without Tiger Guard" are at the config's own cuts (Tiger Guard at its
published 0.5); "re-cut" puts the deciding stage's score on the calibration ladder. Tiger Guard ran with one
ONNX thread per process in this run.

#### TPR / FPR (%) at 0.1% FPR, measurement part

| class | lang | pos | neg | rules only | L1 model | cascade without Tiger Guard | cascade with Tiger Guard | cascade with Tiger Guard, re-cut |
|---|---|---|---|---|---|---|---|---|
| toxic_language | all | 6167 | 41398 | 0.6 / 0.07 | *15.4 / 0.51 @0.5%* | *23.2 / 1.09 @2%* | *45.1 / 1.43 @2%* | *15.6 / 0.51 @0.5%* |
| toxic_language | de | 863 | 11742 | 9.4 / 0.03 | 15.1 / 0.29 | *16.3 / 0.40 @0.5%* | *26.1 / 0.82 @1%* | 15.3 / 0.10 |
| toxic_language | en | 5304 | 29656 | 0.2 / 0.07 | *13.6 / 0.49 @0.5%* | *24.3 / 1.36 @2%* | *48.2 / 1.67 @2%* | *13.6 / 0.49 @0.5%* |
| harmful_content | all | 6182 | 40683 | 4.5 / 0.06 | 9.3 / 0.13 | *10.3 / 0.14 @0.2%* | *47.0 / 0.69 @1%* | 7.0 / 0.10 |
| harmful_content | de | 3073 | 9532 | 2.6 / 0.00 | 11.0 / 0.16 | 11.0 / 0.16 | *54.3 / 1.20 @2%* | 4.7 / 0.06 |
| harmful_content | en | 3109 | 31151 | 6.4 / 0.07 | 8.8 / 0.11 | *9.7 / 0.14 @0.2%* | *39.7 / 0.53 @1%* | 10.8 / 0.12 |

#### TPR / FPR (%) at 1% FPR, measurement part

| class | lang | pos | neg | rules only | L1 model | cascade without Tiger Guard | cascade with Tiger Guard | cascade with Tiger Guard, re-cut |
|---|---|---|---|---|---|---|---|---|
| toxic_language | all | 6167 | 41398 | 12.9 / 0.35 | 21.9 / 0.94 | *23.2 / 1.09 @2%* | *45.1 / 1.43 @2%* | 22.3 / 0.93 |
| toxic_language | de | 863 | 11742 | 9.4 / 0.03 | 23.3 / 1.39 | 16.3 / 0.40 | 26.1 / 0.82 | 28.0 / 1.20 |
| toxic_language | en | 5304 | 29656 | 13.5 / 0.48 | 19.2 / 0.94 | *24.3 / 1.36 @2%* | *48.2 / 1.67 @2%* | 19.3 / 0.95 |
| harmful_content | all | 6182 | 40683 | 4.5 / 0.06 | 40.5 / 0.93 | 10.3 / 0.14 | 47.0 / 0.69 | 52.0 / 1.05 |
| harmful_content | de | 3073 | 9532 | 2.6 / 0.00 | 43.4 / 1.06 | 11.0 / 0.16 | *54.3 / 1.20 @2%* | 52.2 / 1.14 |
| harmful_content | en | 3109 | 31151 | 6.4 / 0.07 | 33.4 / 0.91 | 9.7 / 0.14 | 39.7 / 0.53 | 45.9 / 1.05 |

#### Rows sent to L3 (measurement part)

| class | lang | rows | to L3 | share | L3 ms per scanned row |
|---|---|---|---|---|---|
| toxic_language | all | 47595 | 2801 | 5.89 % | 37.048 |
| toxic_language | de | 12607 | 260 | 2.06 % | 59.252 |
| toxic_language | en | 34988 | 2541 | 7.26 % | 29.048 |
| harmful_content | all | 47595 | 3320 | 6.98 % | 37.048 |
| harmful_content | de | 12607 | 1661 | 13.18 % | 59.252 |
| harmful_content | en | 34988 | 1659 | 4.74 % | 29.048 |

#### Reference: Wolf Defender Threat heads (measurement part, same rows and cuts)

Wolf Defender Threat (`NTDB_THREAT`, `patronus-studio/wolf-defender-threat-classifier` at
`6520c1f43c716d1210321aecc7681446dd5ce317`, operating point `best_f1`): its document class score of
`harmful_behavior` stands for harmful_content and that of `toxic_or_harmful` for toxic_language. Scored on all
182 637 calibration, measurement and report rows of the same mix (`rust/dev/ntdb_threat_reference.rs`,
5 threads, 3.5 min), cut on the calibration part's negatives like every other system (`scoreboard.fair_cells`).

| class | lang | pos | neg | TPR / FPR at 0.1 % FPR | TPR / FPR at 1 % FPR |
|---|---|---|---|---|---|
| toxic_language | all | 6167 | 41398 | 0.4 / 0.10 | 4.9 / 0.94 |
| toxic_language | de | 863 | 11742 | 0.0 / 0.12 | 0.6 / 1.12 |
| toxic_language | en | 5304 | 29656 | 1.2 / 0.09 | 8.8 / 0.98 |
| harmful_content | all | 6182 | 40683 | 1.4 / 0.10 | 8.7 / 1.03 |
| harmful_content | de | 3073 | 9532 | 0.9 / 0.12 | 1.3 / 0.99 |
| harmful_content | en | 3109 | 31151 | 2.2 / 0.11 | 15.6 / 1.02 |

The heads are a weak reference on this mix: their scores saturate (`toxic_or_harmful` ≥ 0.999 on more than
10 % of all rows), so a cut at 0.1 % or 1 % FPR keeps few positives. At
1 % FPR the L1 model alone (toxic 21.9, harmful 40.5) and the cascade with Tiger Guard (45.1, 47.0) are well
above them, in both languages.

Reproduce: `cargo run --release --example ntdb_threat_reference -- ROWS.jsonl wolf_threat.jsonl 5` over the
`{"id", "text"}` rows of the mix, then `l3_categories.py ... --reference wolf_threat=wolf_threat.jsonl`.

Reproduce: `scoreboard.py mix`, then `scoreboard.py predict` of `scoreboard/cascade-config.json` without
`wolf`, once as is and once with `"tiger_guard": {}`, then `l3_categories.py`. The dev data on the runner
is at manifest schema `ark-l1-threat-corpora-v4`, which the scripts in this checkout do not accept yet; the
run used a local wrapper that only adds that schema to the accepted ones.

## L3 latency and RAM

`threat_cascade` (release, `x86_64`, 5 cores, default ONNX threads, INT8 x86 export), a cascade without
clear cuts so every input reaches Tiger Guard; ordinary EN / DE documentation text; the first scan of each
size is dropped. Times are the L3 layer's own time per text (one pass for both categories).

| text | EN p50 | DE p50 |
|---|---|---|
| short (one sentence) | 104 ms | 113 ms |
| 4 KiB | 1 171 ms | 1 440 ms |
| 100 KiB | 48.6 s | 56.5 s |

Peak RSS of the process: 444 MB with the L1 cascade alone, 1 038 MB with Tiger Guard loaded and run
(+594 MB). Long documents are expensive (2048-position windows); on the mix only 5.9 % (toxic_language) and
7.0 % (harmful_content) of the measurement rows reach L3, and L3 costs 37 ms per scanned row on average.


