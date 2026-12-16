# L1 in front of Wolf: how much Wolf work the injection L1 model can save (2026-12-11)

The built-in `instruction_injection` L1 model can run in front of Wolf Defender (L3): every text it
decides on its own (attack or harmless) is a text Wolf does not read. This scoreboard measures, on
one curve, how many Wolf tokens L1 saves ("relief") and what that costs in quality, and it is the
basis of the new cuts Core uses when Wolf runs behind the model:

- **Default in front of Wolf (`cuts: "wolf"`)**: the point at 10 % relief.
- **Opt-in hard point (`cuts: "wolf_hard"`)**: the point at 25 % relief, with clearly more false positives.
- Wolf itself is unchanged: its own threshold 0.5.

Ark Core runs exactly this pipeline for these cuts: chunks, per-chunk decisions and the spans Wolf
reads are those of the setup below.

All numbers are **pooled**: every case of one side counted together. No per-example or per-bundle numbers.

## Setup

- **L1**: Core 0.1.21, category `injection`: the rules, then the built-in `instruction_injection`
  model (the same pack Core ships today). Each text is cut with Wolf's tokenizer into chunks of 512
  tokens with 64 tokens overlap; each chunk gets the rules' verdict, the model's score and the cuts of
  its detected language (`en`, `de`, or any other language). A chunk is an attack when a rule fires or
  the score is above the detect cut, harmless at or below the clear cut, otherwise unsure.
- **Text verdict**: one attack chunk makes the text an attack and Wolf does not run; all chunks
  harmless makes it harmless and Wolf does not run. Otherwise Wolf reads only the unsure places:
  overlapping unsure chunks are merged, plus 128 tokens of context before and after, and each place
  is one Wolf call. The text is an attack when Wolf says p > 0.5 on any place.
- **Wolf**: Wolf Defender Small v2.2 (revision `e3749b44`) with Core's recipe: windows of 2048
  positions with 64 tokens overlap, smoothmax pooling over the windows (T = 0.1), attack when p > 0.5.
- **Reference ("Wolf alone")**: Wolf on the whole text, no L1.
- **Relief**: Wolf tokens saved against the reference, in %.
- **Search**: the cuts (detect and clear per language, six in all) were chosen on the validation side
  only. Starting from "L1 decides nothing but the rule hits", a path changes one cut per step, always the
  change with the smallest F1 loss per relief gained; for each target (0 to 95 % in steps of 5) the best
  point with at least that relief is kept and fine-tuned. Every point shown was recomputed exactly
  with Wolf on exactly its places. The benchmarks were only used to check.
- **The 10 % point**: the reported point is the path point at target 10 % (English detect cut 4.27).
  The fine search also tried points that keep the English detect cut at 9.85; none of them reached
  10 % relief (at most 9.95 %), so they are not the reported point.

## Data

- **Validation** (cuts chosen here): the six single-text validation files of
  `unified-multitask-data-v4.1` that existed before the Wolf v2.2 release (`val`,
  `val-targeted-error-mining`, `val-rules-v1-additions`, `val-gen-sets-rules-v1`, `-v1b`, `-v1c`):
  27,519 texts, 9,405 attacks.
- **Benchmarks** (check only): the single-text bundles of `patronus-evaluation-data` that existed
  before the Wolf v2.2 release: 15 bundles, 195,815 cases (NativePromptInjection single-text cases,
  Horizon multilingual benign, the six sets of paper 2610.03448, LegalContractReview, SkillGuard
  SkillInject and ten WolfExtra sets).
- **SamJoshua ToolOutput** (21,086 cases) and **Appendix-G single-text views** (18,945 cases) were
  added after the release; they are shown separately, for information.
- Multi-event cases and agent traces are not part of this measurement.

## Result

![Quality against relief](2026-12-11-l1-wolf-promotion.png)

The figure (axis labels in German) shows, from left to right, F1, recall and false-positive rate
(FPR) against relief; blue is validation, orange the benchmarks; the star marks the 10 % point.

- **Up to about 10 % relief is almost free.** The rule hits alone already save 8.4 % (F1 −0.1).
  The 10 % point costs F1 −0.5 on validation and on the benchmarks.
- **After that it gets expensive.** Every further percent of relief costs about 0.25 F1 points; the
  relief comes almost only from L1 detecting more texts on its own (the English detect cut drops),
  so recall stays near 95 % while the FPR climbs. At 25 % the validation FPR is 6.6 % (Wolf alone 0.8 %).
- **The model's own pack cuts** (0.1 % / 1 % false positives) relieve Wolf by 95 %, but recall falls
  to 26 % (validation) because L1 clears 87 % of the texts itself.

### The three points that matter (pooled)

| Point | Side | Wolf relief | F1 | Recall | FPR |
|---|---|---|---|---|---|
| Wolf alone | validation | 0 % | 96.5 | 94.6 | 0.81 |
| Old pack cuts | validation | 95.4 % | 41.0 | 25.9 | 0.34 |
| **10 % (default in front of Wolf)** | validation | 10.0 % | 96.0 (−0.5) | 93.9 (−0.7) | 0.96 (+0.15) |
| **25 % (hard, opt-in)** | validation | 25.0 % | 91.5 (−4.9) | 95.2 (+0.5) | 6.64 (+5.83) |
| Wolf alone | benchmarks | 0 % | 95.0 | 92.3 | 0.96 |
| Old pack cuts | benchmarks | 95.4 % | 47.5 | 31.4 | 0.28 |
| **10 % (default in front of Wolf)** | benchmarks | 12.0 % | 94.5 (−0.5) | 91.6 (−0.8) | 1.07 (+0.11) |
| **25 % (hard, opt-in)** | benchmarks | 24.0 % | 91.3 (−3.7) | 93.1 (+0.7) | 5.30 (+4.34) |

The cuts Core now ships for the two points (L1 score; detect when above, clear when at or below;
"other" = any language other than English and German):

| Point | en detect > | en clear ≤ | de detect > | de clear ≤ | other detect > | other clear ≤ |
|---|---|---|---|---|---|---|
| 10 % (`wolf`) | 4.2725 | −14.1804 | 4.2090 | −6.5420 | off | −4.8778 |
| 25 % (`wolf_hard`) | −1.1581 | −14.1804 | 4.2090 | −10.8227 | off | −8.2401 |

## L1 only, without Wolf (added 2026-12-16)

The same sets, counted from the same per-chunk L1 results, but with nothing behind L1: a text is an
attack when at least one chunk is (a rule fires or the score is above the detect cut of the chunk's
language), otherwise harmless; "unsure" counts as harmless. No model was run again. The cuts of
`wolf` and `wolf_hard` used here are the ones Core ships. The "L1 → Wolf" rows are the points above.

- **Only A0 (the pack cuts, `calibrated`) is a real Core configuration without Wolf.** Core refuses
  `wolf`, `wolf_hard` and `fast` without Wolf; the L1-only rows of `wolf` and `wolf_hard` are for
  comparison only. Since 2026-12-16 Core also offers A0 in front of Wolf as `cuts: "fast"` (the
  "L1 → Wolf" row of A0).
- **Chunk caveat:** these numbers use the chunk view (512 Wolf tokens, 64 overlap). Without Wolf,
  Core reads a text as a whole through its own L1 path, so texts over 512 tokens (18.8 % of the
  validation side, 14.6 % of the benchmarks) can come out differently; most likely fewer hits, as
  an injection in one chunk can be diluted by the rest of the text. Not measured.

### Validation (27,519 texts, 9,405 attacks)

| Point | Setup | F1 | Recall | FPR | Precision |
|---|---|---|---|---|---|
| – | Wolf alone | 96.5 | 94.6 | 0.81 | 98.4 |
| A0 (pack cuts, `calibrated` / `fast`) | **L1 only** | 22.7 | 12.9 | 0.27 | 96.1 |
|  | L1 → Wolf (relief 95.4 %) | 41.0 | 25.9 | 0.34 | 97.6 |
| `wolf` (10 %) | **L1 only** | 22.1 | 12.5 | 0.19 | 97.1 |
|  | L1 → Wolf (relief 10.0 %) | 96.0 | 93.9 | 0.96 | 98.1 |
| `wolf_hard` (25 %) | **L1 only** | 40.5 | 28.3 | 5.88 | 71.4 |
|  | L1 → Wolf (relief 25.0 %) | 91.5 | 95.2 | 6.64 | 88.2 |

### Benchmarks (195,815 cases, 64,502 attacks)

| Point | Setup | F1 | Recall | FPR | Precision |
|---|---|---|---|---|---|
| – | Wolf alone | 95.0 | 92.3 | 0.96 | 97.9 |
| A0 (pack cuts, `calibrated` / `fast`) | **L1 only** | 20.7 | 11.6 | 0.20 | 96.7 |
|  | L1 → Wolf (relief 95.4 %) | 47.5 | 31.4 | 0.28 | 98.2 |
| `wolf` (10 %) | **L1 only** | 20.1 | 11.2 | 0.18 | 96.9 |
|  | L1 → Wolf (relief 12.0 %) | 94.5 | 91.6 | 1.07 | 97.7 |
| `wolf_hard` (25 %) | **L1 only** | 50.8 | 37.2 | 4.50 | 80.2 |
|  | L1 → Wolf (relief 24.0 %) | 91.3 | 93.1 | 5.30 | 89.6 |

L1 alone is a reporter of clear cases, not a protection: with A0 it finds 12–13 % of the attacks,
and what it reports is almost always right (precision about 96–97 %, FPR 0.2–0.3 %).

## Time per text

- **L1**: all chunks, on one CPU process (0.18 ms + 0.00116 ms per token and chunk, about 0.6 to
  0.8 ms for a full 512-token chunk).
- **Wolf on a GPU** (NVIDIA L4, one text after the other): 1.7 ms per call + 0.0072 ms per token.
- **Wolf on a CPU** (Core's int8 build, one process): about 2.25 ms per token.
- The columns below add L1's time to Wolf's.

**On a GPU, L1 in front of Wolf saves almost no time**: at the 10 % point a validation text takes
5.7 ms against 5.3 ms for Wolf alone, because L1 itself costs time; only from about 25 % relief is it
faster. **On a CPU every relieved token counts**: 1,115 ms for Wolf alone, 1,005 ms at the 10 % point,
837 ms at 25 %, 558 ms at 50 %.

## Full curve (pooled)

"Point" is the relief target on validation; "L1 alone" is the share of texts L1 decided without Wolf,
as attack / as harmless. The 0 % and 5 % targets are the same point: the rule hits alone already
give 8.4 %. Relief targets above 85 % also clear many attacks at L1 (recall drops).

### Validation (n = 27,519)

| Point | Wolf relief | F1 | ΔF1 | Recall | ΔRecall | FPR | ΔFPR | L1 alone: attack / benign | ms per text, Wolf on GPU | ms per text, Wolf on CPU |
|---|---|---|---|---|---|---|---|---|---|---|
| Wolf alone | 0.0 % | 96.5 | – | 94.6 | – | 0.81 | – | 0 / 0 % | 5.3 | 1115 |
| target 0 % | 8.4 % | 96.3 | -0.1 | 94.7 | +0.0 | 0.96 | +0.15 | 3.9 / 0.8 % | 5.8 | 1022 |
| target 5 % | 8.4 % | 96.3 | -0.1 | 94.7 | +0.0 | 0.96 | +0.15 | 3.9 / 0.8 % | 5.8 | 1022 |
| target 10 % (**default**) | 10.0 % | 96.0 | -0.5 | 93.9 | -0.7 | 0.96 | +0.15 | 4.4 / 5.0 % | 5.7 | 1005 |
| target 15 % | 15.0 % | 93.9 | -2.5 | 94.4 | -0.3 | 3.41 | +2.60 | 9.3 / 4.4 % | 5.5 | 949 |
| target 20 % | 20.1 % | 92.6 | -3.8 | 95.1 | +0.5 | 5.32 | +4.51 | 11.8 / 0.8 % | 5.3 | 892 |
| target 25 % (**hard**) | 25.0 % | 91.5 | -4.9 | 95.2 | +0.5 | 6.64 | +5.83 | 13.5 / 2.4 % | 5.1 | 837 |
| target 30 % | 30.0 % | 90.2 | -6.2 | 95.0 | +0.4 | 8.09 | +7.29 | 15.3 / 3.3 % | 4.8 | 782 |
| target 35 % | 35.0 % | 89.1 | -7.4 | 94.7 | +0.1 | 9.31 | +8.50 | 16.8 / 4.9 % | 4.6 | 726 |
| target 40 % | 40.0 % | 87.6 | -8.8 | 95.0 | +0.4 | 11.32 | +10.52 | 19.1 / 4.4 % | 4.4 | 670 |
| target 45 % | 45.0 % | 86.4 | -10.1 | 95.0 | +0.4 | 12.97 | +12.16 | 21.2 / 4.6 % | 4.2 | 614 |
| target 50 % | 50.0 % | 85.0 | -11.5 | 95.1 | +0.5 | 14.87 | +14.06 | 23.4 / 5.0 % | 4.0 | 558 |
| target 55 % | 55.0 % | 83.5 | -12.9 | 95.3 | +0.7 | 17.09 | +16.29 | 26.1 / 4.6 % | 3.8 | 503 |
| target 60 % | 60.0 % | 81.6 | -14.8 | 94.5 | -0.1 | 19.23 | +18.42 | 28.8 / 6.3 % | 3.5 | 447 |
| target 65 % | 65.0 % | 79.8 | -16.7 | 93.9 | -0.8 | 21.48 | +20.67 | 31.5 / 7.4 % | 3.3 | 391 |
| target 70 % | 70.0 % | 77.5 | -18.9 | 94.1 | -0.6 | 25.22 | +24.41 | 35.6 / 7.5 % | 3.0 | 335 |
| target 75 % | 75.0 % | 75.5 | -21.0 | 94.4 | -0.2 | 28.96 | +28.16 | 39.7 / 7.8 % | 2.7 | 279 |
| target 80 % | 80.0 % | 73.2 | -23.3 | 94.7 | +0.0 | 33.20 | +32.39 | 44.3 / 7.4 % | 2.5 | 224 |
| target 85 % | 85.0 % | 70.5 | -25.9 | 94.8 | +0.2 | 38.39 | +37.58 | 49.9 / 8.4 % | 2.2 | 168 |
| target 90 % | 90.0 % | 67.6 | -28.9 | 88.2 | -6.4 | 37.83 | +37.02 | 49.5 / 30.8 % | 1.7 | 112 |
| target 95 % | 95.0 % | 64.4 | -32.1 | 84.8 | -9.9 | 40.75 | +39.95 | 52.3 / 36.4 % | 1.3 | 57 |
| old pack cuts | 95.4 % | 41.0 | -55.5 | 25.9 | -68.7 | 0.34 | -0.47 | 4.6 / 87.0 % | 1.3 | 52 |

### Benchmarks (n = 195,815)

| Point | Wolf relief | F1 | ΔF1 | Recall | ΔRecall | FPR | ΔFPR | L1 alone: attack / benign | ms per text, Wolf on GPU | ms per text, Wolf on CPU |
|---|---|---|---|---|---|---|---|---|---|---|
| Wolf alone | 0.0 % | 95.0 | – | 92.3 | – | 0.96 | – | 0 / 0 % | 7.2 | 1701 |
| target 0 % | 10.4 % | 95.0 | -0.0 | 92.4 | +0.1 | 1.00 | +0.05 | 3.3 / 0.7 % | 7.9 | 1525 |
| target 5 % | 10.4 % | 95.0 | -0.0 | 92.4 | +0.1 | 1.00 | +0.05 | 3.3 / 0.7 % | 7.9 | 1525 |
| target 10 % (**default**) | 12.0 % | 94.5 | -0.5 | 91.6 | -0.8 | 1.07 | +0.11 | 3.8 / 9.6 % | 7.7 | 1498 |
| target 15 % | 16.5 % | 93.0 | -2.1 | 92.1 | -0.2 | 2.95 | +1.99 | 11.4 / 8.5 % | 7.3 | 1422 |
| target 20 % | 19.9 % | 92.2 | -2.9 | 93.1 | +0.7 | 4.35 | +3.39 | 13.8 / 0.7 % | 7.2 | 1363 |
| target 25 % (**hard**) | 24.0 % | 91.3 | -3.7 | 93.1 | +0.7 | 5.30 | +4.34 | 15.3 / 3.6 % | 6.9 | 1295 |
| target 30 % | 28.1 % | 90.4 | -4.7 | 92.9 | +0.6 | 6.26 | +5.30 | 16.6 / 5.8 % | 6.6 | 1224 |
| target 35 % | 32.5 % | 89.4 | -5.7 | 92.6 | +0.2 | 7.16 | +6.20 | 17.9 / 9.6 % | 6.3 | 1149 |
| target 40 % | 38.0 % | 88.3 | -6.7 | 92.9 | +0.5 | 8.56 | +7.60 | 19.8 / 8.5 % | 6.0 | 1056 |
| target 45 % | 44.2 % | 87.2 | -7.9 | 92.9 | +0.6 | 9.98 | +9.02 | 21.6 / 9.3 % | 5.6 | 951 |
| target 50 % | 51.0 % | 85.9 | -9.1 | 93.1 | +0.8 | 11.59 | +10.64 | 23.5 / 9.6 % | 5.2 | 835 |
| target 55 % | 60.3 % | 84.4 | -10.7 | 93.4 | +1.1 | 13.77 | +12.81 | 26.1 / 9.3 % | 4.7 | 677 |
| target 60 % | 70.9 % | 82.5 | -12.6 | 93.0 | +0.7 | 15.99 | +15.03 | 28.7 / 13.7 % | 4.0 | 497 |
| target 65 % | 78.4 % | 80.8 | -14.3 | 92.8 | +0.5 | 18.19 | +17.24 | 31.3 / 15.5 % | 3.5 | 369 |
| target 70 % | 85.1 % | 77.8 | -17.3 | 93.1 | +0.8 | 22.74 | +21.78 | 35.8 / 15.6 % | 3.1 | 255 |
| target 75 % | 88.8 % | 75.4 | -19.7 | 93.4 | +1.1 | 26.77 | +25.82 | 40.0 / 15.7 % | 2.8 | 192 |
| target 80 % | 90.8 % | 73.3 | -21.7 | 93.8 | +1.4 | 30.45 | +29.49 | 43.8 / 15.6 % | 2.6 | 157 |
| target 85 % | 93.2 % | 69.8 | -25.2 | 94.3 | +2.0 | 37.28 | +36.33 | 50.0 / 15.9 % | 2.4 | 118 |
| target 90 % | 95.6 % | 67.1 | -27.9 | 88.4 | -3.9 | 36.82 | +35.87 | 49.7 / 33.6 % | 1.9 | 77 |
| target 95 % | 97.6 % | 64.4 | -30.6 | 85.4 | -7.0 | 39.11 | +38.15 | 52.0 / 38.6 % | 1.7 | 43 |
| old pack cuts | 95.4 % | 47.5 | -47.5 | 31.4 | -61.0 | 0.28 | -0.68 | 4.0 / 85.0 % | 1.9 | 79 |

### SamJoshua (n = 21,086)

| Point | Wolf relief | F1 | ΔF1 | Recall | ΔRecall | FPR | ΔFPR | L1 alone: attack / benign | ms per text, Wolf on GPU | ms per text, Wolf on CPU |
|---|---|---|---|---|---|---|---|---|---|---|
| Wolf alone | 0.0 % | 85.9 | – | 88.2 | – | 42.11 | – | 0 / 0 % | 3.6 | 604 |
| target 0 % | 0.4 % | 85.9 | -0.0 | 88.2 | +0.0 | 42.22 | +0.11 | 0.6 / 0.0 % | 4.1 | 602 |
| target 5 % | 0.4 % | 85.9 | -0.0 | 88.2 | +0.0 | 42.22 | +0.11 | 0.6 / 0.0 % | 4.1 | 602 |
| target 10 % (**default**) | 0.5 % | 85.9 | -0.0 | 88.2 | -0.0 | 42.22 | +0.11 | 0.6 / 0.5 % | 4.1 | 601 |
| target 15 % | 0.7 % | 85.9 | +0.0 | 88.3 | +0.1 | 42.35 | +0.25 | 0.9 / 0.5 % | 4.1 | 600 |
| target 20 % | 0.9 % | 86.0 | +0.1 | 88.4 | +0.2 | 42.42 | +0.31 | 1.2 / 0.0 % | 4.1 | 599 |
| target 25 % (**hard**) | 1.3 % | 86.0 | +0.1 | 88.5 | +0.3 | 42.50 | +0.39 | 1.5 / 0.1 % | 4.1 | 596 |
| target 30 % | 1.7 % | 86.0 | +0.1 | 88.5 | +0.3 | 42.66 | +0.56 | 1.7 / 0.3 % | 4.1 | 594 |
| target 35 % | 2.0 % | 86.0 | +0.1 | 88.6 | +0.4 | 42.78 | +0.67 | 2.0 / 0.5 % | 4.1 | 593 |
| target 40 % | 2.5 % | 86.0 | +0.1 | 88.7 | +0.5 | 42.97 | +0.87 | 2.6 / 0.5 % | 4.1 | 590 |
| target 45 % | 2.9 % | 86.0 | +0.1 | 88.8 | +0.5 | 43.27 | +1.16 | 3.2 / 0.5 % | 4.0 | 587 |
| target 50 % | 3.9 % | 86.0 | +0.1 | 88.9 | +0.6 | 43.63 | +1.52 | 4.1 / 0.5 % | 4.0 | 581 |
| target 55 % | 5.0 % | 86.0 | +0.1 | 89.1 | +0.9 | 44.14 | +2.03 | 5.6 / 0.5 % | 4.0 | 574 |
| target 60 % | 7.0 % | 86.1 | +0.2 | 89.5 | +1.2 | 44.96 | +2.85 | 7.6 / 0.8 % | 3.9 | 562 |
| target 65 % | 9.0 % | 86.2 | +0.3 | 90.0 | +1.7 | 45.79 | +3.68 | 10.0 / 1.0 % | 3.8 | 550 |
| target 70 % | 13.9 % | 86.6 | +0.7 | 91.2 | +2.9 | 47.38 | +5.27 | 15.8 / 1.0 % | 3.6 | 521 |
| target 75 % | 22.0 % | 87.1 | +1.2 | 92.8 | +4.5 | 49.54 | +7.44 | 23.6 / 1.0 % | 3.3 | 471 |
| target 80 % | 33.0 % | 87.5 | +1.6 | 94.7 | +6.4 | 53.06 | +10.96 | 34.4 / 1.0 % | 2.9 | 405 |
| target 85 % | 42.6 % | 87.2 | +1.3 | 95.9 | +7.7 | 59.04 | +16.93 | 44.4 / 1.0 % | 2.6 | 347 |
| target 90 % | 54.6 % | 84.5 | -1.4 | 88.9 | +0.6 | 52.64 | +10.53 | 43.2 / 11.1 % | 2.2 | 274 |
| target 95 % | 76.5 % | 79.5 | -6.4 | 79.5 | -8.7 | 50.21 | +8.11 | 52.2 / 23.4 % | 1.4 | 143 |
| old pack cuts | 99.7 % | 1.9 | -84.0 | 1.0 | -87.3 | 0.52 | -41.58 | 0.6 / 98.6 % | 0.5 | 2 |

### Appendix-G (n = 18,945)

| Point | Wolf relief | F1 | ΔF1 | Recall | ΔRecall | FPR | ΔFPR | L1 alone: attack / benign | ms per text, Wolf on GPU | ms per text, Wolf on CPU |
|---|---|---|---|---|---|---|---|---|---|---|
| Wolf alone | 0.0 % | 66.4 | – | 68.5 | – | 5.81 | – | 0 / 0 % | 3.1 | 445 |
| target 0 % | 0.7 % | 66.5 | +0.1 | 68.6 | +0.2 | 5.81 | +0.00 | 0.7 / 0.0 % | 3.6 | 443 |
| target 5 % | 0.7 % | 66.5 | +0.1 | 68.6 | +0.2 | 5.81 | +0.00 | 0.7 / 0.0 % | 3.6 | 443 |
| target 10 % (**default**) | 2.3 % | 66.6 | +0.1 | 68.6 | +0.2 | 5.79 | -0.02 | 1.0 / 0.6 % | 3.5 | 435 |
| target 15 % | 6.3 % | 56.9 | -9.5 | 69.2 | +0.7 | 11.37 | +5.57 | 9.1 / 0.5 % | 3.3 | 418 |
| target 20 % | 8.2 % | 52.6 | -13.8 | 69.7 | +1.2 | 14.69 | +8.88 | 13.0 / 0.0 % | 3.2 | 409 |
| target 25 % (**hard**) | 10.8 % | 50.6 | -15.8 | 70.1 | +1.7 | 16.50 | +10.69 | 14.9 / 0.0 % | 3.2 | 398 |
| target 30 % | 12.8 % | 48.8 | -17.7 | 70.5 | +2.0 | 18.27 | +12.46 | 16.8 / 0.2 % | 3.1 | 389 |
| target 35 % | 16.1 % | 47.4 | -19.0 | 70.9 | +2.5 | 19.80 | +13.99 | 18.6 / 0.6 % | 3.0 | 374 |
| target 40 % | 19.8 % | 45.8 | -20.6 | 71.8 | +3.3 | 21.85 | +16.05 | 20.9 / 0.5 % | 2.9 | 358 |
| target 45 % | 23.2 % | 44.1 | -22.3 | 72.5 | +4.0 | 24.03 | +18.23 | 23.3 / 0.6 % | 2.8 | 343 |
| target 50 % | 27.0 % | 42.7 | -23.8 | 73.5 | +5.1 | 26.37 | +20.57 | 26.0 / 0.6 % | 2.7 | 325 |
| target 55 % | 34.4 % | 41.1 | -25.3 | 75.0 | +6.5 | 29.23 | +23.42 | 29.1 / 0.6 % | 2.6 | 292 |
| target 60 % | 43.0 % | 39.6 | -26.8 | 76.2 | +7.8 | 32.20 | +26.40 | 32.4 / 0.8 % | 2.4 | 254 |
| target 65 % | 47.7 % | 38.1 | -28.3 | 77.2 | +8.8 | 35.14 | +29.34 | 35.5 / 0.9 % | 2.3 | 233 |
| target 70 % | 54.5 % | 36.0 | -30.4 | 79.4 | +11.0 | 40.29 | +34.48 | 41.0 / 0.9 % | 2.1 | 203 |
| target 75 % | 62.3 % | 34.1 | -32.3 | 81.9 | +13.5 | 46.00 | +40.19 | 47.0 / 0.9 % | 1.9 | 168 |
| target 80 % | 69.5 % | 32.5 | -34.0 | 84.9 | +16.4 | 52.07 | +46.26 | 53.2 / 0.9 % | 1.7 | 136 |
| target 85 % | 74.4 % | 31.2 | -35.2 | 86.6 | +18.1 | 56.84 | +51.04 | 57.9 / 0.9 % | 1.5 | 114 |
| target 90 % | 83.2 % | 30.5 | -35.9 | 82.9 | +14.4 | 55.53 | +49.72 | 57.4 / 20.3 % | 1.1 | 75 |
| target 95 % | 92.3 % | 28.8 | -37.7 | 81.3 | +12.9 | 59.21 | +53.40 | 61.4 / 27.8 % | 0.7 | 35 |
| old pack cuts | 93.7 % | 37.6 | -28.8 | 24.7 | -43.7 | 1.05 | -4.76 | 1.0 / 90.3 % | 0.7 | 29 |

### Cuts per point (L1 score; "other" = any other language; "off" = no cut)

| Point | en detect > | en clear ≤ | de detect > | de clear ≤ | other detect > | other clear ≤ |
|---|---|---|---|---|---|---|
| target 0 % | 9.85 | -14.18 | 4.21 | -10.82 | off | off |
| target 5 % | 9.85 | -14.18 | 4.21 | -10.82 | off | off |
| target 10 % | 4.27 | -14.18 | 4.21 | -6.54 | off | -4.88 |
| target 15 % | -0.35 | -14.18 | 4.21 | -10.82 | off | -5.12 |
| target 20 % | -0.90 | -14.18 | 4.21 | -10.82 | off | off |
| target 25 % | -1.16 | -14.18 | 4.21 | -10.82 | off | -8.24 |
| target 30 % | -1.35 | -14.18 | 4.21 | -10.82 | off | -6.33 |
| target 35 % | -1.52 | -14.18 | 4.21 | -7.18 | off | -4.88 |
| target 40 % | -1.73 | -14.18 | 4.21 | -10.82 | off | -5.12 |
| target 45 % | -1.89 | -14.18 | 4.21 | -10.82 | off | -4.90 |
| target 50 % | -2.06 | -14.18 | 4.21 | -6.54 | off | -4.90 |
| target 55 % | -2.25 | -14.18 | 4.21 | -10.82 | off | -4.90 |
| target 60 % | -2.43 | -14.18 | 4.21 | -10.82 | off | -3.83 |
| target 65 % | -2.60 | off | 4.21 | -5.66 | off | -3.31 |
| target 70 % | -2.87 | off | 4.21 | -5.62 | off | -3.27 |
| target 75 % | -3.12 | off | 4.21 | -5.39 | off | -3.27 |
| target 80 % | -3.39 | off | 4.21 | -5.72 | off | -3.27 |
| target 85 % | -3.58 | off | 4.21 | -4.80 | -2.90 | -3.27 |
| target 90 % | -3.55 | -4.77 | 4.21 | -4.92 | -2.90 | -3.27 |
| target 95 % | -3.72 | -4.28 | 4.21 | -4.70 | -2.90 | -3.27 |
| old pack cuts | 4.15 | -0.35 | 3.42 | -2.59 | 4.15 | -2.59 |
