# AM03: L1 → L3 for every category without an L2, one L3 pass per model (2026-12-06)

## What changed

* `ark-core/src/l3.rs`: one `ModelL3` per L3 model of a scan, each declaring the categories it answers
  (Wolf: `injection`; Tiger Guard small: `toxic_language`, `harmful_content`). `Scanner::run_cascade` routes
  every escalated module to the model that declares it (`l3::model_for`) and passes it to `Cascade::decide`,
  which goes from the L1 escalation straight to L3 when the module has no L2. No category is special-cased
  any more: a model that declares a category answers it the same way (tested with a model that declares
  `jailbreak`).
* Each model runs at most once per scan: the first escalated category of a model runs its pass, every other
  category of the same model reuses the result (with 0 ms of its own, so layer durations add up to the
  model's time). The per-model token ids are therefore computed once per request; Wolf and Tiger Guard use
  the same mmBERT tokenizer (AM01 store), but each model still tokenizes for itself (see "Open").
* A category its L1 decides (Detected or Clear) never reaches L3 (`Cascade::decide` returns on the L1
  decision; tested: Wolf does not run when L1 detects injection, Tiger Guard runs once for the one content
  category that escalates).
* The Wolf-only `WolfLayer` and the Tiger-only `TigerGuardLayer` are gone; `wolf::layer_output` and
  `tiger_guard::layer_output` only describe how a result reads as the layer's answer. Report fields
  (`ScanReport::wolf`, layer types, classes, thresholds) are unchanged, and so are the one-result-per-category
  merge and the early exit inside `Cascade::decide` (the existing cascade and scanner tests pass unchanged).

## Latency

End-to-end `scan` wall clock of `threat_cascade` (release, `--features wolf`, `x86_64`, 5 cores, Haswell,
default ONNX threads), before (`ddd11233`, AM02) and after this change, on the same rows. The config is
`scoreboard/cascade-config.json` with Wolf Defender Edge fp32 and Tiger Guard small (INT8 x86), and the L1
cuts of `injection`, `toxic_language` and `harmful_content` opened so that every request reaches L3 for all
three: the worst case of a request, Wolf plus one Tiger Guard pass. Texts are ordinary EN / DE
documentation prose; 21 scans per short and 4 KiB text and 3 per 100 KiB text, the first of each dropped
(p95 of 2 is their maximum). Runs one after the other on an otherwise idle machine.

| text | lang | n | before p50 | before p95 | after p50 | after p95 |
|---|---|---|---|---|---|---|
| short | EN | 20 | 141 ms | 144 ms | 152 ms | 185 ms |
| short | DE | 20 | 167 ms | 188 ms | 162 ms | 180 ms |
| 4k | EN | 20 | 2.68 s | 2.75 s | 2.63 s | 2.72 s |
| 4k | DE | 20 | 2.94 s | 3.09 s | 2.97 s | 3.06 s |
| 100k | EN | 2 | 104.48 s | 104.79 s | 104.02 s | 104.33 s |
| 100k | DE | 2 | 113.55 s | 113.79 s | 112.97 s | 113.26 s |

No measurable change, as expected: before this change Tiger Guard already ran once for both content
categories (AM02), and Wolf once for injection; the change makes that the general rule instead of a
Tiger-specific layer, and adds no work on the path. Nearly all of the time is the two L3 models (L1: 0.6 ms
short, 1.2 ms 4 KiB, 14 ms 100 KiB); the 100 KiB request costs about 105 s (EN) / 113 s (DE), dominated by
the 2048-position windows of two transformers. The 90 latency scans give identical predictions before and
after (scores, flags, cascade decisions, Wolf and Tiger Guard probabilities).

Reproduce: `prep-config` = the config above with `"download": "missing"` and the three categories, run
`warmup::prepare_assets` once; then `threat_cascade CONFIG < rows.jsonl` with each binary.

## Detection

All 17 340 rows of the measurement part of the threat mix, scanned with the shipped
`scoreboard/cascade-config.json` (Wolf Defender Edge fp32 at its default threshold) plus `tiger_guard`,
by the binary before and after this change: 0 of 17 340 predictions differ (scores, flags, every class's
cascade decision and deciding stage, Wolf and Tiger Guard probabilities; only the timing field is ignored).
896 rows reach an L3 model (398 Wolf, 512 Tiger Guard); the L3 time averages 8.8 ms per scanned row.

## Open: the operating point (second part of the accept)

Not done in this round. The joint search over L1 detect cut, L1 clear cut and L3 threshold per class and
language needs Wolf and Tiger Guard scores on every calibration and measurement row of the mix (17 341 +
17 340 rows), including the rows L1 detects itself. At the measured L3 cost (Wolf plus Tiger Guard on a
4 KiB text is about 3 s on the runner's 5 cores, a 100 KiB text over 100 s) that is a host-side
job of several hours, which does not fit a 90-minute round together with the engine change. Needed next:

1. a host-side job that runs Wolf (fp32, default threshold) and Tiger Guard on every calibration and
   measurement row of the mix and caches the scores by row key (SHA-256 text key);
2. `scoreboard.py` gets the joint search on the calibration part only (per class and language, at most 1 %
   FPR, highest TPR), reporting TPR / FPR on the measurement part for today's config and the new one, the
   share of rows reaching L3 and the L3 cost per scanned row;
3. the new cuts go into the shipped cascade defaults and `scoreboard/cascade-config.json`, with the
   CHANGELOG entry "Detection change (cascade operating point)".
