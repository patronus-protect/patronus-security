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

LATENCY_PLACEHOLDER

## Detection

IDENTITY_PLACEHOLDER

## Open: the operating point (second part of the accept)

Not done in this round. The joint search over L1 detect cut, L1 clear cut and L3 threshold per class and
language needs Wolf and Tiger Guard scores on every calibration and measurement row of the mix (17 341 +
17 340 rows), including the rows L1 detects itself. At the measured L3 cost (Wolf plus Tiger Guard on a
4 KiB text is about one to two seconds on the runner's 5 cores, long documents far more) that is a host-side
job of several hours, which does not fit a 90-minute round together with the engine change. Needed next:

1. a host-side job that runs Wolf (fp32, default threshold) and Tiger Guard on every calibration and
   measurement row of the mix and caches the scores by row key (SHA-256 text key);
2. `scoreboard.py` gets the joint search on the calibration part only (per class and language, at most 1 %
   FPR, highest TPR), reporting TPR / FPR on the measurement part for today's config and the new one, the
   share of rows reaching L3 and the L3 cost per scanned row;
3. the new cuts go into the shipped cascade defaults and `scoreboard/cascade-config.json`, with the
   CHANGELOG entry "Detection change (cascade operating point)".
