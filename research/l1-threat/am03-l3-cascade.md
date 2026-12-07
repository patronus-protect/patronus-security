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

Still open after the second round; the tooling for it is in place, the run is not. The joint search over L1
detect cut, L1 clear cut and L3 threshold per class and language needs Wolf and Tiger Guard scores on every
calibration and measurement row of the mix, including the rows L1 detects itself. On the current `DEV`
(`scoreboard.py mix`, with the AM08 / AM09 census sources) that is 47 346 calibration + 47 595 measurement
rows, 94 361 distinct texts with 41.3 M characters (median 115, p90 1 026, p99 4 633, max 113 963). At the
measured cost (Wolf Defender Edge fp32 about 75 ms and Tiger Guard small about 170 ms on a short text; both
together 2.7 s on 4 KiB and 104 s on 100 KiB on the runner's 5 cores) one pass over all of them is a job of
roughly 10–12 hours, which does not fit a 90-minute round. Bounding the search to a 2 % escalation band per
class and language would still need 27 112 texts / 11.2 M characters (about 3 hours), and would no longer be
"every row".

What this round adds:

* `ark-core/examples/l3_scores.rs`: scores every row with each configured L3 model regardless of L1, one line
  per row (`id`, `wolf`, `tiger_guard`, milliseconds per model), flushed per row so a stopped run keeps what it
  scored.
* `scripts/l1_threat/operating_point.py`:
  * `rows` writes the calibration and measurement rows keyed by text (SHA-256, the `text_digest` key) or by row id;
  * `logit-config` turns a cascade config into one whose L1 model decides every row it scores (empty escalation
    band, no L3), so `threat_cascade` reports the L1 logit of every row;
  * `score` fills the L3 score cache (a directory of `*.jsonl` files keyed by row key), shortest texts first,
    in `--jobs` processes, resuming from whatever is cached;
  * `search` chooses, on the calibration part only, one L3 threshold per model (Wolf for
    `instruction_injection`; Tiger Guard for `toxic_language` and `harmful_content`) and under it the detect and
    clear cuts per class and language with the most true positives at no more than 1 % FPR (ties: fewer false
    positives, then fewer rows reaching L3); it writes the new cascade config and a report with TPR / FPR on
    the measurement part for today's config (from its `threat_cascade` predictions) and the new one, the share
    of rows that reach L3 and the L3 milliseconds per scanned row. Wolf is compared strictly (`> threshold`, its
    published pooling), Tiger Guard with `>=`. Unit tests: `scripts/tests/test_l1_threat_operating_point.py`.
* `tiger_guard.threshold` (optional, default the published 0.5): the search needs an L3 threshold per model,
  and Tiger Guard had none.

A first slice of the cache was filled in this round (shortest texts first; see the PR for the count) under
`.git/am03-l3-scores/` of the runner's clone; the host-side job resumes from it.

### Owner command (host-side job)

From a checkout of this branch, with `DEV` the dev data root and `MIX` a fresh `scoreboard.py mix` root:

```
cargo build --release -p patronus-ark-core --features wolf,download --example l3_scores --example threat_cascade
B=$CARGO_TARGET_DIR/release/examples
python3 scripts/l1_threat/operating_point.py rows --dev $DEV --mix $MIX --out texts.jsonl
python3 scripts/l1_threat/operating_point.py rows --by row --dev $DEV --mix $MIX --out rows.jsonl
cat > l3.json <<'JSON'
{"scanner": {"wolf": {"model": "edge", "precision": "fp32"}, "tiger_guard": {}, "download": "missing",
 "categories": ["injection", "toxic_language", "harmful_content"],
 "cascade": {"modules": {"toxic_language": {}, "harmful_content": {}}},
 "onnx_runtime": {"intra_threads": 1, "inter_threads": 1}}}
JSON
python3 scripts/l1_threat/operating_point.py score --rows texts.jsonl --config l3.json --binary $B/l3_scores \
    --scores L3_CACHE --jobs 5          # the long part; can be stopped and started again
python3 scripts/l1_threat/operating_point.py logit-config --config research/l1-threat/scoreboard/cascade-config.json \
    --out logit.json
$B/threat_cascade logit.json < rows.jsonl > logits.jsonl
$B/threat_cascade research/l1-threat/scoreboard/cascade-config.json < rows.jsonl > today.jsonl
python3 scripts/l1_threat/operating_point.py search --dev $DEV --mix $MIX \
    --config research/l1-threat/scoreboard/cascade-config.json --logits logits.jsonl --scores L3_CACHE \
    --today today.jsonl --published '{"wolf": 0.5, "tiger_guard": 0.5}' \
    --out research/l1-threat/scoreboard/cascade-config.json --report research/l1-threat/am03-operating-point.md
```

The next AM03 round then commits the new `cascade-config.json` and report as the separate operating-point
commit, with the CHANGELOG entry "Detection change (cascade operating point)" and the scoreboard refresh.

One observation from the L1 logits of the current mix (calibration part): the heuristic alone flags 249 of
32 485 English `instruction_injection` negatives (0.77 %), so on this mix a 1 % operating point is reachable
for English injection, unlike on the older mix the accept quotes (1.32 %).
