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

RESULTS_PLACEHOLDER
