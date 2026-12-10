# AM16: Ark runs the built-in threat L1 models

Owner task AM16 (2026-12-09): Ark (library, HTTP API, Python) accepts `cascade.modules.<category>.l1_model`
`{"builtin": …}` like Ark Core, off by default. Owner 2026-12-10 replaced the release rule of the task (a class only
when its model holds ≤ 1 % report-set FPR in every language, the others refused): **every built-in model is released
for Ark**, opt-in and configurable like in Core, and the docs state each model's false-positive rate so users know
what they turn on.

## What changed

- The model already ran in Ark through Core's gates since S13 (the cascade is part of `ScanGateMatrix`); no new API,
  no default change, no per-class refusal. Ark's results and `module_decision` are Core's, `decided_by: "l1_model"`
  included.
- `rust/tests/synchronous_core.rs` `ark_runs_every_builtin_l1_model_like_core` checks all eleven models on their
  model-view goldens; a Python test runs two of them through `SecurityGateway`.
- `docs/concepts/categories.md`: the L1 column names the built-in model of each attack class, a table gives each
  model's report-set FPR per language (below); the four mismatches of `l1-model-coverage.md` ("`docs/concepts/categories.md`
  checked against the code") are fixed, and the `pii_mode` "model scores" wording in `docs/reference/configuration.md`.
  The configuration reference no longer says that `l1_model` is unsupported in Ark.

## False positives per class (report-set FPR on the L1 path at the per-language 1 % cut)

| class | DE report FPR % | EN report FPR % | measured in |
|---|---:|---:|---|
| instruction_injection | 0.71 | 3.25 | `scoreboard/am17-am19-retrain.md` (AM17) |
| jailbreak | 0.41 | 0.27 | `scoreboard/am20-higher-cut.md` (AM20, generation-29 mix) |
| prompt_extraction | 0.95 | 2.31 | `scoreboard/am17-am19-retrain.md` (#625) |
| tool_poisoning | – | – | `l1-model-coverage.md`: no report-set rows, no measurement |
| agent_config_tampering | 0.00 | 0.00 | `l1-model-coverage.md` (`builtin-models.md`; model unchanged by AM17–AM21) |
| memory_poisoning | 0.07 | 1.46 | `l1-model-coverage.md` (model unchanged) |
| exfiltration | 0.44 | 0.21 | `scoreboard/am17-am19-retrain.md` (#610) |
| unsafe_action | 0.09 | 1.63 | `l1-model-coverage.md` (model unchanged) |
| resource_exhaustion | 0.61 | 0.74 | `l1-model-coverage.md` (`builtin-models.md`; model unchanged by AM17–AM21) |
| harmful_content | 1.62 | 2.45 | `scoreboard/am17-am19-retrain.md` (AM19) |
| toxic_language | 3.75 | 3.86 | `scoreboard/am21-toxic-language.md` (AM21) |

The models unchanged by AM17–AM21 were measured on the older mix of `builtin-models.md`; the supervisor's scoreboard
refresh re-measures them on the generation-29 mix.

## Same numbers as the Core scoreboard

Ark's L1 is Core's scanner (same `ScanGateMatrix`, same `Cascade`, same loaded model), so the Ark path gives the
scoreboard's rules-only and L1-path TPR at 0.1 % and 1 % FPR exactly when it gives the same results and decisions
(with their scores) on every row. Checked two ways:

- `rust/tests/synchronous_core.rs` `ark_runs_every_builtin_l1_model_like_core`: every built-in model on its
  German and English model-view goldens (positives and hard negatives): identical native results and module decisions.
- A one-off release run over the DEV rows (report sets, translated, generated, real, train_dev) with the calibrated
  cascade of `scoreboard/cascade-config.json` for four modules (the first release list of round 1), Core `Scanner` vs Ark `SecurityGateway`,
  every result and decision compared without timings (results below).

Result (2026-12-10, `main` at `fdb280c3` plus this branch): **240,594 rows, 0 differing** (DE 67,667, EN 172,927).
Rows per class, positives / other rows, all compared:

| class | lang | positives | other rows |
|---|---|---:|---:|
| jailbreak | de | 492 | 67,175 |
| jailbreak | en | 14,766 | 158,161 |
| agent_config_tampering | de | 525 | 67,142 |
| agent_config_tampering | en | 596 | 172,331 |
| exfiltration | de | 551 | 67,116 |
| exfiltration | en | 1,933 | 170,994 |
| resource_exhaustion | de | 522 | 67,145 |
| resource_exhaustion | en | 1,834 | 171,093 |

The mix's measurement part and the report sets are subsets of these rows (plus the frozen generated extra sets, which
run through the same code), and every score the scoreboard cuts (heuristic and model, in `module_decision.layers`) is
equal, so the rules-only and L1-path TPR at 0.1 % and 1 % FPR per class and language on the Ark path are the Core
scoreboard's numbers (`cascade.md`, `builtin-models.md` after the supervisor's refresh). The run is a throwaway
example (Core `Scanner` and Ark `SecurityGateway` built from the same `cascade` of `cascade-config.json`, both
`scan`ned per row, outputs compared as JSON without `duration_ms`); it took about 20 minutes on one thread.

## Latency on the Ark path

`SecurityGateway::scan_all`, four categories with their models (jailbreak, agent_config_tampering, exfiltration,
resource_exhaustion), `max_level` L1, release build on the runner host (one
thread); the text is an attack sentence, alone or at the end of German/English prose. 1,000 samples (short, 4 KiB),
200 samples (100 KiB); ms.

| config | input | p50 | p95 |
|---|---|---:|---:|
| no cascade | short | 0.747 | 1.049 |
| no cascade | 4 KiB | 0.989 | 1.298 |
| no cascade | 100 KiB | 6.747 | 8.284 |
| cascade, rules only | short | 0.723 | 0.989 |
| cascade, rules only | 4 KiB | 1.035 | 1.340 |
| cascade, rules only | 100 KiB | 6.576 | 8.031 |
| cascade + 4 built-in models | short | 0.818 | 0.982 |
| cascade + 4 built-in models | 4 KiB | 1.859 | 2.483 |
| cascade + 4 built-in models | 100 KiB | 22.216 | 32.944 |

Without a configured model nothing changes. With the models, a long text costs one feature-hash pass plus the long-text
windows (`cascade.long_text`) per model; that cost is opt-in and the same as in Ark Core.
