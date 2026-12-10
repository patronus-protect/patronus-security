# AM16: Ark runs the released built-in threat L1 models

Owner task AM16 (2026-12-09): Ark (library, HTTP API, Python) accepts `cascade.modules.<category>.l1_model`
`{"builtin": …}` like Ark Core, off by default, for the classes whose model holds ≤ 1 % FPR on the report sets in
every language at its per-language cut after AM17–AM21; the others are refused with an error naming the class.

## What changed

- `patronus_ark::ARK_BUILTIN_L1_MODELS` (`rust/src/config.rs`) lists the released models;
  `patronus_ark::check_builtin_l1_models` refuses any other built-in model with
  `cascade.modules.<module>.l1_model: Ark does not run the built-in <name> model (…); Ark runs the built-in models …`.
  It runs in `GatewayConfig::validate` (library, Python `SecurityGateway`, the HTTP API's `pipeline`), on the HTTP API's
  per-key `gates` at startup and in `SecurityGateway::enqueue` on a request's gates (HTTP request `gates`, Python
  `execution_gates_json`). A model from a pinned `bundle_dir` is not affected.
- The model itself already ran in Ark through Core's gates since S13 (the cascade is part of `ScanGateMatrix`); no new
  API, no default change. Ark's results and `module_decision` are Core's, `decided_by: "l1_model"` included.
- `docs/concepts/categories.md`: the L1 column names the built-in model of each attack class and where it runs (Ark
  and Ark Core, or Ark Core only); the four mismatches of `l1-model-coverage.md` ("`docs/concepts/categories.md`
  checked against the code") are fixed, and the `pii_mode` "model scores" wording in `docs/reference/configuration.md`.
  The configuration reference no longer says that `l1_model` is unsupported in Ark.

## Release per class (report-set FPR on the L1 path at the per-language 1 % cut)

| class | DE report FPR % | EN report FPR % | measured in | released for Ark |
|---|---:|---:|---|---|
| instruction_injection | 0.71 | 3.25 | `scoreboard/am17-am19-retrain.md` (AM17) | no (EN) |
| jailbreak | 0.41 | 0.27 | `scoreboard/am20-higher-cut.md` (AM20, generation-29 mix) | **yes** |
| prompt_extraction | 0.95 | 2.31 | `scoreboard/am17-am19-retrain.md` (#625) | no (EN) |
| tool_poisoning | – | – | `l1-model-coverage.md`: no report-set rows, no measurement | no (not shown) |
| agent_config_tampering | 0.00 | 0.00 | `l1-model-coverage.md` (`builtin-models.md`; model unchanged by AM17–AM21) | **yes** |
| memory_poisoning | 0.07 | 1.46 | `l1-model-coverage.md` (model unchanged) | no (EN) |
| exfiltration | 0.44 | 0.21 | `scoreboard/am17-am19-retrain.md` (#610) | **yes** |
| unsafe_action | 0.09 | 1.63 | `l1-model-coverage.md` (model unchanged) | no (EN) |
| resource_exhaustion | 0.61 | 0.74 | `l1-model-coverage.md` (`builtin-models.md`; model unchanged by AM17–AM21) | **yes** |
| harmful_content | 1.62 | 2.45 | `scoreboard/am17-am19-retrain.md` (AM19) | no (DE, EN) |
| toxic_language | 3.75 | 3.86 | `scoreboard/am21-toxic-language.md` (AM21) | no (DE, EN) |

agent_config_tampering and resource_exhaustion were measured on the older mix of `builtin-models.md`; their models did
not change in AM17–AM21. The supervisor's scoreboard refresh after the merge (owner 2026-12-10) re-measures them on the
generation-29 mix; a class that then exceeds 1 % in a language leaves `ARK_BUILTIN_L1_MODELS`.

## Same numbers as the Core scoreboard

Ark's L1 is Core's scanner (same `ScanGateMatrix`, same `Cascade`, same loaded model), so the Ark path gives the
scoreboard's rules-only and L1-path TPR at 0.1 % and 1 % FPR exactly when it gives the same results and decisions
(with their scores) on every row. Checked two ways:

- `rust/tests/synchronous_core.rs` `ark_runs_the_released_builtin_l1_models_like_core`: every released model on its
  German and English model-view goldens (positives and hard negatives): identical native results and module decisions.
- A one-off release run over the DEV rows (report sets, translated, generated, real, train_dev) with the calibrated
  cascade of `scoreboard/cascade-config.json` for the four released modules, Core `Scanner` vs Ark `SecurityGateway`,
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

`SecurityGateway::scan_all`, the four released categories, `max_level` L1, release build on the runner host (one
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

Without a configured model nothing changes (the check is one pass over the configured cascade modules at config time
and on a request with its own gates). With the models, a long text costs one feature-hash pass plus the long-text
windows (`cascade.long_text`) per model; that cost is opt-in and the same as in Ark Core.
