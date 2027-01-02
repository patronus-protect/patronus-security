# Ark Core and Ark: product structure

The target architecture of the whole product, agreed with the owner (2026-12-11, extended 2026-12-13). Code must follow it. Where today's code still differs, the difference is a gap to close (section 8), not a second valid design.

Contents:
1. Product areas
2. Layers
3. Ark's new path in detail (NTDB engine)
4. Deployment
5. Models and their path
6. Gates and L3 policies
7. Rules agreed with the owner
8. Today vs target (gaps)
9. L1 routing by text kind (target, 0.2.1)

## 1. Product areas

![Product areas: Ark Core holds the detection logic, Ark adds components and serving](img/product-areas.svg)

- **Ark Core (MIT)** holds all detection logic, once:
  - L1 rules and L1 models;
  - the cascade with its gates and the decision;
  - the arbiter and the report;
  - the L3 models Wolf Defender and Tiger Guard.
- **Ark (AGPL) is the same Core plus components and serving:**
  - L2;
  - the NTDB engine;
  - the old NTDB path;
  - the L3 models only Ark runs;
  - L3 execution policies;
  - L3 backends;
  - the queue/async stream, ark-api and the coordinator.
- **One Core.** Ark calls Core's L1 → L3 logic and builds nothing twice. Ark only plugs components into it: L2, the NTDB engine, the old NTDB path, and how L3 models run.

## 2. Layers

![Ark Core runs L1 then L3; Ark's new path adds L2 as NTDB exit 0 and runs Wolf with exits 4/10/16 as L3; the old path keeps the old NTDB](img/layers.svg)

- Three layers, always in this order: **L1 → L2 → L3**. Each layer can run alone; any subset of the three is allowed. The last layer that ran decides.
- **L1** = rules + L1 models. L1 **can** promote, but does not have to: if only L1 runs, or its cuts say so, L1 decides alone.
- **Ark Core: L1 → L3.**
  - L1 reads 512-token chunks of Wolf's tokens, with an overlap of 64.
  - If any chunk is an attack, the text is an attack. If all chunks are benign, the text is benign.
  - Otherwise the unsure chunks are merged with 128 tokens of context and go to Wolf. Wolf reads them in 2048-token windows with an overlap of 64, smoothmax, as its model card says. The L3 threshold is configurable.
  - Promotion runs for every text; there is no minimum length.
- **Thresholds.** The L3 threshold never moves the L1 cuts, and the L1 cuts never move the L3 threshold. Turning L3 on selects the L1 cut set measured for it (`cuts: wolf`). That cut set applies to every Wolf model (Edge, Small, Base).
- **Ark, new path** (injection with a layered-exit package): the same L1, then the NTDB engine.
  - The engine's exit 0 is L2. It runs on the CPU and reads the raw token embeddings.
  - Exits 4/10/16 and the rest of Wolf are L3.
- **Ark, old path** (all other NTDB packages, Lion Warden): the same L1, then the old L2 NTDB (joint-v3 / Union), then that model's L3.

## 3. Ark's new path in detail (NTDB engine)

![NTDB engine: the whole text in Wolf windows; exit 0 on the CPU, exits 4/10/16 and Wolf 17–22 after; each chunk exits where its promoter says; smoothmax over chunks](img/ntdb-engine.svg)

- **The NTDB engine is part of L3.** If Wolf runs on Triton, the engine runs there too. Only exit 0 runs on the CPU worker, which saves a hop.
- **Exit 0 reads the whole text:** every Wolf window of it (2048 tokens, overlap 64), not only the chunks L1 is unsure of. L3 takes the windows exit 0 did not settle.
- **Exit 0 reads the raw token embeddings:** the table rows that `input_ids` look up, before the embedding LayerNorm, cast to fp32.
- **Heads and promoter:** each NTDB head is a plain MLP. After each exit, a promoter decides per chunk whether that chunk exits or goes deeper.
- **Chunk result:** a chunk's result is the result at the layer where it exits.
- **Document result:** smoothmax over all chunk results.
- **Old views removed:** the Union, L2-only and L3-only views do not exist on this path.
- **Old path:** it is deprecated for injection only, not removed. Other pipelines still use it.
- **Runtime details:** speculation per window, threads, backends, measured savings and how to measure them fairly are in [adaptive-inference.md](adaptive-inference.md).

## 4. Deployment

![Client to coordinator to several ark-api setups running L1, L2 and the L3 worker thread; Wolf with NTDB exits 4/10/16 and Lion Warden on a Triton GPU; mGLiNERx in the L3 worker thread](img/deployment.svg)

- **ark-api and the coordinator only distribute; they never decide.** The coordinator splits large texts over ark-api workers. Each worker runs the queue/async stream for throughput.
- **L1 and L2 run on CPUs.** NTDB exit 0 stays on the CPU. Only chunks that go on are sent to Triton, where Wolf and NTDB exits 4/10/16 run. Triton can also serve Lion Warden (`PATRONUS_UNIFIED_TRITON_URL`) and mGLiNERx's graphs (`PATRONUS_MGLINERX_TRITON_URL`).
- **L3 worker thread:** it runs Tiger Guard and the other old-path L3 models, and Wolf with the engine, Lion Warden and mGLiNERx (dynamic PII) when they are not on Triton.
- **The coordinator sends work to whole ark-api setups** (gateway plus its workers), not to single workers.

## 5. Models and their path

| Category | L1 (Core, all) | L2 | L3 | Path |
|---|---|---|---|---|
| Injection | rules + L1 model `instruction_injection` | NTDB exit 0 (layered package) | Wolf Small/Base/Edge + exits 4/10/16 | **new**. No layered package is published yet; until then injection runs the old path (`injection_current` v4 → Wolf). |
| Injection (`multi`) | as above | `injection_lion` (old NTDB) | Lion Warden, head `injection` | old |
| Sensitive documents | rules (DLP) | `sensitive_document_current` | orca-sonar (`multi`: Lion) | old |
| Routing | – | `routing_current` | panther-edge (`multi`: Lion) | old |
| Unsafe action / threat | rules + L1 model `unsafe_action` | `threat_current` | threat classifier (`multi`: Lion) | old |
| Toxic / harmful | rules + L1 models `toxic_language`, `harmful_content` | – | Tiger Guard | Core L1 → L3 |
| Jailbreak, prompt extraction, tool poisoning, config tampering, memory poisoning, exfiltration, resource exhaustion | rules + one L1 model each | – | – | L1 only |
| PII, DLP, secrets | rules | – | mGLiNERx (dynamic PII), L3 worker thread or Triton | L1 + mGLiNERx |
| Shell | Cat (TF-IDF model + Cedar policies) | – | – | L1 only |
| Tool calls | Husky (TF-IDF model + Cedar policies) | – | – | L1 only |

The default L3 strategy is `dedicated`, one model per category. `multi` runs Lion Warden for several categories in one pass. mGLiNERx runs separately in both strategies.

## 6. Gates and L3 policies

### 6.1 Flow for one category and one request

![Fixed switches first; then each layer says attack, benign or unsure; a conditional gate sits before L2 and before L3](img/gate-flow.svg)

**Fixed switches**, set once per request:

| Switch | Controls |
|---|---|
| categories (API key, request) | which categories run |
| `max_level` | the deepest layer that may run: one meaning everywhere |
| `l1` / `l2` / `l3` | turn one layer off. `l3` is the one L3 switch. |
| `l3_categories` | the ceiling per API key for categories that may run L3 |
| `models.<id>` | turn one producer or model off |
| `rules.<id>` (incl. `cat.*`, `tool.*`) | turn one rule or Cat/Husky policy off |
| `<category>_mode` | score floor for L1 acceptance |
| `ntdb_operating_point` | the NTDB operating point. It is one name with one meaning. |
| `wolf.threshold` | Wolf's attack threshold |

A request's `gates` replace the API key's gates completely. This is intended.

### 6.2 What L1 / L2 say → what happens at L3

| L1 says | L2 on? | L2 says | L3 on and gate yes? | Result |
|---|---|---|---|---|
| attack | any | does not run | does not run | attack (L1) |
| benign | any | does not run | does not run | benign (L1) |
| unsure | yes | attack / benign | does not run | L2's result |
| unsure | yes | go on | yes | L3 decides |
| unsure | yes | go on | no | L2 decides at its own threshold |
| unsure | no | – | yes | L3 decides (unsure parts only) |
| unsure | no | – | no | L1 decides at its cuts for "L1 only" |
| L1 off | … | … | … | the first layer that is on starts |

### 6.3 Gates that fire on a class above a threshold

![A result of model A with a class above a threshold allows, stops or changes the L2/L3 work of model B](img/class-gates.svg)

- A conditional gate (`conditional[{level, pipeline, when, l3_policy?}]`) tests:
  - request metadata;
  - the results of models that already ran: `result {pipeline, classes, min_confidence}`;
  - combined with `all`, `any` and `not`.
- It can do three things:
  - **allow** the L2/L3 work of another model;
  - **stop** it;
  - **change** that model's L3 policy.
- Example: run mGLiNERx only if injection said "attack" at ≥ 0.8.
- Two former mechanisms that did the same job are conditional gates now (E8):
  - Ark's request-wide early exit (L3 says injection or unsafe-action "attack" at ≥ 0.93, and the request's other L3 work is cancelled) is Ark's default `cancel_l3` gates, same values; they leave mGLiNERx to its own gate.
  - The old `dynamic_pii.execution_gate` is a conditional gate on `dynamic_pii`.

### 6.4 L3 policies (Ark)

`l3_policy` is how Ark runs L3 work. Core defines the fields (`L3SchedulerPolicy` in `ark-core/src/cascade/gates.rs`), and Ark's L3 worker executes them. These policies only decide how and when L3 runs, never what the result is.

| Field | Controls |
|---|---|
| `priority` | order of categories/models in the L3 queue |
| `ttl_ms` | how long an unstarted L3 job may wait before it degrades: the last layer that ran decides with its own cuts and the result is marked `degraded` (E13). Order: key model → key category → model default (E11) |
| `estimated_cost_ms`, `fairness_quantum_ms`, `max_wait_ms` | fair scheduling between requests; the oldest job bypasses priority after `max_wait_ms` |
| `early_exit` (`disabled`, `class_stable`) | stop a model's remaining chunks once its class is stable |
| `progress` (`disabled`, `progress`, `provisional`) | progress or provisional events before the final result |
| `clustering`, `representatives_per_cluster`, `verify_representatives_per_cluster`, `min_cluster_similarity`, `max_cluster_size` | run representative chunks of similar clusters instead of every chunk |
| `pipelines.<category or model>` | overrides per model: clustering, `aggregation` (e.g. threshold), `early_exit` (`disabled`, `head_stable`; the former `request_wide_positive` is the `cancel_l3` gate, E8). The Wolf threshold moves out of `aggregation` to `wolf.threshold` (E1) |

A conditional gate at level `l3` can replace these fields for one model and one request (section 6.3).

## 7. Agreed rules

| # | Rule |
|---|---|
| S1 | One Core. Ark calls Core's L1 → L3 logic and builds nothing twice. Ark only plugs components into it: L2, the NTDB engine, the old NTDB path, and how L3 models run. |
| S2 | The NTDB engine is part of L3. If Wolf runs on Triton, the engine runs there too. Only exit 0, which is today's L2, runs on the CPU. |
| S3 | The queue/async stream, ark-api and the coordinator do not change. They distribute; they never decide. |
| S4 | These rules apply to all models. Old models keep the old L2 NTDB path. mGLiNERx stays in the L3 worker thread. |
| S5 | Every layer can run alone; any subset of L1, L2 and L3 is allowed. |
| G4 | A request's gates replace the API key's gates. This is intended. |
| G5 | `l3` is the one L3 switch. `l3_categories` stays as the ceiling per API key. `l3_policy.enabled` goes. |
| G10 | `ntdb_operating_point` is one name with one meaning. |
| E1 | Wolf runs as its model card says, in Core and Ark: 2048-token windows, overlap 64, the card's threshold. Window and overlap stay configurable (`wolf.execution`); Ark's fixed 256 / 0 / 0.93 profile goes. Triton gets a TensorRT plan built for the card's windows. |
| E2 | Core splits its cascade decision into steps (start, after L2, after L3). Core loops over them; Ark's queue stops before L3, sends the job to the L3 worker as today, and calls the next step with the result. The queue itself does not change. |
| E3 | The L3 job carries Core's escalation signal (spans plus the chunk results). With the NTDB engine, exit 0 answers every chunk; L3 runs only the chunks that go deeper and pools all chunks with Core's smoothmax, as measured. |
| E4 | L2 alone with a layered package is allowed: the exit-0 heads decide every chunk, the document uses the package threshold. Not measured; documented as such. |
| E5 | On Triton the NTDB engine runs in one call per batch (segments, heads, promoters in the engine's order). A parity test against the Rust engine keeps both equal. |
| E6 | `max_level` is the deepest layer that may run. Request, key and config give the minimum; a request can only lower it. |
| E7 | Conditional gates are evaluated once, in Core, always (also without a cascade), with request metadata. |
| E8 | Class/threshold stops are conditional gates. The request-wide early exit becomes the default gate with action `cancel_l3` (today's values); the dynamic PII execution gate becomes a conditional gate on `dynamic_pii`. `early_exit` inside one model stays a model setting. |
| E9 | The `l1` and `models` gates apply to Cat and Husky in Core too. |
| E10 | Tiger Guard runs in Ark as a Core L3 executor in the L3 worker thread. |
| E11 | One timeout order everywhere: key model, then key category, then the model default. `pipelines` overrides follow it. |
| E12 | `ntdb_operating_point` picks the package point for the promoter plan and the document threshold together. `ntdb_decision_threshold_point` goes; the API no longer pins a point. |
| E13 | When L3 does not answer, the last layer that ran decides with its own cuts, as in Core. The result keeps the `degraded` marker; `l3_policy.degraded_factor` goes. |

## 8. Today vs target (gaps)

![Ark today: the API, queue and L3 worker stay; the own L1 loop, the own Wolf decision and the own result building are replaced by Core](img/ark-today.svg)

Ark never builds Core's `Scanner`, but each module's way from L1 to L3 is Core's: Ark runs `run_cascade_l1` and the steps `after_l2` / `after_l3`, and its Wolf and Tiger Guard jobs run Core's L3 executor. The gaps:

| Gap | Core | Ark today | Target |
|---|---|---|---|
| Decision and report | `Scanner::scan`, `ScanReport` | `final_results`, `scan_report` | Core only |
| L2/L3 thresholds and union | arbiter (`arbitrate_l3_l2`) | threshold table + own `arbitrate_joint_v3` | Core arbiter. Ark supplies the table, and the old path stays a component. |
| Conditional gates | always, with metadata; one result set (L1, L2, earlier L3) for every gate | its own evaluation: always, with metadata | Ark uses Core's evaluation (E7) |
| L3 off | `l3` | `l3`, `l3_policy.enabled`, `l3_categories` (gateway, and per API key as the ceiling) | `l3` and the `l3_categories` ceiling per API key; `l3_policy.enabled` goes (G5) |
| TTL order | – | model before category for TTL, but category before model for pipelines | key model → key category → model default (E11) |

Every PR that closes a gap removes its row. The work plan is kept outside this page.

## 9. L1 routing by text kind (target, 0.2.1)

Agreed with the owner on 2026-12-23. Not built yet; this section describes the target.

![L1 rules run as today; Orca Sonar Commander runs as the first L1 model, L1 gates pick a profile per text kind, then the L1 models run with that profile's module and cuts; L2 and L3 follow; mGLiNERx is the PII L3 model](img/l1-routing.svg)

- **Orca Sonar Commander runs in Ark Core as the first L1 model**, before the other L1 models. It does not run before the rules (DLP, PII, secrets, heuristics), and it does not change them.
  - It labels every text: `surface` (code, terminal, html, other), `form` (document type), `topics`, `format` (layout) and `contains_document`.
  - It is an n-gram model with linear heads and small tree ensembles, without a transformer. It reads at most the first 7,000 characters.
  - `routing` switches it on and off. The default is off in 0.2.1 until the profiles are measured.
- **Profiles per text kind.** L1 gates read Orca's result and pick a profile per category: which L1 module and which cuts the L1 models use, and which models run.
  - Core ships measured default profiles, first for injection and threat, later for PII.
  - Every default can be overridden by the user, in the same layers as the gates: config, then the API key as a ceiling, then the request. A request may turn routing off or give the text kind itself; then Orca does not run.
  - Which Orca outputs key the profiles is measured first.
  - Today conditional gates may only target L2 or L3, and their actions are `allow` and `cancel_l3`. Routing adds L1 as a gate level and an action that picks a profile.
- **L1 modules.** The built-in L1 models share one feature pass, and each model is one table of weights over the same hashed features. A module is a second table for one text kind (for example terminal output for injection), with its own cuts. Switching costs a pointer, not a second pass over the text, and a module costs at most the size of one model table. Modules work for any built-in L1 model: in front of L3 they read its chunks, and without L3 a module with its own window reads the text in windows at its own cuts.
- **Sensitive documents** take their class from Orca's `topics`. The old Orca transformer (`orca-sonar-document-classifier`) and its NTDB package `sensitive_document_current` are deprecated and are removed in 0.3.0.
- **PII L3.** mGLiNERx (16 layers) replaces GLiNER as the official L3 model of the PII line. It uses the same mmBERT tokenizer as Wolf and Tiger Guard, with its own per-word encoding (each text once per job). Experts and labels are set by the user, globally or per request; there is no default expert set (without experts only the shared span head runs), and only the experts switched on are loaded. Each requested label goes to the running expert that has a BIO tag of its name, or to the expert and tag that `assignments` names. `conditional_labels` stays and reads Orca's `topics`; `conditional_experts` works the same way for experts. An expert is a `models` gate (`mglinerx:<id>`), so an API key that switches one off keeps it off. The old GLiNER path is removed.
- **Bar for every step:** RAM and latency must not get noticeably worse, and quality must not drop. With routing off, everything runs as before.
