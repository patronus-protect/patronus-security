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

![NTDB engine: L1 hands the rest to chunks; exit 0 on the CPU, exits 4/10/16 and Wolf 17–22 after; each chunk exits where its promoter says; smoothmax over chunks](img/ntdb-engine.svg)

- **The NTDB engine is part of L3.** If Wolf runs on Triton, the engine runs there too. Only exit 0 runs on the CPU worker, which saves a hop.
- **Exit 0 reads the raw token embeddings:** the table rows that `input_ids` look up, before the embedding LayerNorm, cast to fp32.
- **Heads and promoter:** each NTDB head is a plain MLP. After each exit, a promoter decides per chunk whether that chunk exits or goes deeper.
- **Chunk result:** a chunk's result is the result at the layer where it exits.
- **Document result:** smoothmax over all chunk results.
- **Old views removed:** the Union, L2-only and L3-only views do not exist on this path.
- **Old path:** it is deprecated for injection only, not removed. Other pipelines still use it.

## 4. Deployment

![Client to coordinator to several CPU workers running L1, L2 and the L3 worker thread; Wolf with NTDB exits 4/10/16 on a Triton GPU](img/deployment.svg)

- **ark-api and the coordinator only distribute; they never decide.** The coordinator splits large texts over ark-api workers. Each worker runs the queue/async stream for throughput.
- **L1 and L2 run on CPUs.** NTDB exit 0 stays on the CPU. Only chunks that go on are sent to Triton, where Wolf and NTDB exits 4/10/16 run.
- **L3 worker thread:** it runs GLiNER, the old-path L3 models, and Wolf with the engine when there is no Triton.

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
| PII, DLP, secrets | rules | – | GLiNER (dynamic PII), L3 worker thread or Triton | L1 + GLiNER |
| Shell | Cat (TF-IDF model + Cedar policies) | – | – | L1 only |
| Tool calls | Husky (TF-IDF model + Cedar policies) | – | – | L1 only |

The default L3 strategy is `dedicated`, one model per category. `multi` runs Lion Warden for several categories in one pass. GLiNER runs separately in both strategies.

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
- Example: run GLiNER only if injection said "attack" at ≥ 0.8.
- Two more mechanisms do the same job today and are to be folded into this one (section 8):
  - Ark's hard-coded request-wide early exit: L3 says injection or unsafe-action "attack" at ≥ 0.93, and the request's other L3 jobs are cancelled.
  - GLiNER's own `dynamic_pii.execution_gate`.

### 6.4 L3 policies (Ark)

`l3_policy` is how Ark runs L3 work. Core defines the fields (`L3SchedulerPolicy` in `ark-core/src/cascade/gates.rs`), and Ark's L3 worker executes them. These policies only decide how and when L3 runs, never what the result is.

| Field | Controls |
|---|---|
| `priority` | order of categories/models in the L3 queue |
| `ttl_ms` | how long an unstarted L3 job may wait before it degrades to the L2 result (× `degraded_factor`) |
| `estimated_cost_ms`, `fairness_quantum_ms`, `max_wait_ms` | fair scheduling between requests; the oldest job bypasses priority after `max_wait_ms` |
| `early_exit` (`disabled`, `class_stable`) | stop a model's remaining chunks once its class is stable |
| `progress` (`disabled`, `progress`, `provisional`) | progress or provisional events before the final result |
| `clustering`, `representatives_per_cluster`, `verify_representatives_per_cluster`, `min_cluster_similarity`, `max_cluster_size` | run representative chunks of similar clusters instead of every chunk |
| `pipelines.<category or model>` | overrides per model: clustering, `aggregation` (e.g. threshold), `early_exit` (`disabled`, `head_stable`, `request_wide_positive`) |

A conditional gate at level `l3` can replace these fields for one model and one request (section 6.3).

## 7. Rules agreed with the owner

| # | Rule |
|---|---|
| S1 | One Core. Ark calls Core's L1 → L3 logic and builds nothing twice. Ark only plugs components into it: L2, the NTDB engine, the old NTDB path, and how L3 models run. |
| S2 | The NTDB engine is part of L3. If Wolf runs on Triton, the engine runs there too. Only exit 0, which is today's L2, runs on the CPU. |
| S3 | The queue/async stream, ark-api and the coordinator do not change. They distribute; they never decide. |
| S4 | These rules apply to all models. Old models keep the old L2 NTDB path. GLiNER stays in the L3 worker thread. |
| S5 | Every layer can run alone; any subset of L1, L2 and L3 is allowed. |
| G4 | A request's gates replace the API key's gates. This is intended. |
| G5 | `l3` is the one L3 switch. `l3_categories` stays as the ceiling per API key. `l3_policy.enabled` goes. |
| G10 | `ntdb_operating_point` is one name with one meaning. |

## 8. Today vs target (gaps)

![Ark today: the API, queue and L3 worker stay; the own L1 loop, the own Wolf decision and the own result building are replaced by Core](img/ark-today.svg)

Ark never builds Core's `Scanner`. It uses single Core pieces (`NativeEngine`, `Cascade::l1_scan_answer`, `Cascade::decide`, `WolfRunner`) and runs its own sequence around them. The gaps:

| Gap | Core | Ark today | Target |
|---|---|---|---|
| "unsure → go on or done?" | `Scanner::run_cascade`, `Cascade::decide` | own `l1_undecided_inputs` + `later_layer_may_run`. It reads the whole text, with no Wolf chunks and no automatic Wolf cuts, and drops the escalation spans. | Core only |
| L3 decision for Wolf | `Cascade::decide` with an L3 executor | own Wolf job, `WolfServingProfile::ARK` (0.93, `>=`, 256-token windows), own envelope | Core decides. The Wolf behaviour is still open (G1). |
| Decision and report | `Scanner::scan`, `ScanReport` | `mark_decided`, `final_results`, `scan_report` | Core only |
| L2/L3 thresholds and union | arbiter (`arbitrate_l3_l2`) | threshold table + own `arbitrate_joint_v3` | Core arbiter. Ark supplies the table, and the old path stays a component. |
| Conditional gates | only with a cascade, no metadata | always, with metadata | one evaluation in Core: always, with metadata (G7, open) |
| Class/threshold gates | conditional gates | plus hard-coded request-wide early exit and `dynamic_pii.execution_gate` | one mechanism; today's values become defaults (open) |
| L3 off | `l3` | `l3`, `l3_policy.enabled`, `l3_categories` | decided (G5) |
| `max_level` | ceiling | in a request it only turns l2/l3 off | one meaning (G6, open) |
| Cat / Husky gates | `l1` and `models` do not apply | they apply | the same in both (G8, open) |
| Tiger Guard | yes | refused | in Ark too (G9, open) |
| `ntdb_operating_point` | one meaning | the API fixes the scoring point and passes the value as the decision point | decided (G10) |
| TTL order | – | model before category for TTL, but category before model for pipelines | one order (G12, open) |

The work plan that closes these gaps, with its open decisions, is kept outside this page.
