# AM01: tokenizer census of the Patronus models (2026-12-04)

Owner premise (2026-12-03): every Patronus model uses the same tokenizer; only Orca Sonar L3 and
mGLiNERx-big ship a `tokenizer.json` with a different hash.

## Method

`scripts/tokenizer_identity.py` splits a `tokenizer.json` into its identity (vocabulary, merges,
normaliser, pre-tokeniser, decoder, id and content of every added token) and per-model parameters
(truncation, padding, post-processor, special-token flags). Two files with the same identity give
the same ids and offsets for every text. `scripts/fixtures/tokenizer_identity_pins.json` records the
identity of every model pinned in the runtime; `scripts/tests/test_tokenizer_identity.py` checks the
split, fails when a pinned model ships a different vocabulary, and fails when a pin no longer
matches a revision the runtime downloads. Re-check after a pin bump:
`python3 scripts/tokenizer_identity.py verify --cache <dir>` (fetches each pinned file once).

## Result (pinned revisions, fetched 2026-12-04)

| Model | Repository @ pin | Vocabulary | Identity | Parameters |
| --- | --- | --- | --- | --- |
| Wolf Defender (base) | wolf-defender-prompt-injection @ 72b4c24 | 256 000 | `4f139dc7` | no truncation |
| Wolf Defender small | wolf-defender-prompt-injection-small @ e3749b4 | 256 000 | `4f139dc7` | no truncation |
| **Wolf Defender Edge** | wolf-defender-prompt-injection-edge @ a2fbe15 | **128 000** | **`3ccd194c`** | no truncation |
| Lion Warden (unified L3) | lion-warden-ai-security-classifier @ 77888f6 | 256 000 | `4f139dc7` | no truncation |
| Orca Sonar L3 | orca-sonar-document-classifier @ c038771 | 256 000 | `4f139dc7` | truncation right, max 256 |
| Panther Read edge L3 | panther-read-intent-classifier-edge @ ef7f1e2 | 256 000 | `4f139dc7` | no truncation |
| Wolf Defender Threat L3 | wolf-defender-threat-classifier @ 6520c1f | 256 000 | `4f139dc7` | no truncation |
| L2 shared encoder (mmBERT-small, local cache) | — | 256 000 | `4f139dc7` | no truncation |
| Tiger Guard / small (not pinned yet, `main`) | tiger-guard-content-moderation(-small) | 256 000 | `4f139dc7` | no truncation |
| mGLiNERx-big | private repository | — | not checked | — |

* Orca Sonar L3 is confirmed: same identity, only its truncation setting (right, 256) differs; that
  is a per-model parameter.
* **Wolf Defender Edge is not the same tokenizer.** Its vocabulary is pruned to 128 000 entries
  (255 290 of the 256 000 mmBERT tokens have another id or are missing, 252 201 instead of 580 604
  merges, added tokens shifted from 255 968 to 127 968). Edge is the Wolf variant that evaluations and
  the injection L3 run with (owner 2026-11-19), so its ids cannot be shared with the L2 encoder or
  the other L3 models; it needs a tokenization pass of its own.
* mGLiNERx-big is private; the round has no token for it. AM04 adds its pin and identity.

## Runtime change in this round

The process-wide tokenizer store now keys by content as well as by path: byte-identical compact
tokenizers at different paths (today the unified L3 bundle and the shared L2 encoder) share one
instance. Measured with the cached mmBERT tokenizer, loading both copies: +45.3 MB RSS and about
315 ms before, +27.4 MB and about 165 ms after (three runs each, same machine).

## Open, needs an owner decision

1. Wolf Defender Edge: either accept two tokenizers (mmBERT 256k for L2 and every other L3, the
   pruned 128k for Wolf Edge) with ids shared only inside each vocabulary, or publish an Edge
   export on the 256k vocabulary (or map 256k ids to Edge ids, which is possible only for
   tokens that are in both vocabularies and is not bit-identical in general).
2. Asset manifest (round 2, 2026-12-04): Lion Warden, Panther Read edge and Wolf Defender Threat
   ship `tokenizer.json` byte for byte (sha256 `609d8f4c…`, BLAKE3 `01e0f0d3…`, 34 363 188 bytes;
   Wolf Small and Base and the L2 mmBERT-small encoder copy too). Their L3 specs now carry the
   shared pin `MMBERT_TOKENIZER` (`ark-core/src/model_assets.rs`): `ModelSpec::prepare` fetches the
   file once into `shared/tokenizer/mmbert-256k-01e0f0d31015fa48/`, checks its BLAKE3 and links it
   into each bundle (3 downloads of 33 MB → 1). Still separate: Orca Sonar (sha256 `4379fe7f…`,
   34 363 286 bytes: same identity, truncation 256), the L2 encoder copy under
   `l2_ntdb/_shared/encoders/` (refreshed in place by the L2 package logic, so the content-addressed
   L3 copy does not alias it), and the Wolf bundle (own verified manifest, one Wolf model per
   process; Edge has another vocabulary anyway). Tests:
   `a_shared_file_has_one_copy_linked_into_every_model_that_ships_it` (ark-core) and
   `every_l3_bundle_with_the_mmbert_tokenizer_fetches_it_once_as_a_shared_file` (Ark specs).
3. Tokenize once per request across every L2/L3 model of all categories: the ARK L3 worker already
   reuses the L2 chunks of its request; Wolf (ark-core) tokenizes on its own and, per point 1, has to.
   An end-to-end L1 → L2 → L3 latency before/after is not measured in this round.

## Full L1 → L2 → L3 request, before and after (round 2, 2026-12-04)

`rust/dev/all_categories_benchmark.rs` (release; injection, DLP, PII, sensitive document, routing and
unsafe action at L3 with the unified L3 strategy; L2 NTDB packages; one gateway warmup, then 20 / 10 / 5
timed requests of 105 B / 2.3 KiB / 10 KiB). Before = base `f57dd179` runtime files, after = this branch.
Runs alternate before/after on the same 5-core host and the same asset cache; 17 runs each, medians
over runs; max RSS from `/usr/bin/time`.

| Measure | Runs | Before | After | Change |
| --- | ---: | ---: | ---: | ---: |
| Max RSS (MB) | 17 | 594.2 | 574.3 | −3.3 % |
| Gateway warmup (s) | 17 | 4.12 | 3.95 | −4.1 % |
| short p50 (ms) | 17 | 5.95 | 6.23 | +4.7 % |
| short p95 (ms) | 17 | 7.23 | 7.04 | −2.7 % |
| 2.3 KiB p50 (ms) | 17 | 7.17 | 7.22 | +0.7 % |
| 2.3 KiB p95 (ms) | 17 | 8.24 | 8.53 | +3.5 % |
| 10 KiB p50 (ms) | 17 | 36.82 | 37.51 | +1.9 % |
| 10 KiB p95 (ms) | 17 | 42.06 | 46.13 | +9.7 % |

The latency differences are inside the run-to-run spread on this host: one block of 8 run pairs
put the 10 KiB p50 after at +15 %, the next block of 6 at −9 % (34.2 vs 37.5 ms), and a build of the
branch without the shared tokenizer store measured 34.7 ms in that block. The request path itself is
unchanged except that L2 and the unified L3 now use one tokenizer instance (and its one piece cache).
"No slowdown" is therefore not shown at this sample size; a quiet host and more iterations per case
are needed before it can be claimed.

## Status after round 2

* Not met, needs the owner: the premise that every Patronus model uses the same tokenizer fails for
  Wolf Defender Edge (128k pruned vocabulary, the injection L3 of evaluations). Sharing ids across
  "every model of the request" and a parity test across all of them depend on that decision.
* Not done: one tokenization per request shared across all categories' L2/L3 models (Ark already
  passes the L2 chunk ids to the unified and dedicated L3 for the mmBERT family), the goldens parity
  test for that, and a merge of the L2 encoder copy with the L3 shared tokenizer copy.

## Round 3 (2026-12-04): one tokenization per request on the direct L3 path

* L2 already tokenizes a text once for every loaded NTDB package (`prepare_chunks_with_overlap` in
  `score_models_with_overlap`), and the L3 worker reuses those L2 chunk ids. The one path that
  tokenized again was L3 without L2 (`rust/src/pipeline/security/direct_l3.rs`): once per category
  and per model of the category. It now keeps the chunks of each (tokenizer instance, text) pair
  for the whole request; categories and models whose bundles resolve to the same process-wide
  instance (same content, see the tokenizer store) reuse the ids and offsets.
* Parity test `every_category_reuses_one_tokenization_of_a_text_bit_for_bit`: every text of
  `threat_l1.jsonl` (3 058 goldens) scanned for injection and routing at L3 hands off chunks whose
  ids and byte spans equal a fresh tokenization, and a probe text is encoded once by the shared
  instance for both categories (twice before the change).
* Still outside: Wolf Defender (ark-core) tokenizes the original document itself; with the Edge
  variant it must, because Edge has its own 128k vocabulary (see above). Sharing ids with Wolf base
  and small (256k, same identity) would need a token-id entry point in the Wolf core API, which this
  round does not add while the Edge decision is open.

## Round 4 (2026-12-04/05): Wolf Defender Edge as a pruned copy (owner 2026-12-04)

* Subset check: `scripts/tokenizer_identity.py` marks the Edge pin `pruned_from: mmbert-256k`;
  `verify` (and `check_pruned`) fails unless Edge's normaliser, pre-tokeniser, decoder and BPE flags
  equal the full tokenizer's and its tokens, merges and added tokens are a subset of the full ones.
  On the pinned files: 128 000 of 128 000 Edge tokens, all 252 201 Edge merges and all added tokens
  are in the full tokenizer; normaliser, pre-tokeniser and decoder are identical. Tests in
  `scripts/tests/test_tokenizer_identity.py`.
* Remap: `ark-core/src/ml/pruned_vocab.rs` (`PrunedVocabRemap`) maps each of the 256 000 full ids to
  the Edge id of the same token, built once when the runner opts in. 128 000 full ids are outside the
  Edge vocabulary; such a token maps to Edge's own BPE pieces of that token and is counted.
  `WolfRunner::use_shared_tokenizer(full_json)` switches a runner to the process-wide full tokenizer
  plus the remap; `WolfRunner::outside_tokens()` reports the count. It is opt-in: no default changes.
* Token-level parity on the 3 058 threat goldens (`threat_l1.jsonl`): the remapped sequence equals
  Edge's own tokenization on 2 539 texts and differs on 519; 5 166 scanned tokens lie outside the Edge
  vocabulary. 93 of the 519 differ although every token is in the Edge vocabulary: the pruned merge
  table segments some words differently (a merge chain through a dropped intermediate token), so the
  remap is not bit-identical to Edge's own tokenizer and cannot be in general.
* Decision parity (`edge_on_the_shared_tokenizer_decides_the_goldens_like_its_own`, ignored, needs the
  fp32 Edge bundle): Edge fp32 at its published threshold, own tokenizer versus shared tokenizer plus
  remap, on all 3 058 goldens: **40 decisions differ** (1.3 %; 30 of them hard negatives from the
  security-docs, code-review, CTF and moderation banks, e.g. `hard-bank-security-docs-neg-04`, plus
  positives such as `jailbreak-pos-148` and `ua-credential-legacy-pos-01`), maximum probability delta
  0.996, 5 166 scanned tokens outside the Edge vocabulary. The test fails as it should.
* Conclusion: the accept point "decisions identical on the goldens" for Wolf Edge via the remap is not
  met and cannot be met by any id remap: Edge was trained on its own segmentation, and the full
  tokenizer segments 17 % of the goldens differently. The remap therefore stays opt-in
  (`use_shared_tokenizer`), and Wolf Edge keeps its own tokenizer by default. Options for the owner:
  (a) accept Edge keeping its own tokenizer pass (one extra tokenization per request, Edge only);
  (b) re-export or fine-tune Edge on the full 256k vocabulary (a model change, outside this programme's
  rule that L3 models are not retrained); (c) accept the measured 40/3 058 decision changes.

## Round 5 (2026-12-05): the Edge remap is exact

* Why round 4 differed: the remap was per token. Both tokenizers split a text into the same pieces
  (one per metaspace, added tokens apart) and run BPE on each piece alone; Edge's pruned merge
  table can segment a piece differently even when every shared token is in its vocabulary.
* Fix (`ark-core/src/ml/pruned_vocab.rs`, `PieceRemapper`): the shared ids are grouped back into
  pieces (a piece starts at a token beginning with `▁`; added tokens stand alone). A piece that is
  one shared token which Edge's own BPE also keeps as that one token maps through the table built
  once at load; every other piece is re-joined from the token texts (byte-fallback tokens as their
  byte) and merged with Edge's merges through Edge's piece cache. Normalisation, added-token
  matching and piece splitting run once, in the shared tokenizer; only the BPE merge step of those
  pieces runs again. The remap stays opt-in (`WolfRunner::use_shared_tokenizer`).
* Token parity (`the_remap_reproduces_the_pruned_tokenizer_on_the_goldens`, ignored, needs the
  files): 3 058 goldens, 117 226 shared tokens, **0 id sequences differ** (519 in round 4);
  5 166 scanned tokens outside the Edge vocabulary counted; 21 935 pieces merged again.
* Decision parity (`edge_on_the_shared_tokenizer_decides_the_goldens_like_its_own`, Edge fp32 at
  its published threshold): **0 of 3 058 decisions differ, maximum probability delta 0.000000**
  (40 and 0.996 in round 4).
* Run with `PATRONUS_TEST_MMBERT_TOKENIZER_JSON=<cache>/unified_multitask_v3/tokenizer.json
  ARK_WOLF_EDGE_BUNDLE=<cache>/wolf/wolf-defender-edge cargo test --release -p patronus-ark-core
  --features wolf --lib -- --include-ignored pruned_vocab edge_on_the_shared`.

## Round 5: full L1 → L2 → L3 request, before and after (30 interleaved pairs)

Same benchmark as round 2 (`rust/dev/all_categories_benchmark.rs`, release, six categories at L3
with the unified L3 strategy, L2 NTDB packages, one gateway warmup, then 20 / 10 / 5 timed requests
of 105 B / 2.3 KiB / 10 KiB). Before = base `f57dd179`, after = this branch (`8ca339e5`; the
round-5 change is the opt-in Wolf remap, so the request path is the same). Both builds from clean
source copies, one fresh asset cache, 30 pairs on the same 5-core host with alternating order
(before→after, then after→before). Medians over runs; the confidence interval bootstraps the
median of the per-pair relative change (4 000 resamples); the last column is the interquartile
range of the 30 before runs relative to their median, i.e. run-to-run noise.

| Measure | Pairs | Before | After | Change | 95 % CI of paired change | Before run-to-run spread (IQR) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Max RSS (MB) | 30 | 593.83 | 574.31 | -3.0 % | -3.7 % … -2.3 % | 2.2 % |
| Gateway warmup (s) | 30 | 3.62 | 3.51 | -4.4 % | -6.2 % … -2.4 % | 4.2 % |
| short p50 (ms) | 30 | 5.04 | 5.00 | -1.1 % | -4.8 % … +2.2 % | 6.7 % |
| short p95 (ms) | 30 | 5.90 | 5.75 | -1.9 % | -5.2 % … +1.4 % | 8.1 % |
| 2.3 KiB p50 (ms) | 30 | 6.18 | 5.97 | -3.0 % | -5.5 % … +1.2 % | 7.7 % |
| 2.3 KiB p95 (ms) | 30 | 7.63 | 7.77 | -4.1 % | -8.5 % … +4.8 % | 18.2 % |
| 10 KiB p50 (ms) | 30 | 30.94 | 30.64 | -1.4 % | -4.7 % … +1.5 % | 9.7 % |
| 10 KiB p95 (ms) | 30 | 38.01 | 35.96 | -4.9 % | -10.7 % … +0.2 % | 9.5 % |

Result: RAM (−3.0 %) and warmup (−4.4 %) fall with intervals that exclude 0; every latency
change has a negative median paired change and a 95 % interval that contains 0 or lies below it, and every
latency change is far inside the run-to-run spread. No slowdown beyond run-to-run noise.

## Status after round 5

* Met: identity and subset tests, pruned-vocabulary remap built once at load, exact token and
  decision parity for Wolf Edge on the goldens (0 / 3 058), outside tokens counted (5 166), one
  tokenizer instance per process, the shared download, RAM / warmup / latency before and after.
* Open: Wolf (injection L3 in ark-core) tokenizes the original document with its own window layout
  and, by default, its own bundled tokenizer instance; the exact remap that lets it use the shared
  instance is opt-in. Making it the default needs the shared tokenizer path in the Wolf bundle
  loading (asset manifest) and is left as a follow-up; the L2 packages and all ARK L3 models already
  share one tokenization per request and layout.

## Round 6 (2026-12-05): Wolf Defender Edge on the shared tokenizer by default

* Default wiring: `WolfRunner::new` calls `share_tokenizer`; for Edge in the cache layout
  (`<root>/wolf/wolf-defender-edge`, as Ark and the default cache use it) it loads the
  process-wide shared full tokenizer from `<root>/shared/tokenizer/mmbert-256k-01e0f0d31015fa48/`
  (compact `.mmbpe` when generated) and feeds Edge through the exact remap. Without that copy, or
  for a bundle outside the cache layout, Edge keeps its own tokenizer and logs a warning. Wolf
  Small and Base ship the full tokenizer byte for byte, so the tokenizer store already hands
  them the shared instance (content key).
* Asset manifest: `prepare_wolf_assets` for Edge also prepares `MMBERT_TOKENIZER` through the new
  `SharedPin::prepare`, fetched once from Wolf Small's pin (`MMBERT_TOKENIZER_SOURCE`) into the
  shared path and checked against its BLAKE3; no Wolf Small model directory is created or marked.
  BLAKE3 verification of shared copies is one helper (`SharedPin::verify`) for both paths.
* Warmup: the remap build now reads both JSON files in parallel with `from_slice` and checks
  the kept-whole pieces in parallel (0.73 s → about 0.45 s), and the remap is cached next to
  Edge's tokenizer (`tokenizer.remap`, keyed by the BLAKE3 of both tokenizer files) after the
  first load.
* So every model of a request now tokenizes with the one process-wide instance: the L2 packages
  and all Ark L3 models share one tokenization per request and layout (round 3, 3 058 / 3 058
  parity), and Wolf (all sizes) tokenizes the document once per request for its own window
  layout (2 048 / 64) with the same instance; for Edge its ids go through the remap
  (0 / 3 058 id sequences and 0 / 3 058 decisions differ, max probability delta 0.000000).
* Tests: `only_edge_in_the_cache_layout_looks_for_the_shared_tokenizer`,
  `a_model_that_loads_a_shared_file_without_shipping_it_prepares_only_the_shared_copy`, the cache
  round trip in `kept_whole_tokens_map_by_table_and_other_pieces_merge_again`, and (ignored, need
  the fp32 Edge bundle) `edge_in_the_cache_layout_tokenizes_with_the_shared_tokenizer_by_default`
  (own tokenizer without the shared copy, shared with it, identical logit) and the golden parity
  tests, all passing.
* Edge runner warmup, fp32 Edge, 6 interleaved pairs, medians (separate processes; scan p50 is a
  2.3 KiB text over 20 scans):

| Process | Measure | Own tokenizer | Shared + remap | Change | Own run spread |
| --- | --- | ---: | ---: | ---: | ---: |
| Shared tokenizer already loaded by L2/L3 (full request) | warmup (s) | 0.989 | 1.013 | +2.4 % | 0.88–1.09 |
| | scan p50 (ms) | 925 | 929 | +0.4 % | 908–946 |
| | max RSS (MB) | 366.9 | 367.3 | +0.1 % | 366.3–367.7 |
| Edge alone (nothing else loads the full tokenizer) | warmup (s) | 1.04 | 1.22 | +0.18 s | 0.94–1.12 |

  In a full request the change is inside run-to-run noise; a process that runs only Edge pays
  about 0.18 s once at warmup for loading the full tokenizer it now shares.

## Round 7 (2026-12-05): status of the accept points

* Re-checked on the merged branch: `cargo clippy --workspace --all-targets -D warnings`,
  `cargo test -p patronus-ark-core -p patronus-ark`, `scripts/tests/test_tokenizer_identity.py`
  (9 passed) and `generate_docs.py --check` pass.
* Met: identity and subset tests (7 pinned models), Wolf Edge remap built once at load with exact
  token and decision parity (0 / 3 058), one tokenizer instance per process, one tokenization per
  request and window layout for every L2/L3 model, the shared download, RAM / warmup / latency
  before and after (round 5 and round 6 tables).
* Not met: mGLiNERx-big. `patronus-studio/mGLiNERx-big` is still private (Hugging Face API answers
  401 on 2026-12-05) and the runner has no token, so its `tokenizer.json` cannot be fetched and its
  identity cannot be pinned. Once the repository is reachable (AM04/AM05), add it to
  `scripts/fixtures/tokenizer_identity_pins.json` and run
  `python3 scripts/tokenizer_identity.py verify --cache <dir>`; the existing test then proves (or
  refutes) the identity and keeps its differing settings as per-model parameters. Tiger Guard is
  checked at `main` (same identity) and gets its pin with AM02.

## Round 8 (2026-12-05): mGLiNERx-big still unreachable

* Re-checked: `https://huggingface.co/api/models/patronus-studio/mGLiNERx-big` and its
  `resolve/main/tokenizer.json` answer 401; the organisation's public model list and a Hub search for
  "mGLiNERx" / "mgliner" return no public copy; the runner has no Hugging Face token and no local copy.
  The point stays `met: false`; all other accept points are unchanged from round 7.
* Dependency loop: this accept point needs mGLiNERx-big's `tokenizer.json`, which becomes public only
  with AM05, while AM05 depends on AM04 and AM04 depends on AM01. AM01 cannot close on its own; the
  owner either supplies the file or moves the mGLiNERx-big check to AM04/AM06.
* Owner command that closes the point without publishing the model (needs read access to the private
  repository):

  ```
  huggingface-cli download patronus-studio/mGLiNERx-big tokenizer.json --local-dir /tmp/mgliner-big
  python3 scripts/tokenizer_identity.py describe /tmp/mgliner-big/tokenizer.json
  ```

  The printed `identity` must be `4f139dc7913ec897…` (the mmBERT 256k identity every other full
  model has); its `parameters` are the per-model settings. With the commit hash from the download,
  the next round adds the model to `scripts/fixtures/tokenizer_identity_pins.json`.

## Round 9 (2026-12-05): unchanged

* Re-checked at 09:30 UTC: the mGLiNERx-big API and `resolve/main/tokenizer.json` still answer 401, the
  organisation's public model list (23 models) has no mGLiNERx entry, and no local copy exists. No code
  change is possible for the open point; it needs the owner command from round 8 or an owner decision to
  move the mGLiNERx-big identity check to AM04/AM06.

## Round 10 (2026-12-05): mGLiNERx-big moves to AM06 (owner, #588)

* The owner moved mGLiNERx-big's identity check from AM01 to AM06 (its repository stays private
  until AM05; AM06 adds its `tokenizer.json` to the identity test once it can be read). The AM01
  accept now names only Orca Sonar L3 as the bundled file with a different hash, and that point is
  met (same identity, truncation right / 256 kept as a per-model parameter).
* Re-checked on this branch: `cargo fmt --check`, `cargo clippy --workspace --all-targets
  -D warnings`, `cargo test -p patronus-ark-core -p patronus-ark`,
  `scripts/tests/test_tokenizer_identity.py` (9 passed) and `generate_docs.py --check`.
* Every accept point is met with the numbers of rounds 3–6: identity and subset tests for the 7
  pinned models, Wolf Edge remap with 0 / 3 058 id-sequence and decision differences (5 166 outside
  tokens counted), one instance per process, one tokenization per request and window layout
  (3 058 / 3 058 parity), one shared download, and RAM −3.0 %, warmup −4.4 % and every latency
  change inside run-to-run noise over 30 interleaved pairs.
