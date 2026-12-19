# QA10: nightly model job with real public models

`scripts/ci_model_paths.py` does everything; the workflow only calls it. It reads the pins from
`ark-core/src/wolf/models.rs`, `ark-core/src/warmup.rs` (Cat, Husky), `rust/src/assets/specs.rs` and
the NTDB L2 pins in `ark-core/src/model_assets.rs` that the gateway examples load.

## Which repositories download without a token (probe on 2026-12-19, anonymous Hub API)

| Family | Model | Repository | Pin | Without token |
|---|---|---|---|---|
| Wolf | wolf-defender-base | patronus-studio/wolf-defender-prompt-injection | 72b4c248 | yes |
| Wolf | wolf-defender-small | patronus-studio/wolf-defender-prompt-injection-small | e3749b44 | yes |
| Wolf | wolf-defender-edge | patronus-studio/wolf-defender-prompt-injection-edge | a2fbe150 | yes |
| Tiger Guard | tiger-guard-content-moderation-small | patronus-studio/tiger-guard-content-moderation-small | 588909ae | yes |
| Cat (shell risk) | cat-shell-risk-commander | patronus-studio/cat-shell-risk-commander | 36b4ce88 | yes |
| Tool Call | husky-tool-call-commander | patronus-studio/husky-tool-call-commander | d8385890 | yes |
| Ark L3 (examples) | unified-multitask-model-augmented-v3 (Lion Warden) | patronus-studio/lion-warden-ai-security-classifier | 77888f61 | yes |
| Ark L3 (examples) | orca-sonar-document-classifier | patronus-studio/orca-sonar-document-classifier | c038771b | yes |
| Ark L3 (examples) | unified-v3-routing | patronus-studio/panther-read-intent-classifier-edge | ef7f1e20 | yes |
| Ark L3 (examples) | unified-v3-threat | patronus-studio/wolf-defender-threat-classifier | 6520c1f4 | yes |
| Ark L2 (examples) | orca-sonar-document-classifier (NTDB L2) | patronus-studio/orca-sonar-document-classifier | efa2b172 | yes |
| Ark L2 (examples) | unified-v3-routing (NTDB L2) | patronus-studio/panther-read-intent-classifier | 74ec1d56 | yes |
| Ark L2 (examples) | unified-v3-threat (NTDB L2) | patronus-studio/wolf-defender-threat-classifier | 6520c1f4 | yes |

All pins are public today, so nothing is skipped. The job repeats the probe every night: a repository
that turns private or gated (HTTP 401/403/404, `private`, `gated`) skips every step that needs it, and
the job summary names the model and the reason. GLiNER (`gliner_small-v2.5-edge`) is never probed or
run. No step reads a token: the Hub requests carry no `Authorization` header, and the script drops
`HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN` and `HUGGINGFACE_HUB_TOKEN` from every Cargo run.

## Steps

`fetch` downloads the test bundles into `.ci-models/bundles/` (missing files only) and writes the compact
`tokenizer.mmbpe` next to the Wolf reference, full mmBERT and Edge `tokenizer.json` with the
`compact_tokenizer` example, as a managed cache does. `run` first builds the Core Python module into
`.venv` (the tokenizer parity texts come from `scripts/tokenizer_parity_texts.py`), then:

| Step | Command | Models |
|---|---|---|
| Wolf, Edge and tokenizer tests | `cargo test -p patronus-ark-core --features wolf --lib -- --ignored wolf:: ml::mmbert_tokenizer ml::pruned_vocab` | Wolf Small at the revision of `wolf_published_reference.json` (FP16, published layout), Wolf Edge fp32, the full mmBERT tokenizer at Wolf Small's pin, each with its `.mmbpe` |
| Wolf export profiles | `cargo test -p patronus-ark-core --features wolf --test wolf_profiles -- --ignored` | Wolf Small FP16 |
| Wolf download | `cargo test -p patronus-ark-core --features download --test warmup -- --ignored official_download` | every Wolf size, FP16 and the CPU default, into temporary caches |
| Injection L2 and L3 download | `cargo test -p patronus-ark --test hf_e2e -- --ignored hf_injection_promotion_runs_on_the_pinned_assets` | Wolf Small, injection NTDB packages, Lion Warden |
| Tiger Guard | `cargo test -p patronus-ark-core --features wolf --lib -- --ignored tiger_guard::` | Tiger Guard INT8 (x86) |
| Tool Call (Husky) | `cargo test -p patronus-ark-core --features wolf --test blocks -- --ignored` | Husky block |
| Examples | `cargo run --release -p patronus-ark --example {03_l2_l3_promotion, 06_multi_l3_speedup, 08_l3_pipeline_policies, 14_shell_command}` | their managed caches |

New `#[ignore]` tests: `tiger_guard::tests::published_bundle_clears_a_benign_text_and_flags_an_unsafe_one`
(two benign texts SAFE, two threatening texts UNSAFE, DE and EN) and
`blocks::husky_release_allows_a_plain_read_and_blocks_a_mailed_private_key` (the block loads against
its sha256 pin; a file read is `allow` with the `read` label; a private key mailed out is `block` by
`core.secret_to_egress` on the model's `message` sink). Both pass locally on the real models.

Not run: `dynamic_pii` (GLiNER), `hf_e2e::hf_l3_download_warmup_and_cache_smoke_with_local_ntdb_l2`
(local NTDB packages outside the Hub), `unified_l3` (not one of the four families).

## Cache size per model (repository cache limit 10 GB)

One `actions/cache` entry, `.ci-models`, keyed on the four pin files and the Wolf reference fixture.

| Model | Files | Size |
|---|---|---|
| Wolf Small reference snapshot (2484cc9a) | FP16 graph, tokenizer + `.mmbpe`, config, pooling | 326 MB |
| Wolf Small pin: full mmBERT tokenizer + `.mmbpe` | | 44 MB |
| Wolf Edge | fp32 graph, tokenizer + `.mmbpe`, config, pooling | 340 MB |
| Tiger Guard small | INT8 x86 graph, tokenizer, config, pooling | 275 MB |
| Husky | block + config | 25 MB |
| Cat | block + config (example 14) | 4 MB |
| Wolf Small pin, managed L3 | INT8/INT4 x86 graph + support | 142 MB |
| Injection NTDB L2 (Wolf Small pin) | `l2/` | 269 MB |
| Injection NTDB L2 for Lion (2484cc9a) | `l2/` | 259 MB |
| Lion Warden L3 | INT8/INT4 graph + support | 96 MB |
| Orca Sonar L3 + NTDB L2 | | 131 + 277 MB |
| Panther routing L3 + NTDB L2 | | 96 + 264 MB |
| Wolf threat L3 + NTDB L2 | | 96 + 269 MB |
| **Total cached** | | **~2.9 GB** |

The Wolf download test fetches every size in FP16 and the CPU default into fresh temporary
directories each night (about 1.9 GB, not cached; that is what it tests). Temporary files go to
`.ci-models-tmp` (`TMPDIR`), on the cache's file system, because some tests hard-link bundle files.

## Workflow change (supervisor applies)

```diff
--- /dev/null
+++ b/.github/workflows/models-nightly.yml
@@ -0,0 +1,45 @@
+name: Models nightly
+
+# Real public models (Wolf, Tiger Guard, Cat, Tool Call and the Ark L3 examples), once a night on
+# main and on demand. No pull_request trigger, no token secret, no GLiNER.
+on:
+  schedule:
+    - cron: "17 2 * * *"
+  workflow_dispatch:
+
+permissions:
+  contents: read
+
+concurrency:
+  group: models-nightly
+  cancel-in-progress: false
+
+env:
+  CARGO_PROFILE_TEST_OPT_LEVEL: "1"
+
+jobs:
+  models:
+    runs-on: ubuntu-latest
+    timeout-minutes: 240
+    steps:
+      - uses: actions/checkout@v4
+      - uses: dtolnay/rust-toolchain@1.98.0
+      - uses: actions/setup-python@v5
+        with:
+          python-version: "3.12.16"
+      - uses: Swatinem/rust-cache@v2
+        with:
+          shared-key: models-nightly
+      - id: models
+        uses: actions/cache/restore@v4
+        with:
+          path: .ci-models
+          key: models-${{ hashFiles('ark-core/src/wolf/models.rs', 'ark-core/src/warmup.rs', 'rust/src/assets/specs.rs', 'ark-core/src/model_assets.rs', 'ark-core/tests/fixtures/wolf_published_reference.json') }}
+      - run: python scripts/ci_model_paths.py probe
+      - run: python scripts/ci_model_paths.py env
+      - run: python scripts/ci_model_paths.py run
+      - if: always() && steps.models.outputs.cache-hit != 'true'
+        uses: actions/cache/save@v4
+        with:
+          path: .ci-models
+          key: ${{ steps.models.outputs.cache-primary-key }}
```

## Run time

Stated after the supervisor's first run (`workflow_dispatch` on this branch); the job summary prints
the minutes of every step. Local preview in the runner sandbox (CPU, warm build, models cached), test
time without the build:

| Step | Local |
|---|---|
| Wolf, Edge and tokenizer tests (8 tests) | 345 s, all pass; the Edge golden test takes most of it |
| Wolf export profiles | 115 s, pass |
| Tiger Guard | 4 s, pass |
| Tool Call (Husky) | 6 s, pass |
| Wolf download (all sizes, FP16 + CPU default, fresh caches) | 47 s, pass |
| Injection L2 and L3 download (hf_e2e) | 9 s, pass (both L3 strategies) |
| Examples 03, 06, 08, 14 | all pass on their managed caches (06: unified speedup 2.58x) |

## Gate round 2 (2026-12-19): red `test` was a full disk

The gate's `cargo test -p patronus-ark -p ark-api -p ark-coordinator -p ark-distributed-protocol`
ended with rustc exit 101 without a compiler message. This branch changes nothing those crates
compile (no file under `rust/`, `ark-api/` or `ark-coordinator/`; only `#[ignore]` tests and an
example in `ark-core`). Rerunning the same command in the runner sandbox reproduced the failure as
`ld terminated with signal 7 [Bus error]` with the root file system at 0 bytes free. The cause is
the size of a debug test build: about 140 test binaries of ~190 MB each, about 28 GB. The runner's
own target directory (28 GB from the last round) and the gate's build directory share one 96 GB
disk, and about 41 GB is already used by other things, so both builds do not fit at once. The
runner's target directory is cleaned at the end of this round, so the gate has the space.
Follow-up for the supervisor: lower the debug info of test builds (for example
`CARGO_PROFILE_DEV_DEBUG=0`) in the gate and runner environments, or give them separate disks.

## Gate round 3 (2026-12-19): same bus error, disk still the limit

The round-3 gate report shows the same `ld terminated with signal 7 [Bus error]` in the
`patronus-ark` test build (`pii_iban`), again in a crate this branch does not change. At the start
of round 3 the runner target directory is empty (4 KB) and the gate build directory holds 309 MB,
yet the shared root file system has only 28 GB free (69 GB of 96 GB used; about 51 GB is visible
from the sandbox, the rest lies outside it, and no deleted-but-open files hold space). The
workspace already builds tests with `debug = "line-tables-only"`, so the ~28 GB debug test build
of the four gate crates needs about all of the free space. Nothing in this branch can change that.
Needed from the supervisor before the gate can turn green: free disk on the gate host (at least
35 GB to leave headroom) or a separate disk for the gate build directory. The runner round does
not delete files outside its worktree that belong to other tasks.
