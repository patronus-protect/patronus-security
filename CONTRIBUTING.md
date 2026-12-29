# Contributing

Patronus Ark is maintained as an open-source project, but external pull requests are not accepted
at this time. This page documents the maintainer workflow; [RELEASING.md](RELEASING.md) covers
releases. See [Architecture](docs/concepts/architecture.md) for how the code is organized.

## Development setup

Prerequisites:

- Rust 1.98.0 (selected automatically by `rust-toolchain.toml`, matching CI)
- Python 3.11 or newer
- [maturin](https://www.maturin.rs/)

```bash
git clone https://github.com/patronus-protect/patronus-security
cd patronus-security

python -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt

# Build the Rust core and install the Python extension into the venv
.venv/bin/python -m maturin develop --manifest-path python/Cargo.toml
```

`maturin develop` rebuilds the Rust extension and reinstalls the `patronus_ark` module.
Re-run it after changing Rust code that the Python bindings touch.

## Repository layout

| Path | What lives here |
| --- | --- |
| `rust/src/` | The `patronus-ark` crate: gateway, queues, model pipelines and assets. |
| `ark-core/` | Synchronous native scanner, optional offline Wolf (base, small or edge; FP32 to INT8 exports) and Cat shell verdicts; shared with the gateway. |
| `ark-core/src/detectors/`, `ark-core/src/threat/` | Shared native L1 detectors (injection, dlp, pii, mcp, shell) and the threat rules. |
| `rust/src/pipeline/` | Gateway, per-category pipelines, L3 worker, strategies, caching. |
| `rust/src/ml/`, `rust/src/assets/` | ONNX/NTDB execution and asset download/verify/cache. |
| `rust/examples/`, `python/examples/` | Runnable examples for the main flows. |
| `rust/tests/`, `python/tests/` | Integration and unit tests. |
| `python/patronus_ark/` | Python wrapper, benchmark harness, dynamic PII label map. |
| `scripts/generate_docs.py` | **Generates** `docs/{rust-api,python-api,assets}.md` and `docs/reference/{l1-rule-catalog,l1-capabilities,threat-classes}.md`, and `docs/llms.txt` from the navigation and each page's `description` — do not hand-edit those. |
| `docs/` | The documentation site (MkDocs Material). |

## Making a change

1. Work in a focused branch.
2. Add or update tests for any behavior change (see [Testing](#testing)).
3. If you changed public Rust/Python API, the asset manifest, or the navigation or description of a docs page, regenerate the reference docs:
   ```bash
   python scripts/generate_docs.py
   ```
   Both regular push/PR CI and the release pipeline verify these are current
   (`generate_docs.py --check`), so regenerate and commit them with the source change.
4. Run all [pre-release checks](#pre-release-checks) before merging.

Change expectations:

- Keep changes focused and reversible.
- **Do not** commit generated binaries, virtualenvs, model downloads, `target/`, or
  machine-specific benchmark output (all covered by `.gitignore`).
- **Explicitly call out** any change to detection thresholds, asset manifests, or public result
  shapes in [`CHANGELOG.md`](CHANGELOG.md) — these affect downstream users and are reviewed with
  extra care.

## Testing

The suite has Rust unit/integration tests for Ark, Ark Core, the API, the coordinator and the
distributed protocol, plus Python binding tests for Ark and Ark Core. CI runs them on pushes to
`main` and on internal pull requests, limited to the crates a change touches.

### Pre-release checks

Use the repository-pinned Rust toolchain and a fresh Python 3.12 virtual environment
for CI parity. Install `requirements-test.txt`: the script tests need NumPy even
though the published Ark wheel has no Python runtime dependencies.

Run these before merging or releasing — these mirror the correctness jobs in CI:

```bash
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python -m maturin develop --manifest-path python/Cargo.toml

# Formatting and lint (Rust 1.98.0)
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings

# Ark Core (CI: scripts/ci_rust_tests.py core / core-features / core-all-features)
# CI builds every target per feature but runs only the tests that feature gates
# (selected from the cfg attributes by scripts/ci_rust_tests.py).
cargo test --locked -p patronus-ark-core --no-default-features
cargo test --locked -p patronus-ark-core --features wolf
cargo test --locked -p patronus-ark-core --features download
cargo test --locked -p patronus-ark-core --all-features --lib

# Rust unit + integration tests
cargo test -p patronus-ark
cargo test -p ark-api
cargo test --locked -p ark-coordinator
cargo test --locked -p ark-distributed-protocol

# Python binding and benchmark-script tests
.venv/bin/python -m unittest discover -s python/tests
.venv/bin/python -m pytest scripts/tests -q
.venv/bin/python scripts/generate_docs.py --check

# Ark Core Python package (CI: core-python.yml, on a release wheel)
.venv/bin/python -m maturin develop --manifest-path ark-core/python/Cargo.toml
.venv/bin/python -m pytest ark-core/python/tests -q
cargo deny check licenses
```

### Token pipeline (no inference)

`cargo test -p patronus-ark --lib token_pipeline_e2e` exercises compact tokenization,
v4 L2-output materialization, promotion, duplicate-head handoff, and L3 input
assembly without loading either model. `cargo test -p patronus-ark --lib ml::tokenizer`
also checks input byte limits, exactly-once window encoding, true source offsets,
BOS/EOS, padding, and rejection instead of truncation or Hugging Face fallback.
These tests use the small checked-in compact fixture and run in normal CI.

The ignored `mmbert_mmbpe_matches_huggingface_ids_and_special_tokens` test additionally
compares the real compact artifact's IDs and source offsets with its conversion
source, then verifies token-only L3 input assembly. Set `PATRONUS_TEST_MMBERT_TOKENIZER_JSON`
to a pinned mmBERT `tokenizer.json` (the test writes the compact file next to it)
and run that test with `-- --ignored`. It performs no model inference.

### Checks against real Wolf assets

These Ark Core checks are opt-in and need a Wolf bundle on disk:

```sh
# FP16 export vs. an independent Hugging Face tokenizer + ONNX Runtime oracle
ARK_WOLF_BUNDLE=/path/to/bundle cargo test -p patronus-ark-core --features wolf \
  published_fp16_reference_profile_matches_independent_hf_ort_oracle -- --ignored
# window/overlap/batch profiles (repeat with any other precision, e.g. int8_int4_x86)
ARK_WOLF_BUNDLE=/path/to/fp16 ARK_WOLF_PRECISION=fp16 \
  cargo test -p patronus-ark-core --features wolf --test wolf_profiles -- --ignored --nocapture
# latency and RSS: bundle, threshold, window, overlap, batch, short-input samples
cargo run --release -p patronus-ark-core --features wolf --example wolf_benchmark -- \
  /path/to/bundle 0.8 2048 256 4 16
# copy existing FP16 assets into a new bundle with a compact tokenizer
cargo run --release -p patronus-ark-core --features wolf \
  --example prepare_wolf_bundle -- /path/to/existing-assets /path/to/new-bundle 0.8
# the core_scanner example with downloads into ./models
cargo run --release -p patronus-ark-core --features download --example core_scanner -- ./models
```

### Network-dependent tests

`hf_e2e.rs` and anything that exercises L2/L3 needs model assets. Provide `HF_TOKEN` if the
repositories require authentication. Tests that only exercise native L1 run fully offline.
The real-download smoke test `hf_shell_command_download_warmup_smoke` (in `hf_e2e.rs`) runs only
with `PATRONUS_RUN_HF_E2E=1`.

### Benchmarking (not a correctness gate)

The [local benchmark](docs/how-to/run-local-benchmark.md) measures accuracy, latency, and
false-positive rate on the shipped samples. It is a measurement tool, not a pass/fail test —
use it to validate performance changes, not as part of the PR gate. Do **not** commit benchmark
output (it is machine-specific and git-ignored).

Separately, `scripts/ark_api_throughput_benchmark.py` measures sustained throughput of an
installed release wheel against the real L1/L2/unified-L3 profile, without dynamic PII. One
warm-up round runs before timing starts, and every round sends new texts, so the result is
uncached steady-state throughput. It is a local measurement tool, not a CI gate.

### Adding tests

- New native detector → add cases to `native_detectors.rs` and, if exposed, `test_native_scanners.py`.
- New public API → extend `test_public_api.py` so the result shape is pinned.
- Threshold/manifest/result-shape change → update the affected tests and document it in the changelog.

## Editing the documentation

The docs are Markdown under `docs/`, built with MkDocs Material. Preview locally:

```bash
pip install mkdocs-material
mkdocs serve      # http://127.0.0.1:8000
mkdocs build --strict   # what CI runs
```

The generated pages (`docs/rust-api.md`, `docs/python-api.md`, `docs/assets.md`,
`docs/reference/l1-rule-catalog.md`, `docs/reference/l1-capabilities.md`,
`docs/reference/threat-classes.md`) come from `scripts/generate_docs.py` — edit the source
comments/specs, not the Markdown.

## Security issues

Please do **not** open public issues for suspected vulnerabilities. Follow the
[Security Policy](SECURITY.md) for private disclosure.
