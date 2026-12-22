# Releasing

Releases are driven by the [`release.yml`](https://github.com/patronus-protect/patronus-security/blob/main/.github/workflows/release.yml)
workflow. The project is pre-1.0; see [`SECURITY.md`](SECURITY.md) for the support policy.

## What a release publishes

- The **Rust crates** `patronus-ark-core`, `patronus-ark-extension-abi` and `patronus-ark` to
  crates.io, in that order.
- The **Python wheels** and source distributions of `patronus-ark` and `patronus-ark-core` to
  PyPI.
- The **Node package** `@patronus-protect/ark-core` and its four platform packages
  (`@patronus-protect/ark-core-<platform>`, each with the prebuilt addon) to npm. npm asks for a
  one-time password on every publish, so the release owner publishes these by hand (see
  [Publishing the Node package](#publishing-the-node-package)).

Release preparation does not authorize publication. The release owner reviews the artifacts,
creates and pushes the release tag, and dispatches publishing; preparing agents stop before
those steps.

## The pipeline

1. **Validate** — on manual dispatch, CI checks formatting, workspace Clippy, the service
   tests, licenses, generated docs, and package contents. The Core and Ark tests run in
   parallel jobs with the CI test plan (`scripts/ci_rust_tests.py`, every domain selected,
   optimised test builds): Core with no default features, the `wolf` and `download` gated
   tests, Core with all features, and Ark in five shards. Nothing is published before they
   pass. The Rust package check includes both crates so the unpublished Core dependency is
   verified with its consumer:
   ```bash
   cargo fmt --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo deny check licenses
   cargo package -p patronus-ark-core -p patronus-ark-extension-abi -p patronus-ark
   python scripts/generate_docs.py --check   # generated docs must be current
   python scripts/check_newest_deps.py       # last: rewrites Cargo.lock
   ```
   The last check builds the published crates with the newest dependencies their version ranges
   allow, as `cargo add` resolves them, instead of our `Cargo.lock`. The same check runs weekly
   (`newest-deps.yml`), because an upstream release can break consumers without a change here.
   Pre-release dependencies (such as `ort` release candidates) are pinned with `=`.
   Package verification must compile the packaged source; `--no-verify` is not a release
   check. Record any ignored real-model tests separately from the default test results.
2. **Build artifacts** — `PyO3/maturin-action` builds `abi3-py311` wheels for Linux x86_64,
   macOS ARM64 and x86_64, and Windows x86_64, plus a source distribution. Every wheel is installed and
   smoke-tested; the source distribution must rebuild into a wheel. The Core Python package is
   built and tested by `core-python.yml`, which the Release workflow calls; after the crates,
   the Release workflow starts `core-python.yml` on the tag with `publish`, which uploads it.
   The Node addon is built and tested by `core-node.yml` for Linux x86_64 and arm64, macOS ARM64
   and Windows x86_64 (not macOS x86_64: ONNX Runtime has no prebuilt binaries for it); it then assembles the npm packages with
   `scripts/publish_core_node.py --dry-run` and packs them without uploading. The addons stay on
   the run as the `core-node-<target>` artifacts (90 days) for the npm upload by hand.
3. **Publish** — choose one workflow channel:
   - `build` only stores the artifacts;
   - `testpypi` uploads the Python artifacts to TestPyPI;
   - `production` publishes `patronus-ark-core`, then its dependent `patronus-ark` crate,
     and only then uploads both Python packages to PyPI. The Node packages are published by hand
     afterwards (see below).

## Cutting a release

Releases are cut from a release branch, so `main` (and the scheduled L1 runners that merge into
it) keeps moving while the release is prepared.

1. Branch `release/X.Y.Z` from `main`. Fixes for the release land on `main` first and are
   cherry-picked into the release branch through a pull request.
2. On the release branch, update [`CHANGELOG.md`](CHANGELOG.md) — move items from
   *Unreleased* into a new versioned section with the date. Summarize every detection change of
   the default modes at the top of the section.
3. Bump all **seven Cargo package versions** — `ark-core/`, `ark-core/python/`, `rust/`,
   `python/`, `ark-api/`, `ark-coordinator/` and `ark-distributed-protocol/` `Cargo.toml` — plus
   `python/pyproject.toml` and `ark-core/python/pyproject.toml`, the corresponding local dependency requirements and `Cargo.lock`.
   Ark Core for Node has its own Cargo workspace: bump `ark-core/node/Cargo.toml` (with its
   `patronus-ark-core` requirement and `ark-core/node/Cargo.lock`), `ark-core/node/package.json`
   and `ark-core/node/package-lock.json` too.
   Update the image checks of `ark-api/deploy/bootstrap.sh`,
   `ark-coordinator/deploy/bootstrap.sh` and `scripts/tests/test_cube_runtime_config.py`. The
   image workflows read it with `scripts/release_version.py`, which fails if any source disagrees
   or a workspace package is omitted from the version-source inventory.
4. Refresh the asset size snapshot (it is read from Hugging Face) and ensure generated docs are
   current:
   ```bash
   python scripts/generate_docs.py --fetch-asset-sizes   # also rewrites the generated pages
   git diff docs/   # review: only the snapshot and the size tables of assets.md may change
   ```
5. Run the Release workflow with channel `build` on the prepared release branch. Inspect the
   package-verification result, wheel smoke tests and source-distribution rebuild before
   tagging. For local Python checks use the project venv:
   ```bash
   .venv/bin/python scripts/release_version.py
   .venv/bin/python -m pytest scripts/tests/test_release_version.py
   ```
6. After review, the release owner merges the preparation into the release branch and tags
   that exact commit. The tag must match the checked package version:
   ```bash
   git tag vX.Y.Z origin/release/X.Y.Z
   git push origin vX.Y.Z
   ```
   Pushes to `release/**` build the ARK API and Coordinator images and their versioned
   deployment assets.
7. The release owner manually runs the Release workflow on that tag with `production`. A branch
   build is not a production release. If publication stops after Core succeeds, inspect the registry state
   before retrying; an already published crate version cannot be replaced. When the run is green,
   the release owner publishes the Node package from it (see
   [Publishing the Node package](#publishing-the-node-package)).
8. Merge the release branch back into `main` with a merge commit; keep *Unreleased* entries
   added on `main` meanwhile above the new section.
9. After publishing, verify install commands from crates.io, PyPI and npm, then add live package
   badges to `README.md`.
10. Make sure GitHub Security Advisories are enabled for coordinated disclosure of the reports
   that [`SECURITY.md`](SECURITY.md) asks for.

TestPyPI and PyPI publishing use trusted publishing with the GitHub environments `testpypi` and
`release`: `patronus-ark` trusts `.github/workflows/release.yml`, `patronus-ark-core` trusts
`.github/workflows/core-python.yml`. PyPI accepts only the workflow that was started, not one it
calls, which is why the Release workflow starts `core-python.yml` instead of uploading Core itself.
`core-python.yml` builds and tests the Linux, macOS and Windows wheels plus the source distribution
of `patronus-ark-core`; the Release workflow calls it to build and test, and after the crates
starts it on the release tag with `publish`, which uploads to PyPI from the `release` environment.
Its PyPI trusted publisher is owner `patronus-protect`, repository `patronus-security`, workflow
`core-python.yml` (see [PyPI's trusted-publisher
guide](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)).
The integration packages need the Core release they ship with, so they are published after it, each
by starting its workflow on the release tag with `publish` (`release` environment, skipping versions
already on PyPI): `haystack.yml` publishes `patronus-haystack-privacy`, `patronus-haystack-security`
and `patronus-haystack-moderation`, and `hp-wolf-for-ai.yml` publishes `patronus-hp-wolf-for-ai`.
Each PyPI project trusts its workflow file in the same way (owner `patronus-protect`, repository
`patronus-security`, environment `release`). crates.io
publishing uses the `CARGO_REGISTRY_TOKEN` secret in the `release` environment.

For a local macOS check before dispatching the workflow:

```bash
maturin build --manifest-path python/Cargo.toml --release --out dist
.venv/bin/python -m pip install --force-reinstall dist/*.whl
.venv/bin/python -c "import patronus_ark"
```

## Publishing the Node package

npm asks for a one-time password on every publish, so no workflow publishes to npm. After the
production run of the Release workflow is green, the release owner publishes the five npm packages
from a terminal, with an npm account of the `patronus-protect` organization and its authenticator
app. Node 22, Python 3 and the GitHub CLI (`gh`) are needed.

1. Note the id of the production run on the tag (the number in its URL):
   ```bash
   gh run list --workflow release.yml --branch vX.Y.Z
   ```
2. Check out the tag in a clean directory and install the Node tooling:
   ```bash
   git clone --branch vX.Y.Z --depth 1 https://github.com/patronus-protect/patronus-security.git ark-npm
   cd ark-npm
   (cd ark-core/node && npm ci)
   ```
3. Download the four `core-node-*` artifacts of the run and put the `.node` files into one
   directory (`gh` puts each artifact into its own subdirectory):
   ```bash
   gh run download <run-id> --repo patronus-protect/patronus-security -p 'core-node-*' -D "$PWD/../addons"
   mv ../addons/core-node-*/*.node ../addons/
   ls ../addons/*.node   # four files: ark-core.<platform>.node
   ```
4. Log in to npm:
   ```bash
   npm login
   ```
5. Publish. The script assembles the platform packages, publishes them and then
   `@patronus-protect/ark-core`; npm asks for a one-time password for each package. A version
   already on npm is skipped, so the step can be repeated after an expired code:
   ```bash
   python3 scripts/publish_core_node.py --addons "$PWD/../addons"
   ```
6. Check that npm has the new version:
   ```bash
   npm view @patronus-protect/ark-core version
   ```

`--dry-run` instead assembles and packs everything without uploading; every Release run does this
in `core-node.yml`.

## Versioning

Pre-1.0, treat any change to **detection thresholds**, the **asset manifest**, or **public
result shapes** as potentially breaking for downstream users and document it prominently in the
changelog, even if the semver bump is small.

Deprecate instead of removing: a renamed public name keeps the old one working, which warns through
`patronus_ark_core::deprecation::warn_deprecated` in Rust (logged once per process) or
`patronus_ark_core._deprecation.warn_deprecated` in Python (a `DeprecationWarning`), is listed under
"Deprecated" in the changelog and is removed in 0.3.0 at the earliest.

## Documentation site

The docs site is deployed separately by the [`docs.yml`](https://github.com/patronus-protect/patronus-security/blob/main/.github/workflows/docs.yml)
workflow on every push to `main` that touches `docs/` or `mkdocs.yml` — it is not tied to the
package release.
