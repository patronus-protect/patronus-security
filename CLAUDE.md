# Project rules

- **English only on GitHub:** pull request titles and descriptions, commit messages, review
  comments and issue text are always written in English. This applies to interactive sessions and to
  the scheduled VPS runner agents. Code comments and docs keep the language of the surrounding file.

# Architecture

- **Detection layers:** how L1, L2 and L3 work together in Ark Core (MIT) and Ark (AGPL) is fixed in
  [research/architecture/detection-layers.md](research/architecture/detection-layers.md). Read it before
  changing any layer, its promotion or its thresholds. Ark Core and Ark are separate products: keep their
  changes in separate PRs.

# Code rules

These rules apply to every change, from interactive sessions and from the scheduled VPS runner
agents alike. A change that breaks one of them is not done.

- **Tests:** new behaviour ships with at least unit tests, in the module or in the matching
  `rust/tests/` file. A bug fix starts with a regression test that fails without the fix.
- **No dead code:** remove what your change leaves unused — functions, parameters, fields,
  variants, feature branches, unreachable paths, fixtures and docs that nothing references.
- **No obsolete or superfluous code:** remove wrappers that only forward, shims and API variants
  that a new one supersedes (search the whole workspace, the Python bindings and the docs for
  callers first), and comments or docs that no longer hold.
  - **Duplicated logic counts as superfluous.** Before adding a function, look for one that already
    does it. When two places do the same thing, keep one shared implementation instead of adding
    a second copy. A diff that only adds lines where existing code could be reused, merged or
    replaced is not done.
- **L1 must be very fast.** L1 and everything on the way to it (request parsing, text preparation
  and normalization, prefilters, rule matching) is the hot path:
  - compile regexes and automata once (`OnceLock`/`LazyLock`), never per call or per input;
  - give every new rule a literal or structural prefilter (keywords, Aho-Corasick, the `RuleMeta`
    gates) and keep its regex linear and bounded;
  - no avoidable allocation, cloning or re-scan of the whole text inside per-match loops; reuse the
    prepared views (`NativeText`, `MatchText`);
  - no I/O, network or remote model calls and no locks held across a scan on L1; the one
    model-backed L1 detector (`shell_command`, a TF-IDF logistic regression loaded once) stays a
    single in-memory pass, and no further L1 model is added without a measured reason;
  - measure: the `l1-latency` CI job compares the PR with its base; quote its table in the PR. A
    measurable slowdown needs a reason, and the DLP budget (100 KiB p95 ≤ 10 ms) must hold.
- **Fuzzing:** new or changed code that parses or decodes untrusted input (request bodies, configs,
  encoded text views, shell or tool-call parsers, tokenizers) gets a `cargo-fuzz` target in
  `ark-core/fuzz/` or extends one, seeded from its unit tests.
- **Security invariants:** a rule about what a caller may do (key ceilings, categories, levels, gates
  that may only narrow, job ownership) gets a `proptest` property next to its example tests. When the
  worker and the coordinator both apply it, one property checks that they agree.
- **No hidden switches:** turn a feature off with its config key or by removing it, with a test;
  never with a condition that can never be true, a commented-out block, a magic value or a
  `#[allow(clippy::…)]` outside tests and Python bindings.
- **No sleep-polling inside a process:** wait on a channel, condvar, `tokio::sync::Notify` or
  `tokio::time::interval`. A sleep loop is only for cross-process locks and retry back-off, always
  with a deadline and in one shared helper.
- **Model-backed tests:** a test that needs public model files may be `#[ignore]` only if the nightly
  model job runs it; a test that no CI job runs does not count as a test. Tests that need a token or
  GLiNER say so in their `#[ignore]` reason.
- **Services:** a change to a route, auth, ceiling, queue or failure behaviour of `ark-api`, the
  entrypoint or the coordinator extends the compose E2E in `ark-api/deploy/e2e/` to cover it, and
  changes `docs/reference/http-api.md` in the same PR.
