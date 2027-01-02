# ark-core fuzz targets

cargo-fuzz targets for untrusted text. The crate is its own workspace, outside the published crate.

- `l1_scan`: the L1 scan of every native category never fails or panics, and every evidence span lies
  inside the text on char boundaries, also with every space replaced by a non-breaking one.
- `text_views_decode`: fragments are slices of the text, hex and base64 decoding never panic, ROT13
  twice is the identity.
- `shell_segments`: the shell facts of any command (segment parser, heredocs, deobfuscation) never
  panic and survive their JSON document; joining wrapped lines only drops blanks, newlines and
  backslashes.
- `tool_facts_json`: text facts, tool calls and tool facts from any JSON are parsed or refused, never
  a panic; parsed facts survive their canonical document.
- `orca_text`: Orca Sonar Commander's structural features, text parts, cues and markers (its JSON,
  CSV, XML and diff checks included) never panic on any text; features are finite and parts are slices
  of the text.
- `mglinerx_decode`: mGLiNERx's model-free steps (the word splitter, window planning, prompt and
  collation, and the decoding of graph outputs built from the bytes) never panic; words are slices on
  char boundaries, windows cover every word, decoded spans stay inside the window and merged mentions
  never overlap.
- `file_text`: any bytes, and the same bytes as the parts of Office files and as a page of a PDF, give
  their text or are not analysed, never a panic.
- `l1_model_pack`: packed L1 models and their modules (`fasttext_packed`, `fasttext_module`) from any
  bytes are parsed or refused at load, never a panic; a module the model accepts scores without one,
  in its own windows too, and the windows of any text score finite.
- `narrowing`: narrowing any text to its attacks never panics; the result holds no attack and changes only
  the masked bytes.

The Ark crates have their own fuzz crates with the same layout: `ark-distributed-protocol/fuzz`
(`scan_request`: a scan request's `config` and a configured key hash) and `ark-api/fuzz`
(`api_config`: the worker's and the entrypoint's config files from any YAML).

Files in `seeds/<target>/` join the corpus of that target. The nightly `Fuzz` workflow runs each target for 5 minutes and the property tests with
`PROPTEST_CASES=10000`. To run one locally (nightly toolchain and
`cargo install cargo-fuzz --locked`), from `ark-core/`:

```sh
cargo +nightly fuzz run -O --sanitizer none l1_scan -- -max_total_time=60 -timeout=2
```

A crashing input lands in `fuzz/artifacts/<target>/`; pass that file instead of the options to reproduce it.
