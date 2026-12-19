# ark-core fuzz targets

cargo-fuzz targets for untrusted text. The crate is its own workspace, outside the published crate.

- `l1_scan`: the L1 scan of every native category never fails or panics, and every evidence span lies
  inside the text on char boundaries.
- `text_views_decode`: fragments are slices of the text, hex and base64 decoding never panic, ROT13
  twice is the identity.

The nightly `Fuzz` workflow runs each target for 5 minutes. To run one locally (nightly toolchain and
`cargo install cargo-fuzz --locked`), from `ark-core/`:

```sh
cargo +nightly fuzz run -O --sanitizer none l1_scan -- -max_total_time=60 -timeout=2
```

A crashing input lands in `fuzz/artifacts/<target>/`; pass that file instead of the options to reproduce it.
