# ark-core fuzz targets

cargo-fuzz targets for the inputs ark-core reads from untrusted text. The crate is its own
workspace: it is not built by `cargo build --workspace` and is not part of the published crate.

| Target | Checks |
|---|---|
| `l1_scan` | The L1 scan of every native category on any text: no error or panic, every evidence span inside the text and on char boundaries, no input slower than 2 s. |
| `dlp_decoded_view` | The DLP decoded view (base64 and base64url runs): every range of the view maps back inside the text, on char boundaries. |
| `text_views_decode` | The text-view decoders: fragments are slices of the text, hex and base64 decoding never panic, ROT13 twice is the identity. |

Fuzzing needs the nightly toolchain and cargo-fuzz (`cargo install cargo-fuzz --locked`); the
repository's pinned toolchain stays as it is. `scripts/fuzz.py` runs every step:

```sh
python3 scripts/fuzz.py seed             # seed corpus from golden texts and unit-test strings
python3 scripts/fuzz.py build            # build every target
python3 scripts/fuzz.py run --seconds 300 [--target l1_scan]
```

A crashing input lands in `ark-core/fuzz/artifacts/<target>/`; reproduce it with
`cargo +nightly fuzz run -O --sanitizer none <target> <file>` from `ark-core/`.
