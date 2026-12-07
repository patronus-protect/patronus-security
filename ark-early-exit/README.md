# ark-early-exit

CPU inference engine for ModernBERT / mmBERT encoders (for example Wolf Defender and Tiger Guard)
that can stop a text early at chosen layers.

- Loads `config.json` and `model.safetensors` (F32) of a sequence-classification checkpoint. The
  token embedding matrix stays memory-mapped. An fp32 ONNX export converts to that format with
  `onnx_to_safetensors` (example: `early_exit convert-onnx CONFIG MODEL.onnx OUT`).
- Runs the encoder layer by layer: global attention and sliding-window attention as the config
  sets them, rotary positions and the gated GELU MLP. Without an exit it returns the classifier
  logits.
- An `ExitHead` is a logistic classifier on the pooled hidden state after one layer, with an exit
  threshold. `Config::default_exit_layers` puts the exits right after the global-attention layers.
- The input is token ids including the special tokens; tokenization stays with the caller.

```rust
use ark_early_exit::{ExitHead, Model, Outcome};
use std::path::Path;

let mut model = Model::load(Path::new("wolf-defender-small"))?;
model.set_threads(4);
let heads = ExitHead::load_all(Path::new("heads.json"))?;
match model.run(&token_ids, &heads)? {
    Outcome::Exited { layer, decision } => println!("stopped after layer {layer}: {}", decision.positive),
    Outcome::Full { logits } => println!("full model: {logits:?}"),
}
```

License: GPL-3.0-only (see `LICENSE`; commercial terms in `LICENSE-COMMERCIAL.md`).
