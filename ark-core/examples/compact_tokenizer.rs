//! Write the compact `tokenizer.mmbpe` next to each given mmBERT `tokenizer.json`,
//! as a managed model cache does; the nightly model job prepares its test bundles with it.
use patronus_ark_core::assets::mmbert_tokenizer::ensure_mmbert_compact_tokenizer;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let paths: Vec<PathBuf> = std::env::args().skip(1).map(PathBuf::from).collect();
    if paths.is_empty() {
        return Err("usage: compact_tokenizer TOKENIZER_JSON...".into());
    }
    for path in paths {
        let compact = ensure_mmbert_compact_tokenizer("ci", &path)?
            .ok_or_else(|| format!("not an mmBERT tokenizer: {}", path.display()))?;
        println!("{}", compact.display());
    }
    Ok(())
}
