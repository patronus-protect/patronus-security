// SPDX-License-Identifier: MIT OR Apache-2.0
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use super::mmbert_tokenizer::MmbertPairTokenizer;

static GLOBAL_TOKENIZER_STORE: OnceLock<TokenizerStore> = OnceLock::new();

pub fn global_tokenizer_store() -> &'static TokenizerStore {
    GLOBAL_TOKENIZER_STORE.get_or_init(TokenizerStore::default)
}

/// One tokenizer instance per process for each distinct tokenizer: a file is found by
/// path, and a copy at another path with the same content shares the loaded instance.
#[derive(Default)]
pub struct TokenizerStore {
    mmbert_cache: Mutex<MmbertCache>,
}

#[derive(Default)]
struct MmbertCache {
    by_path: HashMap<PathBuf, Arc<MmbertPairTokenizer>>,
    by_content: HashMap<blake3::Hash, Arc<MmbertPairTokenizer>>,
}

impl TokenizerStore {
    pub fn load_mmbert(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<Arc<MmbertPairTokenizer>, std::io::Error> {
        let path = canonical_or_owned(path.as_ref());
        let mut cache = self
            .mmbert_cache
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(tok) = cache.by_path.get(&path) {
            return Ok(Arc::clone(tok));
        }
        let bytes = if path.extension().is_some_and(|ext| ext == "json") {
            crate::assets::mmbert_tokenizer::compact_tokenizer_bytes(&path)
                .map_err(|error| std::io::Error::other(error.to_string()))?
        } else {
            std::fs::read(&path)?
        };
        let fingerprint = blake3::hash(&bytes);
        let tok = match cache.by_content.get(&fingerprint) {
            Some(tok) => Arc::clone(tok),
            None => {
                let tok = Arc::new(MmbertPairTokenizer::from_bytes(&bytes)?);
                cache.by_content.insert(fingerprint, Arc::clone(&tok));
                tok
            }
        };
        cache.by_path.insert(path, Arc::clone(&tok));
        Ok(tok)
    }
}

fn canonical_or_owned(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn byte_identical_tokenizers_at_different_paths_share_one_instance() {
        let fixture = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tokenizer.mmbpe"),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!("ark-tokenizer-store-{}", std::process::id()));
        let (first, second) = (
            root.join("l2/tokenizer.mmbpe"),
            root.join("l3/tokenizer.mmbpe"),
        );
        for path in [&first, &second] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, &fixture).unwrap();
        }
        let store = TokenizerStore::default();
        let a = store.load_mmbert(&first).unwrap();
        let b = store.load_mmbert(&second).unwrap();
        assert!(Arc::ptr_eq(&a, &b));

        let mut other = fixture;
        let last = other.len() - 1;
        other[last] ^= 1;
        std::fs::write(&second, &other).unwrap();
        let fresh = TokenizerStore::default();
        let a = fresh.load_mmbert(&first).unwrap();
        let b = fresh.load_mmbert(&second);
        assert!(b.map_or(true, |b| !Arc::ptr_eq(&a, &b)));
        std::fs::remove_dir_all(root).unwrap();
    }
}
