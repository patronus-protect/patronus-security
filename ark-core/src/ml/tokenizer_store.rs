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

/// A tokenizer file and the markers taken out of it.
type MarkedPath = (PathBuf, Vec<String>);
/// The loaded tokenizer and the ids of the markers taken out of it.
type Marked = (Arc<MmbertPairTokenizer>, Vec<u32>);

#[derive(Default)]
struct MmbertCache {
    by_path: HashMap<MarkedPath, Marked>,
    by_content: HashMap<blake3::Hash, Arc<MmbertPairTokenizer>>,
}

impl TokenizerStore {
    pub fn load_mmbert(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<Arc<MmbertPairTokenizer>, std::io::Error> {
        self.load_mmbert_with_markers(path, &[])
            .map(|(tokenizer, _)| tokenizer)
    }

    /// The tokenizer at `path` without its added tokens `markers`, and their ids in the order
    /// of `markers`. The model that added them inserts the ids itself, and the tokenizer it
    /// extends is the instance of every other model on that tokenizer (mGLiNERx shares Wolf's
    /// mmBERT tokenizer this way). Text that spells a marker is tokenized as plain text.
    pub fn load_mmbert_with_markers(
        &self,
        path: impl AsRef<Path>,
        markers: &[&str],
    ) -> Result<Marked, std::io::Error> {
        let path = canonical_or_owned(path.as_ref());
        let key = (
            path,
            markers.iter().map(|marker| marker.to_string()).collect(),
        );
        let mut cache = self
            .mmbert_cache
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some((tok, ids)) = cache.by_path.get(&key) {
            return Ok((Arc::clone(tok), ids.clone()));
        }
        let path = &key.0;
        let bytes = if path.extension().is_some_and(|ext| ext == "json") {
            crate::assets::mmbert_tokenizer::compact_tokenizer_bytes(path)
                .map_err(|error| std::io::Error::other(error.to_string()))?
        } else {
            std::fs::read(path)?
        };
        let (bytes, ids) = if markers.is_empty() {
            (bytes, Vec::new())
        } else {
            super::mmbert_tokenizer::without_added_tokens(&bytes, markers)?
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
        cache.by_path.insert(key, (Arc::clone(&tok), ids.clone()));
        Ok((tok, ids))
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

    /// `fixture` with the added tokens `markers` appended, ids from `first` on.
    fn with_markers(fixture: &[u8], markers: &[&str], first: u32) -> Vec<u8> {
        let (base, _) = super::super::mmbert_tokenizer::without_added_tokens(fixture, &[]).unwrap();
        assert_eq!(base, fixture);
        // The added tokens are the last section: bump their count and append the markers.
        let chars = 8 + 12;
        let read = |offset: usize| {
            u32::from_le_bytes(fixture[offset..offset + 4].try_into().unwrap()) as usize
        };
        let merges = chars + 4 + 8 * read(chars) + 4 * 256;
        let added = merges + 4 + 16 * read(merges);
        let mut bytes = fixture.to_vec();
        bytes[added..added + 4]
            .copy_from_slice(&((read(added) + markers.len()) as u32).to_le_bytes());
        for (id, marker) in (first..).zip(markers) {
            bytes.extend_from_slice(&id.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&(marker.len() as u32).to_le_bytes());
            bytes.extend_from_slice(marker.as_bytes());
        }
        bytes
    }

    #[test]
    fn a_tokenizer_with_its_own_markers_shares_the_instance_it_extends() {
        let fixture = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tokenizer.mmbpe"),
        )
        .unwrap();
        let root =
            std::env::temp_dir().join(format!("ark-tokenizer-markers-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let (plain, marked) = (root.join("wolf.mmbpe"), root.join("mglinerx.mmbpe"));
        std::fs::write(&plain, &fixture).unwrap();
        std::fs::write(
            &marked,
            with_markers(&fixture, &["<<ENT>>", "<<SEP>>"], 900),
        )
        .unwrap();

        let store = TokenizerStore::default();
        let wolf = store.load_mmbert(&plain).unwrap();
        let (mglinerx, ids) = store
            .load_mmbert_with_markers(&marked, &["<<SEP>>", "<<ENT>>"])
            .unwrap();
        assert!(Arc::ptr_eq(&wolf, &mglinerx));
        assert_eq!(ids, [901, 900]);
        // Text that spells a marker is plain text for the shared tokenizer.
        assert!(mglinerx
            .encode_window("a <<ENT>> b")
            .iter()
            .all(|token| token.id < 900));
        // The same file loaded whole keeps its markers, as another tokenizer.
        let whole = store.load_mmbert(&marked).unwrap();
        assert!(!Arc::ptr_eq(&wolf, &whole));
        assert_eq!(
            store
                .load_mmbert_with_markers(&marked, &["<<SEP>>", "<<ENT>>"])
                .unwrap()
                .1,
            [901, 900]
        );

        let missing = store
            .load_mmbert_with_markers(&plain, &["<<ENT>>"])
            .err()
            .unwrap();
        assert!(
            missing.to_string().contains("no added token <<ENT>>"),
            "{missing}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    proptest::proptest! {
        /// Markers come out of any bytes or are refused, never a panic; out, the bytes are the
        /// tokenizer they extend, shorter by exactly the markers' entries.
        #[test]
        fn markers_come_out_of_any_bytes_or_are_refused(
            flips in proptest::collection::vec((0usize..4096, proptest::prelude::any::<u8>()), 0..4),
            cut in 0usize..64,
            first in 0u32..1_000_000,
        ) {
            use super::super::mmbert_tokenizer::without_added_tokens;
            const MARKERS: [&str; 2] = ["<<ENT>>", "<<SEP>>"];
            let fixture = std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tokenizer.mmbpe"),
            )
            .unwrap();
            let marked = with_markers(&fixture, &MARKERS, first);
            let (plain, ids) = without_added_tokens(&marked, &MARKERS).unwrap();
            proptest::prop_assert_eq!(&plain, &fixture);
            proptest::prop_assert_eq!(ids, vec![first, first + 1]);

            let mut bytes = marked;
            for (at, value) in flips {
                let at = at % bytes.len();
                bytes[at] = value;
            }
            bytes.truncate(bytes.len().saturating_sub(cut));
            if let Ok((plain, ids)) = without_added_tokens(&bytes, &MARKERS) {
                let entries: usize = MARKERS.iter().map(|marker| 12 + marker.len()).sum();
                proptest::prop_assert_eq!(ids.len(), MARKERS.len());
                proptest::prop_assert_eq!(plain.len() + entries, bytes.len());
                proptest::prop_assert!(without_added_tokens(&plain, &MARKERS[..1]).is_err());
            }
        }
    }
}
