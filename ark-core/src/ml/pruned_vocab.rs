// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed id remap from the shared mmBERT tokenizer to a pruned copy of its vocabulary.
//!
//! Wolf Defender Edge ships the mmBERT tokenizer with its vocabulary pruned to 128k of
//! the 256k tokens (same normaliser, pre-tokeniser and merges, fewer entries). The
//! remap lets a pruned-vocabulary model reuse the shared tokenizer's output: every full
//! id maps to the pruned id of the same token, and a token the pruned vocabulary lacks
//! maps to the pruned tokenizer's own pieces of that token and is counted.
use std::{collections::HashMap, io, path::Path};

use serde::Deserialize;

use super::mmbert_tokenizer::MmbertPairTokenizer;

#[derive(Deserialize)]
struct TokenizerVocab {
    model: VocabModel,
    #[serde(default)]
    added_tokens: Vec<AddedToken>,
}

#[derive(Deserialize)]
struct VocabModel {
    vocab: HashMap<String, u32>,
}

#[derive(Deserialize)]
struct AddedToken {
    id: u32,
    content: String,
}

impl TokenizerVocab {
    fn read(path: &Path) -> io::Result<Self> {
        let file = std::fs::File::open(path)?;
        serde_json::from_reader(io::BufReader::new(file))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn tokens(self) -> HashMap<String, u32> {
        let mut tokens = self.model.vocab;
        tokens.extend(self.added_tokens.into_iter().map(|t| (t.content, t.id)));
        tokens
    }
}

/// Full id → pruned ids, built once when the pruned model loads.
pub struct PrunedVocabRemap {
    /// `ids[starts[full]..starts[full + 1]]` are the pruned ids of full id `full`.
    starts: Vec<u32>,
    ids: Vec<u32>,
    /// Full ids whose token is not in the pruned vocabulary.
    outside: Vec<bool>,
}

impl PrunedVocabRemap {
    /// Build the remap from the full and the pruned `tokenizer.json`. Fails when the
    /// pruned vocabulary is not a subset of the full one, so it is not a pruned copy.
    pub fn build(
        full_json: &Path,
        pruned_json: &Path,
        pruned: &MmbertPairTokenizer,
    ) -> io::Result<Self> {
        let full = TokenizerVocab::read(full_json)?.tokens();
        let pruned_tokens = TokenizerVocab::read(pruned_json)?.tokens();
        if let Some(token) = pruned_tokens
            .keys()
            .find(|token| !full.contains_key(*token))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("pruned token {token:?} is not in the full vocabulary"),
            ));
        }
        Self::from_vocabularies(&full, &pruned_tokens, |token| pruned.piece_ids(token))
    }

    fn from_vocabularies(
        full: &HashMap<String, u32>,
        pruned: &HashMap<String, u32>,
        mut split: impl FnMut(&str) -> Vec<u32>,
    ) -> io::Result<Self> {
        let size = full.values().max().map_or(0, |&id| id as usize + 1);
        let mut tokens = vec![None; size];
        for (token, &id) in full {
            tokens[id as usize] = Some(token.as_str());
        }
        let mut remap = Self {
            starts: Vec::with_capacity(size + 1),
            ids: Vec::with_capacity(size),
            outside: vec![false; size],
        };
        for (id, token) in tokens.into_iter().enumerate() {
            remap.starts.push(remap.ids.len() as u32);
            let token = token.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("full vocabulary has no token for id {id}"),
                )
            })?;
            match pruned.get(token) {
                Some(&pruned_id) => remap.ids.push(pruned_id),
                None => {
                    remap.outside[id] = true;
                    remap.ids.extend(split(token));
                }
            }
        }
        remap.starts.push(remap.ids.len() as u32);
        Ok(remap)
    }

    /// The pruned ids of full id `id` and whether its token is outside the pruned
    /// vocabulary; `None` for an id the full vocabulary does not have.
    pub fn map(&self, id: u32) -> Option<(&[u32], bool)> {
        let id = id as usize;
        let range = *self.starts.get(id)? as usize..*self.starts.get(id + 1)? as usize;
        Some((&self.ids[range], self.outside[id]))
    }

    /// Number of full ids whose token the pruned vocabulary lacks.
    pub fn outside_count(&self) -> usize {
        self.outside.iter().filter(|&&outside| outside).count()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn vocab(tokens: &[(&str, u32)]) -> HashMap<String, u32> {
        tokens.iter().map(|&(t, id)| (t.to_string(), id)).collect()
    }

    #[test]
    fn kept_tokens_map_one_to_one_and_pruned_tokens_split_and_count() {
        let full = vocab(&[("<pad>", 0), ("a", 1), ("b", 2), ("ab", 3), ("▁", 4)]);
        let pruned = vocab(&[("<pad>", 0), ("a", 1), ("b", 2), ("▁", 3)]);
        let remap = PrunedVocabRemap::from_vocabularies(&full, &pruned, |token| {
            token.chars().map(|c| pruned[&c.to_string()]).collect()
        })
        .unwrap();
        assert_eq!(remap.map(0), Some((&[0][..], false)));
        assert_eq!(remap.map(2), Some((&[2][..], false)));
        assert_eq!(remap.map(3), Some((&[1, 2][..], true)));
        assert_eq!(remap.map(4), Some((&[3][..], false)));
        assert_eq!(remap.map(5), None);
        assert_eq!(remap.outside_count(), 1);
    }

    #[test]
    fn a_gap_in_the_full_vocabulary_is_rejected() {
        let full = vocab(&[("a", 0), ("b", 2)]);
        assert!(PrunedVocabRemap::from_vocabularies(&full, &full, |_| Vec::new()).is_err());
    }

    #[test]
    fn a_pruned_vocabulary_with_a_foreign_token_is_rejected() {
        let root = std::env::temp_dir().join(format!("ark-pruned-vocab-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let write = |name: &str, vocab: &str| {
            let path = root.join(name);
            std::fs::write(&path, format!(r#"{{"model":{{"vocab":{vocab}}}}}"#)).unwrap();
            path
        };
        let full = write("full.json", r#"{"a":0,"b":1}"#);
        let pruned = write("pruned.json", r#"{"a":0,"c":1}"#);
        let tokenizer = crate::ml::tokenizer::fixture_tokenizer();
        let error = PrunedVocabRemap::build(&full, &pruned, &tokenizer.0)
            .err()
            .unwrap();
        assert!(error.to_string().contains("\"c\""));
        std::fs::remove_dir_all(root).unwrap();
    }
}
