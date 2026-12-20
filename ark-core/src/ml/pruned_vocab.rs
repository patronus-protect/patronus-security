// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed id remap from the shared mmBERT tokenizer to a pruned copy of its vocabulary.
//!
//! Wolf Defender Edge ships the mmBERT tokenizer with its vocabulary pruned to 128k of
//! the 256k tokens (same normaliser, pre-tokeniser and added tokens; a subset of the
//! vocabulary and merges). Both tokenizers split a text into the same pieces (one per
//! metaspace) and run BPE on each piece alone, so the pruned tokenization of a text is
//! the pruned BPE of each piece of the shared tokenization. The remap gives a piece
//! that is one shared token the pruned tokenizer also keeps whole its pruned id from a
//! table built once at load; any other piece is re-joined from its shared tokens and
//! merged with the pruned merges (cached per piece). The result equals the pruned
//! tokenizer's own ids for every text; tokens outside the pruned vocabulary are counted.
use std::{collections::HashMap, io, ops::Range, path::Path};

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
        serde_json::from_slice(&std::fs::read(path)?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

/// One full-vocabulary token as the remap sees it.
#[derive(Clone, Copy, Default)]
struct Entry {
    /// Pruned id of the same token, `NONE` when the pruned vocabulary lacks it.
    pruned: u32,
    /// The token alone is a piece the pruned tokenizer encodes as `pruned`.
    whole: bool,
    /// The token begins a piece (it starts with the metaspace).
    starts_piece: bool,
    /// An added (special) token: never part of a piece.
    added: bool,
}

const NONE: u32 = u32::MAX;
/// Leads a cached remap file; a format change gets a new magic.
const CACHE_MAGIC: &[u8; 8] = b"ARKREMP1";
const METASPACE: char = '▁';

/// Full id → pruned ids, built once when the pruned model loads.
pub struct PrunedVocabRemap {
    entries: Vec<Entry>,
    /// `text[text_starts[full]..text_starts[full + 1]]` are the normalised bytes of a
    /// full token (one byte for a byte-fallback token).
    text_starts: Vec<u32>,
    text: Vec<u8>,
}

impl PrunedVocabRemap {
    /// Build the remap from the full and the pruned `tokenizer.json`. Fails when the
    /// pruned vocabulary is not a subset of the full one or the added tokens differ,
    /// so it is not a pruned copy.
    pub fn build(
        full_json: &Path,
        pruned_json: &Path,
        pruned: &MmbertPairTokenizer,
    ) -> io::Result<Self> {
        let (full, pruned_vocab) = std::thread::scope(|scope| {
            let full = scope.spawn(|| TokenizerVocab::read(full_json));
            let pruned_vocab = TokenizerVocab::read(pruned_json);
            (
                full.join()
                    .map_err(|_| worker_panicked())
                    .and_then(|full| full),
                pruned_vocab,
            )
        });
        let (full, pruned_vocab) = (full?, pruned_vocab?);
        let mut full_added: Vec<&str> = full
            .added_tokens
            .iter()
            .map(|t| t.content.as_str())
            .collect();
        let mut pruned_added: Vec<&str> = pruned_vocab
            .added_tokens
            .iter()
            .map(|t| t.content.as_str())
            .collect();
        full_added.sort_unstable();
        pruned_added.sort_unstable();
        if full_added != pruned_added {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pruned added tokens differ from the full ones",
            ));
        }
        let pruned_tokens: HashMap<&str, u32> = pruned_vocab
            .model
            .vocab
            .iter()
            .map(|(token, &id)| (token.as_str(), id))
            .chain(
                pruned_vocab
                    .added_tokens
                    .iter()
                    .map(|t| (t.content.as_str(), t.id)),
            )
            .collect();
        if let Some(token) = pruned_tokens.keys().find(|token| {
            !full.model.vocab.contains_key(**token)
                && !full.added_tokens.iter().any(|t| t.content == **token)
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("pruned token {token:?} is not in the full vocabulary"),
            ));
        }
        let added: Vec<(&str, u32)> = full
            .added_tokens
            .iter()
            .map(|t| (t.content.as_str(), t.id))
            .collect();
        Self::from_vocabularies(&full.model.vocab, &added, &pruned_tokens, |piece| {
            pruned.piece_ids_uncached(piece)
        })
    }

    fn from_vocabularies(
        full: &HashMap<String, u32>,
        added: &[(&str, u32)],
        pruned: &HashMap<&str, u32>,
        encode_piece: impl Fn(&str) -> Vec<u32> + Sync,
    ) -> io::Result<Self> {
        let size = full
            .values()
            .chain(added.iter().map(|(_, id)| id))
            .max()
            .map_or(0, |&id| id as usize + 1);
        let mut tokens = vec![None; size];
        for (token, &id) in full {
            tokens[id as usize] = Some((token.as_str(), false));
        }
        for &(token, id) in added {
            tokens[id as usize] = Some((token, true));
        }
        // A token is whole when the pruned BPE keeps it as one piece; that check runs
        // once per candidate at load, spread over the cores.
        let candidates: Vec<(usize, &str, u32)> = tokens
            .iter()
            .enumerate()
            .filter_map(|(id, token)| {
                let (token, false) = (*token)? else {
                    return None;
                };
                let pruned_id = *pruned.get(token)?;
                token
                    .starts_with(METASPACE)
                    .then_some((id, token, pruned_id))
            })
            .collect();
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        let mut whole = vec![false; size];
        std::thread::scope(|scope| {
            let encode_piece = &encode_piece;
            let parts: Vec<_> = candidates
                .chunks(candidates.len().div_ceil(workers).max(1))
                .map(|part| {
                    scope.spawn(move || {
                        part.iter()
                            .filter(|(_, token, pruned_id)| encode_piece(token) == [*pruned_id])
                            .map(|&(id, ..)| id)
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            for part in parts {
                for id in part.join().map_err(|_| worker_panicked())? {
                    whole[id] = true;
                }
            }
            Ok::<_, io::Error>(())
        })?;
        let mut remap = Self {
            entries: Vec::with_capacity(size),
            text_starts: Vec::with_capacity(size + 1),
            text: Vec::new(),
        };
        for (id, token) in tokens.into_iter().enumerate() {
            remap.text_starts.push(remap.text.len() as u32);
            let (token, is_added) = token.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("full vocabulary has no token for id {id}"),
                )
            })?;
            let pruned_id = pruned.get(token).copied().unwrap_or(NONE);
            let starts_piece = token.starts_with(METASPACE);
            match byte_fallback(token) {
                Some(byte) if !is_added => remap.text.push(byte),
                _ => remap.text.extend_from_slice(token.as_bytes()),
            }
            remap.entries.push(Entry {
                pruned: pruned_id,
                whole: is_added || whole[id],
                starts_piece,
                added: is_added,
            });
        }
        remap.text_starts.push(remap.text.len() as u32);
        Ok(remap)
    }

    /// The remap cached next to `pruned_json` (`*.remap`) for exactly these two files,
    /// else [`Self::build`] and cache it there, so a later load skips parsing both
    /// tokenizers. A cache that cannot be written only costs the next load a rebuild.
    pub fn load_or_build(
        full_json: &Path,
        pruned_json: &Path,
        pruned: &MmbertPairTokenizer,
    ) -> io::Result<Self> {
        let digest = |path: &Path| {
            crate::assets::compact_tokenizer::file_blake3(path)
                .map_err(|error| io::Error::other(error.to_string()))
        };
        let key = format!("{}{}", digest(full_json)?, digest(pruned_json)?);
        let cache = pruned_json.with_extension("remap");
        if let Some(remap) = std::fs::read(&cache)
            .ok()
            .and_then(|bytes| Self::decode(&bytes, &key))
        {
            return Ok(remap);
        }
        let remap = Self::build(full_json, pruned_json, pruned)?;
        let staged = cache.with_extension(format!("remap.{}", std::process::id()));
        if let Err(error) = std::fs::write(&staged, remap.encode(&key))
            .and_then(|()| std::fs::rename(&staged, &cache))
        {
            let _ = std::fs::remove_file(&staged);
            log::debug!(
                "pruned vocabulary remap not cached at {}: {error}",
                cache.display()
            );
        }
        Ok(remap)
    }

    /// `CACHE_MAGIC`, the key, the entry count, then per entry the pruned id and flags,
    /// the text offsets and the text; integers little-endian.
    fn encode(&self, key: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            CACHE_MAGIC.len() + key.len() + 13 + self.entries.len() * 9 + self.text.len(),
        );
        out.extend_from_slice(CACHE_MAGIC);
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.pruned.to_le_bytes());
            out.push(
                u8::from(entry.whole)
                    | u8::from(entry.starts_piece) << 1
                    | u8::from(entry.added) << 2,
            );
        }
        for start in &self.text_starts {
            out.extend_from_slice(&start.to_le_bytes());
        }
        out.extend_from_slice(&self.text);
        out
    }

    /// The remap [`Self::encode`] wrote for `key`; `None` for another key or a damaged file.
    fn decode(bytes: &[u8], key: &str) -> Option<Self> {
        let mut rest = bytes.strip_prefix(CACHE_MAGIC.as_slice())?;
        let mut take = |n: usize| {
            let (head, tail) = rest.split_at_checked(n)?;
            rest = tail;
            Some(head)
        };
        let key_len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        if take(key_len)? != key.as_bytes() {
            return None;
        }
        let count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let entries = take(count.checked_mul(5)?)?
            .as_chunks::<5>()
            .0
            .iter()
            .map(|chunk| Entry {
                pruned: u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                whole: chunk[4] & 1 != 0,
                starts_piece: chunk[4] & 2 != 0,
                added: chunk[4] & 4 != 0,
            })
            .collect();
        let text_starts: Vec<u32> = take(count.checked_add(1)?.checked_mul(4)?)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&chunk| u32::from_le_bytes(chunk))
            .collect();
        let text = rest.to_vec();
        let ordered = text_starts.windows(2).all(|pair| pair[0] <= pair[1]);
        (ordered
            && text_starts.first() == Some(&0)
            && text_starts.last() == Some(&(text.len() as u32)))
        .then_some(Self {
            entries,
            text_starts,
            text,
        })
    }

    /// Number of full ids whose token is not in the pruned vocabulary.
    pub fn outside_count(&self) -> usize {
        self.entries.iter().filter(|e| e.pruned == NONE).count()
    }

    fn entry(&self, id: u32) -> Result<Entry, String> {
        self.entries
            .get(id as usize)
            .copied()
            .ok_or_else(|| format!("token id {id} outside the shared vocabulary"))
    }

    fn token_text(&self, id: u32) -> &[u8] {
        let id = id as usize;
        &self.text[self.text_starts[id] as usize..self.text_starts[id + 1] as usize]
    }
}

fn worker_panicked() -> io::Error {
    io::Error::other("pruned vocabulary remap worker panicked")
}

/// The byte of a byte-fallback token such as `<0x0A>`.
fn byte_fallback(token: &str) -> Option<u8> {
    let hex = token.strip_prefix("<0x")?.strip_suffix('>')?;
    (hex.len() == 2).then(|| u8::from_str_radix(hex, 16).ok())?
}

/// Counters of one remapped scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemapStats {
    /// Shared tokens whose token the pruned vocabulary lacks.
    pub outside_tokens: u64,
    /// Pieces merged again with the pruned merges (not one kept token).
    pub merged_pieces: u64,
}

/// Turns the shared tokenizer's id stream into the pruned tokenizer's, one piece at a time.
/// Each pruned id carries the bytes of the text its piece covers.
pub struct PieceRemapper<'a> {
    remap: &'a PrunedVocabRemap,
    pruned: &'a MmbertPairTokenizer,
    piece: Vec<u32>,
    piece_bytes: Range<usize>,
    text: Vec<u8>,
    pub stats: RemapStats,
}

impl<'a> PieceRemapper<'a> {
    pub fn new(remap: &'a PrunedVocabRemap, pruned: &'a MmbertPairTokenizer) -> Self {
        Self {
            remap,
            pruned,
            piece: Vec::new(),
            piece_bytes: 0..0,
            text: Vec::new(),
            stats: RemapStats::default(),
        }
    }

    /// Feed the next shared id and the bytes it covers; pruned ids of finished pieces go
    /// to `visitor` with their piece's bytes.
    pub fn push(
        &mut self,
        id: u32,
        bytes: Range<usize>,
        visitor: &mut impl FnMut(u32, Range<usize>) -> Result<(), String>,
    ) -> Result<(), String> {
        let entry = self.remap.entry(id)?;
        if entry.added {
            self.finish(visitor)?;
            return visitor(entry.pruned, bytes);
        }
        if entry.starts_piece {
            self.finish(visitor)?;
        }
        self.stats.outside_tokens += u64::from(entry.pruned == NONE);
        self.piece_bytes = if self.piece.is_empty() {
            bytes
        } else {
            self.piece_bytes.start..bytes.end
        };
        self.piece.push(id);
        Ok(())
    }

    /// Flush the open piece.
    pub fn finish(
        &mut self,
        visitor: &mut impl FnMut(u32, Range<usize>) -> Result<(), String>,
    ) -> Result<(), String> {
        let bytes = self.piece_bytes.clone();
        match self.piece[..] {
            [] => return Ok(()),
            [id] if self.remap.entries[id as usize].whole => {
                self.piece.clear();
                return visitor(self.remap.entries[id as usize].pruned, bytes);
            }
            _ => {}
        }
        self.text.clear();
        for &id in &self.piece {
            self.text.extend_from_slice(self.remap.token_text(id));
        }
        self.piece.clear();
        self.stats.merged_pieces += 1;
        let piece = std::str::from_utf8(&self.text).map_err(|e| e.to_string())?;
        self.pruned
            .piece_ids(piece)
            .into_iter()
            .try_for_each(|id| visitor(id, bytes.clone()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn vocab(tokens: &[(&str, u32)]) -> HashMap<String, u32> {
        tokens.iter().map(|&(t, id)| (t.to_string(), id)).collect()
    }

    fn remap_ids(
        remap: &PrunedVocabRemap,
        pruned: &MmbertPairTokenizer,
        ids: &[u32],
    ) -> (Vec<u32>, RemapStats) {
        let mut remapper = PieceRemapper::new(remap, pruned);
        let mut out = Vec::new();
        let mut visitor = |id, _| {
            out.push(id);
            Ok(())
        };
        for &id in ids {
            remapper.push(id, 0..0, &mut visitor).unwrap();
        }
        remapper.finish(&mut visitor).unwrap();
        (out, remapper.stats)
    }

    #[test]
    fn kept_whole_tokens_map_by_table_and_other_pieces_merge_again() {
        let full = vocab(&[
            ("<pad>", 0),
            ("a", 1),
            ("b", 2),
            ("ab", 3),
            ("▁", 4),
            ("▁a", 5),
            ("<0x41>", 6),
        ]);
        let pruned: HashMap<&str, u32> = [("<pad>", 0), ("a", 1), ("b", 2), ("▁", 3), ("▁a", 4)]
            .into_iter()
            .collect();
        let added = [("<pad>", 0)];
        let encoded = std::sync::Mutex::new(Vec::new());
        let remap = PrunedVocabRemap::from_vocabularies(&full, &added, &pruned, |piece| {
            encoded.lock().unwrap().push(piece.to_string());
            match piece {
                "▁a" => vec![4],
                _ => vec![3],
            }
        })
        .unwrap();
        let mut encoded = encoded.into_inner().unwrap();
        encoded.sort();
        assert_eq!(encoded, ["▁", "▁a"]);
        assert_eq!(remap.outside_count(), 2);
        // The cached form decodes to the same remap, only for its own key and length.
        let bytes = remap.encode("key");
        let cached = PrunedVocabRemap::decode(&bytes, "key").unwrap();
        assert_eq!(cached.encode("key"), bytes);
        assert!(PrunedVocabRemap::decode(&bytes, "other").is_none());
        assert!(PrunedVocabRemap::decode(&bytes[..bytes.len() - 1], "key").is_none());
        assert!(remap.entries[0].added && remap.entries[0].whole);
        assert!(remap.entries[5].whole && remap.entries[5].starts_piece);
        assert!(!remap.entries[1].whole && !remap.entries[1].starts_piece);
        assert_eq!(remap.token_text(6), b"A");
        assert_eq!(remap.token_text(3), b"ab");
    }

    /// Edge's ids through the shared tokenizer and the remap equal Edge's own ids on
    /// every golden, token for token.
    #[test]
    #[ignore = "requires PATRONUS_TEST_MMBERT_TOKENIZER_JSON and ARK_WOLF_EDGE_BUNDLE"]
    fn the_remap_reproduces_the_pruned_tokenizer_on_the_goldens() {
        let var = |name| std::path::PathBuf::from(std::env::var_os(name).unwrap());
        let full_json = var("PATRONUS_TEST_MMBERT_TOKENIZER_JSON");
        let edge = var("ARK_WOLF_EDGE_BUNDLE");
        // The compact files next to both, converted as a managed model cache does.
        let compact = |json: &Path| {
            let path =
                crate::assets::mmbert_tokenizer::ensure_mmbert_compact_tokenizer("test", json)
                    .unwrap()
                    .expect("an mmBERT tokenizer");
            MmbertPairTokenizer::from_file(&path).unwrap()
        };
        let full = compact(&full_json);
        let pruned = compact(&edge.join("tokenizer.json"));
        let remap =
            PrunedVocabRemap::build(&full_json, &edge.join("tokenizer.json"), &pruned).unwrap();
        let goldens = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../python/patronus_ark/benchmark_data/threat_l1.jsonl"),
        )
        .unwrap();
        let (mut texts, mut tokens, mut differ, mut stats) = (0, 0, 0, RemapStats::default());
        for line in goldens.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let text = row["text"].as_str().unwrap();
            let ids = |tokenizer: &MmbertPairTokenizer| {
                let mut ids = Vec::new();
                tokenizer
                    .visit_tokens(text, |token| {
                        ids.push(token.id);
                        Ok(())
                    })
                    .unwrap();
                ids
            };
            let shared = ids(&full);
            let (remapped, scan) = remap_ids(&remap, &pruned, &shared);
            texts += 1;
            tokens += shared.len();
            differ += usize::from(remapped != ids(&pruned));
            stats.outside_tokens += scan.outside_tokens;
            stats.merged_pieces += scan.merged_pieces;
        }
        eprintln!(
            "{texts} goldens, {tokens} shared tokens, {differ} id sequences differ, {stats:?}, \
             {} of the full ids outside",
            remap.outside_count()
        );
        assert_eq!(differ, 0);
    }

    #[test]
    fn a_gap_in_the_full_vocabulary_is_rejected() {
        let full = vocab(&[("a", 0), ("b", 2)]);
        let pruned: HashMap<&str, u32> = HashMap::new();
        assert!(PrunedVocabRemap::from_vocabularies(&full, &[], &pruned, |_| Vec::new()).is_err());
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
