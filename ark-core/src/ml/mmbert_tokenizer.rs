// SPDX-License-Identifier: MIT OR Apache-2.0
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashMap},
    io,
    ops::Range,
    path::Path,
    sync::Mutex,
};

const MAGIC: &[u8; 8] = b"MMBPE\0\x01\0";
const PIECE_CACHE_MAX_ENTRIES: usize = 65_536;
const PIECE_CACHE_MAX_BYTES: usize = 96;

#[derive(Clone)]
struct AddedToken {
    id: u32,
    content: String,
    lstrip: bool,
}

#[derive(Clone, Copy)]
struct Merge {
    rank: u32,
    output: u32,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct MergeCandidate {
    rank: u32,
    index: usize,
    output: u32,
    left: u32,
    right: u32,
}

impl Ord for MergeCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .rank
            .cmp(&self.rank)
            .then_with(|| other.index.cmp(&self.index))
    }
}

impl PartialOrd for MergeCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedToken {
    pub id: u32,
    pub start: usize,
    pub end: usize,
}

pub struct MmbertPairTokenizer {
    chars: HashMap<char, u32>,
    bytes: [u32; 256],
    merges: HashMap<u64, Merge>,
    added: Vec<AddedToken>,
    added_matcher: AhoCorasick,
    bos: u32,
    eos: u32,
    unknown: u32,
    piece_cache: Mutex<HashMap<String, Vec<EncodedToken>>>,
    pub fingerprint: blake3::Hash,
    #[cfg(any(test, feature = "test-util"))]
    pub encoded_windows: Mutex<Vec<usize>>,
}

impl MmbertPairTokenizer {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        Self::from_bytes(&std::fs::read(path)?)
    }

    pub(crate) fn from_bytes(data: &[u8]) -> io::Result<Self> {
        let fingerprint = blake3::hash(data);
        let layout = Layout::parse(data)?;
        let chars = layout
            .chars
            .as_chunks::<8>()
            .0
            .iter()
            .map(|entry| {
                let value = char::from_u32(le_u32(&entry[..4])).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid character")
                })?;
                Ok((value, le_u32(&entry[4..])))
            })
            .collect::<io::Result<HashMap<_, _>>>()?;
        let mut bytes = [0; 256];
        for (id, entry) in bytes.iter_mut().zip(layout.bytes.as_chunks::<4>().0) {
            *id = le_u32(entry);
        }
        let mut merges = HashMap::with_capacity(layout.merges.len() / 16);
        for entry in layout.merges.as_chunks::<16>().0 {
            merges
                .entry(pair_key(le_u32(&entry[..4]), le_u32(&entry[4..8])))
                .or_insert(Merge {
                    output: le_u32(&entry[8..12]),
                    rank: le_u32(&entry[12..]),
                });
        }
        let added = layout
            .added
            .iter()
            .map(|token| {
                Ok(AddedToken {
                    id: token.id,
                    content: String::from_utf8(token.content.to_vec())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
                    lstrip: token.lstrip,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let (bos, eos, unknown) = (layout.bos, layout.eos, layout.unknown);
        let added_matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(added.iter().map(|token| token.content.as_str()))
            .map_err(io::Error::other)?;
        Ok(Self {
            chars,
            bytes,
            merges,
            added,
            added_matcher,
            bos,
            eos,
            unknown,
            piece_cache: Mutex::new(HashMap::new()),
            fingerprint,
            #[cfg(any(test, feature = "test-util"))]
            encoded_windows: Mutex::new(Vec::new()),
        })
    }

    pub fn bos(&self) -> u32 {
        self.bos
    }

    pub fn eos(&self) -> u32 {
        self.eos
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn encode_with_special_tokens(&self, text: &str, specials: bool) -> Vec<u32> {
        let mut ids = Vec::new();
        if specials {
            ids.push(self.bos);
        }
        for (_, window) in super::tokenizer::text_windows(text) {
            ids.extend(self.encode_window(window).into_iter().map(|token| token.id));
        }
        if specials {
            ids.push(self.eos);
        }
        ids
    }

    pub fn encode_window(&self, text: &str) -> Vec<EncodedToken> {
        assert!(text.len() <= super::tokenizer::TEXT_WINDOW_BYTES);
        #[cfg(any(test, feature = "test-util"))]
        self.encoded_windows.lock().unwrap().push(text.len());
        let mut tokens = Vec::new();
        let mut previous = 0;
        for matched in self.added_matcher.find_iter(text) {
            let token = &self.added[matched.pattern().as_usize()];
            let start = if token.lstrip {
                whitespace_start(&text[..matched.start()]).max(previous)
            } else {
                matched.start()
            };
            self.encode_plain(&text[previous..start], previous, &mut tokens);
            tokens.push(EncodedToken {
                id: token.id,
                start,
                end: matched.end(),
            });
            previous = matched.end();
        }
        self.encode_plain(&text[previous..], previous, &mut tokens);
        tokens
    }

    /// Stream exactly the full-text mmBPE tokenization without materializing a document's tokens.
    /// An individual unsplittable BPE piece is limited to TEXT_WINDOW_BYTES; crossing
    /// that limit is an error, never an arbitrary re-tokenization boundary.
    pub fn visit_tokens(
        &self,
        text: &str,
        mut visitor: impl FnMut(EncodedToken) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut previous = 0;
        for matched in self.added_matcher.find_iter(text) {
            let token = &self.added[matched.pattern().as_usize()];
            let start = if token.lstrip {
                whitespace_start(&text[..matched.start()]).max(previous)
            } else {
                matched.start()
            };
            self.visit_plain(&text[previous..start], previous, &mut visitor)?;
            visitor(EncodedToken {
                id: token.id,
                start,
                end: matched.end(),
            })?;
            previous = matched.end();
        }
        self.visit_plain(&text[previous..], previous, &mut visitor)
    }

    fn visit_plain(
        &self,
        text: &str,
        base: usize,
        visitor: &mut impl FnMut(EncodedToken) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut start = 0;
        for (index, value) in text.char_indices() {
            if matches!(value, ' ' | '▁') && index > start {
                self.visit_piece(&text[start..index], base + start, visitor)?;
                start = index;
            }
        }
        self.visit_piece(&text[start..], base + start, visitor)
    }

    fn visit_piece(
        &self,
        text: &str,
        base: usize,
        visitor: &mut impl FnMut(EncodedToken) -> Result<(), String>,
    ) -> Result<(), String> {
        if text.len() > super::tokenizer::TEXT_WINDOW_BYTES {
            return Err("Wolf tokenizer piece exceeds 128 KiB; input was not truncated".into());
        }
        let mut tokens = Vec::new();
        self.encode_plain(text, base, &mut tokens);
        for token in tokens {
            visitor(token)?;
        }
        Ok(())
    }

    fn encode_plain(&self, text: &str, base: usize, output: &mut Vec<EncodedToken>) {
        if text.is_empty() {
            return;
        }
        // Keep source alignment through the metaspace transformation. A virtual
        // leading metaspace consumes no source bytes; byte fallback tokens share
        // the original character's span, including when a chunk splits it.
        let mut normalized = String::new();
        let mut alignment = Vec::new();
        if !text.starts_with([' ', '▁']) {
            normalized.push('▁');
            alignment.extend(std::iter::repeat_n((0, 0), '▁'.len_utf8()));
        }
        for (start, value) in text.char_indices() {
            let normalized_value = if value == ' ' { '▁' } else { value };
            normalized.push(normalized_value);
            alignment.extend(std::iter::repeat_n(
                (start, start + value.len_utf8()),
                normalized_value.len_utf8(),
            ));
        }
        let mut start = 0;
        for (index, value) in normalized.char_indices() {
            if value == '▁' && index > start {
                self.append_piece(
                    &normalized[start..index],
                    &alignment[start..index],
                    base,
                    output,
                );
                start = index;
            }
        }
        self.append_piece(&normalized[start..], &alignment[start..], base, output);
    }

    fn append_piece(
        &self,
        piece: &str,
        alignment: &[(usize, usize)],
        base: usize,
        output: &mut Vec<EncodedToken>,
    ) {
        let tokens = self.encode_piece(piece);
        output.extend(tokens.into_iter().map(|token| EncodedToken {
            id: token.id,
            start: base + alignment[token.start].0,
            end: base + alignment[token.end - 1].1,
        }));
    }

    /// Ids of one already normalised piece (metaspaces included), without splitting it.
    pub(crate) fn piece_ids(&self, piece: &str) -> Vec<u32> {
        self.encode_piece(piece)
            .iter()
            .map(|token| token.id)
            .collect()
    }

    /// [`Self::piece_ids`] without the piece cache, for one-off tables built at load.
    pub(crate) fn piece_ids_uncached(&self, piece: &str) -> Vec<u32> {
        self.merge_piece(piece)
            .iter()
            .map(|token| token.id)
            .collect()
    }

    fn encode_piece(&self, piece: &str) -> Vec<EncodedToken> {
        if piece.len() <= PIECE_CACHE_MAX_BYTES {
            if let Some(tokens) = self
                .piece_cache
                .lock()
                .expect("mmBERT piece cache mutex poisoned")
                .get(piece)
                .cloned()
            {
                return tokens;
            }
        }
        let symbols = self.merge_piece(piece);
        if piece.len() <= PIECE_CACHE_MAX_BYTES {
            let mut cache = self
                .piece_cache
                .lock()
                .expect("mmBERT piece cache mutex poisoned");
            if cache.len() < PIECE_CACHE_MAX_ENTRIES {
                cache.insert(piece.to_string(), symbols.clone());
            }
        }
        symbols
    }

    fn merge_piece(&self, piece: &str) -> Vec<EncodedToken> {
        let mut symbols = Vec::with_capacity(piece.chars().count());
        for (start, value) in piece.char_indices() {
            let end = start + value.len_utf8();
            if let Some(id) = self.chars.get(&value) {
                symbols.push(EncodedToken {
                    id: *id,
                    start,
                    end,
                });
            } else {
                let mut encoded = [0; 4];
                let bytes = value.encode_utf8(&mut encoded).as_bytes();
                if bytes
                    .iter()
                    .any(|byte| self.bytes[*byte as usize] == u32::MAX)
                {
                    symbols.push(EncodedToken {
                        id: self.unknown,
                        start,
                        end,
                    });
                } else {
                    symbols.extend(bytes.iter().map(|byte| EncodedToken {
                        id: self.bytes[*byte as usize],
                        start,
                        end,
                    }));
                }
            }
        }
        merge_symbols(&mut symbols, &self.merges);
        symbols
    }
}

fn merge_symbols(symbols: &mut Vec<EncodedToken>, merges: &HashMap<u64, Merge>) {
    const END: usize = usize::MAX;

    if symbols.len() < 2 {
        return;
    }

    let mut previous = vec![END; symbols.len()];
    let mut next = vec![END; symbols.len()];
    let mut active = vec![true; symbols.len()];
    for index in 0..symbols.len() {
        if index > 0 {
            previous[index] = index - 1;
        }
        if index + 1 < symbols.len() {
            next[index] = index + 1;
        }
    }

    let mut heap = BinaryHeap::with_capacity(symbols.len());
    for index in 0..symbols.len() - 1 {
        push_candidate(index, symbols, &next, merges, &mut heap);
    }

    while let Some(candidate) = heap.pop() {
        let right_index = next[candidate.index];
        if right_index == END
            || !active[candidate.index]
            || !active[right_index]
            || symbols[candidate.index].id != candidate.left
            || symbols[right_index].id != candidate.right
        {
            continue;
        }

        symbols[candidate.index].id = candidate.output;
        symbols[candidate.index].end = symbols[right_index].end;
        active[right_index] = false;
        let after = next[right_index];
        next[candidate.index] = after;
        if after != END {
            previous[after] = candidate.index;
        }

        let before = previous[candidate.index];
        if before != END {
            push_candidate(before, symbols, &next, merges, &mut heap);
        }
        push_candidate(candidate.index, symbols, &next, merges, &mut heap);
    }

    let mut write = 0;
    for read in 0..symbols.len() {
        if active[read] {
            symbols[write] = symbols[read];
            write += 1;
        }
    }
    symbols.truncate(write);
}

fn push_candidate(
    index: usize,
    symbols: &[EncodedToken],
    next: &[usize],
    merges: &HashMap<u64, Merge>,
    heap: &mut BinaryHeap<MergeCandidate>,
) {
    let right_index = next[index];
    if right_index == usize::MAX {
        return;
    }
    let left = symbols[index].id;
    let right = symbols[right_index].id;
    if let Some(merge) = merges.get(&pair_key(left, right)) {
        heap.push(MergeCandidate {
            rank: merge.rank,
            index,
            output: merge.output,
            left,
            right,
        });
    }
}

fn whitespace_start(value: &str) -> usize {
    value
        .char_indices()
        .rev()
        .find_map(|(index, value)| (!value.is_whitespace()).then_some(index + value.len_utf8()))
        .unwrap_or(0)
}

fn pair_key(left: u32, right: u32) -> u64 {
    ((left as u64) << 32) | right as u64
}

/// The compact tokenizer `data` without its added tokens named in `markers`, and their ids in
/// the order of `markers`: a model that adds its own markers to a tokenizer (mGLiNERx's entity
/// and separator) gets the bytes of the tokenizer it extends, so both share one instance.
pub(crate) fn without_added_tokens(
    data: &[u8],
    markers: &[&str],
) -> io::Result<(Vec<u8>, Vec<u32>)> {
    let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidData, message);
    let layout = Layout::parse(data)?;
    let mut ids = vec![None; markers.len()];
    let mut kept = Vec::new();
    let mut count = 0u32;
    for token in &layout.added {
        match markers
            .iter()
            .position(|marker| marker.as_bytes() == token.content)
        {
            Some(index) if ids[index].is_some() => {
                return Err(invalid(format!(
                    "the added token {} occurs twice",
                    markers[index]
                )));
            }
            Some(index) => ids[index] = Some(token.id),
            None => {
                kept.extend_from_slice(&data[token.entry.clone()]);
                count += 1;
            }
        }
    }
    let ids = ids
        .into_iter()
        .zip(markers)
        .map(|(id, marker)| {
            id.ok_or_else(|| invalid(format!("the tokenizer has no added token {marker}")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut bytes = data[..layout.added_at].to_vec();
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&kept);
    Ok((bytes, ids))
}

/// The sections of a compact mmBPE tokenizer file, read once from its bytes: the magic, bos,
/// eos and unknown ids; the chars (code point and id); the 256 byte ids; the merges (left,
/// right, output and rank); and the added tokens (id, lstrip, content length and content), the
/// last section. All numbers are little-endian u32.
pub(super) struct Layout<'d> {
    pub(super) bos: u32,
    pub(super) eos: u32,
    pub(super) unknown: u32,
    /// The chars section without its count, eight bytes per char.
    pub(super) chars: &'d [u8],
    /// The 256 byte ids.
    pub(super) bytes: &'d [u8],
    /// The merges section without its count, sixteen bytes per merge.
    pub(super) merges: &'d [u8],
    /// Where the added tokens' count starts.
    pub(super) added_at: usize,
    pub(super) added: Vec<LaidOutToken<'d>>,
}

/// One added token of a [`Layout`].
pub(super) struct LaidOutToken<'d> {
    /// Its whole entry in the file.
    pub(super) entry: Range<usize>,
    pub(super) id: u32,
    pub(super) lstrip: bool,
    pub(super) content: &'d [u8],
}

impl<'d> Layout<'d> {
    /// The sections of `data`; refuses a wrong magic, a truncated section and trailing bytes.
    pub(super) fn parse(data: &'d [u8]) -> io::Result<Self> {
        let mut file = Cursor { data, at: 0 };
        if file.take(MAGIC.len()).ok() != Some(MAGIC.as_slice()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid mmBPE file",
            ));
        }
        let (bos, eos, unknown) = (file.number()?, file.number()?, file.number()?);
        let chars = file.section(8)?;
        let bytes = file.take(4 * 256)?;
        let merges = file.section(16)?;
        let added_at = file.at;
        let count = file.number()? as usize;
        let mut added = Vec::with_capacity(count.min(data.len() / 12));
        for _ in 0..count {
            let start = file.at;
            let (id, lstrip) = (file.number()?, file.number()? != 0);
            let length = file.number()? as usize;
            let content = file.take(length)?;
            added.push(LaidOutToken {
                entry: start..file.at,
                id,
                lstrip,
                content,
            });
        }
        if file.at != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes after the mmBPE added tokens",
            ));
        }
        Ok(Self {
            bos,
            eos,
            unknown,
            chars,
            bytes,
            merges,
            added_at,
            added,
        })
    }
}

/// Reads a [`Layout`] front to back.
struct Cursor<'d> {
    data: &'d [u8],
    at: usize,
}

impl<'d> Cursor<'d> {
    fn take(&mut self, length: usize) -> io::Result<&'d [u8]> {
        let truncated = || io::Error::new(io::ErrorKind::InvalidData, "truncated mmBPE file");
        let end = self.at.checked_add(length).ok_or_else(truncated)?;
        let bytes = self.data.get(self.at..end).ok_or_else(truncated)?;
        self.at = end;
        Ok(bytes)
    }

    fn number(&mut self) -> io::Result<u32> {
        self.take(4).map(le_u32)
    }

    /// A section of entries `width` bytes wide, after its count.
    fn section(&mut self, width: usize) -> io::Result<&'d [u8]> {
        let count = self.number()? as usize;
        self.take(
            count.checked_mul(width).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated mmBPE file")
            })?,
        )
    }
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use std::{env, path::PathBuf};

    use tokenizers::Tokenizer;

    use super::MmbertPairTokenizer;
    use crate::ml::tokenizer_parity::{first_difference, texts};

    #[test]
    #[ignore = "requires PATRONUS_TEST_MMBERT_TOKENIZER_JSON, a real mmBERT tokenizer.json"]
    fn mmbert_mmbpe_matches_huggingface_ids_and_special_tokens() {
        let reference_path = PathBuf::from(
            env::var_os("PATRONUS_TEST_MMBERT_TOKENIZER_JSON")
                .expect("PATRONUS_TEST_MMBERT_TOKENIZER_JSON must point to a tokenizer file"),
        );
        // The compact file next to it, converted as a managed model cache does.
        let compact_path = crate::assets::mmbert_tokenizer::ensure_mmbert_compact_tokenizer(
            "test",
            &reference_path,
        )
        .unwrap()
        .expect("an mmBERT tokenizer");
        let reference = Tokenizer::from_file(&reference_path).unwrap();
        let compact = MmbertPairTokenizer::from_file(&compact_path).unwrap();

        let runtime = crate::ml::tokenizer::RuntimeTokenizer(std::sync::Arc::new(
            MmbertPairTokenizer::from_file(&compact_path).unwrap(),
        ));
        for (case, text) in texts().iter().enumerate() {
            for (_, window) in crate::ml::tokenizer::text_windows(text) {
                for add_special_tokens in [false, true] {
                    let expected = reference
                        .encode(window, add_special_tokens)
                        .unwrap()
                        .get_ids()
                        .to_vec();
                    let actual = compact.encode_with_special_tokens(window, add_special_tokens);
                    assert_eq!(first_difference(&expected, &actual), None,
                        "mmBERT ID mismatch at case {case}, specials={add_special_tokens}, text={window:?}");
                }
                let reference_encoding = reference.encode(window, false).unwrap();
                let actual = compact.encode_window(window);
                for (token, expected) in actual.iter().zip(reference_encoding.get_offsets()) {
                    // The inserted leading metaspace has no source bytes.
                    if token.end > token.start {
                        assert_eq!(
                            (token.start, token.end),
                            *expected,
                            "mmBERT offset mismatch, case {case}, id {}",
                            token.id
                        );
                    }
                }
                let chunks = runtime.token_chunks(window);
                assert_eq!(
                    chunks
                        .iter()
                        .flat_map(|chunk| chunk.token_ids.iter().copied())
                        .collect::<Vec<_>>(),
                    reference_encoding.get_ids()
                );
                for chunk in chunks {
                    let (ids, mask, _) = runtime.inputs(&chunk.token_ids).unwrap();
                    assert_eq!(
                        &ids[1..chunk.token_ids.len() + 1],
                        chunk
                            .token_ids
                            .iter()
                            .copied()
                            .map(i64::from)
                            .collect::<Vec<_>>()
                    );
                    assert_eq!(mask.iter().sum::<i64>() as usize, chunk.token_ids.len() + 2);
                }
            }
        }
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    #[test]
    fn streaming_matches_full_plain_and_special_token_offsets() {
        let tokenizer = MmbertPairTokenizer::from_file(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tokenizer.mmbpe"),
        )
        .unwrap();
        for text in ["a bc", " a   <mask>a", "é ▁a", "", "<mask>a<mask>"] {
            let expected = tokenizer.encode_window(text);
            let mut actual = Vec::new();
            tokenizer
                .visit_tokens(text, |token| {
                    actual.push(token);
                    Ok(())
                })
                .unwrap();
            assert_eq!(actual, expected, "{text:?}");
        }
    }
    #[test]
    fn long_documents_keep_piece_boundaries_and_oversized_pieces_fail() {
        let tokenizer = MmbertPairTokenizer::from_file(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tokenizer.mmbpe"),
        )
        .unwrap();
        let text = " a".repeat(100000);
        let mut count = 0;
        tokenizer
            .visit_tokens(&text, |_| {
                count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 100000);
        assert!(tokenizer
            .visit_tokens(
                &"a".repeat(super::super::tokenizer::TEXT_WINDOW_BYTES + 1),
                |_| Ok(())
            )
            .is_err());
    }

    proptest::proptest! {
        /// The tokens of any text, with the repository's test tokenizer, rise
        /// through the text and stay in it on char boundaries. A virtual
        /// leading metaspace is empty, and byte fallback tokens share their
        /// character's bytes, so neighbours may share bytes but never step back.
        #[test]
        fn token_offsets_rise_and_stay_in_the_text(
            text in "(\\PC|[ \t\n\u{a0}\u{2581}]|<s>|</s>|<mask>){0,64}",
        ) {
            static TOKENIZER: std::sync::LazyLock<MmbertPairTokenizer> = std::sync::LazyLock::new(|| {
                MmbertPairTokenizer::from_bytes(crate::test_fixtures::TOKENIZER_MMBPE).unwrap()
            });
            let mut previous = (0, 0);
            TOKENIZER
                .visit_tokens(&text, |token| {
                    assert!(previous.0 <= token.start && previous.1 <= token.end && token.start <= token.end, "{token:?} after {previous:?}");
                    assert!(token.end <= text.len() && text.is_char_boundary(token.start)
                        && text.is_char_boundary(token.end), "{token:?} outside {text:?}");
                    previous = (token.start, token.end);
                    Ok(())
                })
                .unwrap();
        }
    }
}
