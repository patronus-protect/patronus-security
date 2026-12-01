// SPDX-License-Identifier: MIT OR Apache-2.0
//! Decoders for transport encodings that hide text: base64/base64url runs,
//! continuous hex and ROT13. Every decoder returns text only when the decoded
//! bytes are printable UTF-8, so digests, keys and binary data stay undecoded.

/// Longest prefix of a fragment that is decoded; a multiple of 4 and 2, so a
/// cut base64 or hex run still decodes. Large enough that a whole encoded
/// prompt decodes (an undecoded tail would leave encoding noise in the model
/// text); fragments never overlap, so decoding stays linear in the text.
const MAX_FRAGMENT: usize = 64 * 1024;

/// Bytes that may open a fragment separator: ASCII whitespace, quotes and
/// JSON punctuation, and the lead bytes of every non-ASCII whitespace character
/// (`U+0085`, `U+00A0`, `U+1680`, `U+2000`..`U+205F`, `U+3000`), which are
/// decoded to tell whitespace from other characters.
static SEPARATOR_BYTES: [bool; 256] = {
    let mut table = [false; 256];
    let mut byte = 0;
    while byte < 0x80 {
        table[byte] = (byte as u8 as char).is_whitespace()
            || matches!(
                byte as u8,
                b'"' | b'\'' | b',' | b':' | b';' | b'(' | b')' | b'[' | b']' | b'{' | b'}'
            );
        byte += 1;
    }
    table[0xC2] = true;
    table[0xE1] = true;
    table[0xE2] = true;
    table[0xE3] = true;
    table
};

/// The pieces of `text` between fragment separators, as `str::split` with the
/// separator characters yields them, read byte by byte.
fn pieces(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let (mut start, mut at) = (0, 0);
    std::iter::from_fn(move || {
        if start > bytes.len() {
            return None;
        }
        while let Some(found) = bytes[at..]
            .iter()
            .position(|&b| SEPARATOR_BYTES[b as usize])
        {
            at += found;
            let width = if bytes[at] < 0x80 {
                1
            } else {
                match text[at..].chars().next() {
                    Some(ch) if ch.is_whitespace() => ch.len_utf8(),
                    _ => {
                        at += 1;
                        continue;
                    }
                }
            };
            let piece = &text[start..at];
            at += width;
            start = at;
            return Some(piece);
        }
        at = bytes.len();
        let piece = &text[start..];
        start = bytes.len() + 1;
        Some(piece)
    })
}

/// Candidate fragments of at least 8 bytes; the value of a `key=value` pair
/// counts on its own (base64 padding stays), and a longer run yields its first
/// [`MAX_FRAGMENT`] bytes.
pub fn split_fragments(text: &str) -> impl Iterator<Item = &str> {
    pieces(text)
        .map(|fragment| {
            fragment
                .trim_end_matches('=')
                .rfind('=')
                .map_or(fragment, |key| &fragment[key + 1..])
        })
        .filter(|fragment| fragment.len() >= 8)
        .map(|fragment| {
            let mut end = fragment.len().min(MAX_FRAGMENT);
            while !fragment.is_char_boundary(end) {
                end -= 1;
            }
            &fragment[..end]
        })
}

pub fn continuous_hex_decode(fragment: &str) -> Option<String> {
    if !fragment.len().is_multiple_of(2)
        || fragment.len() < 8
        || !fragment.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let mut bytes = Vec::with_capacity(fragment.len() / 2);
    for pair in fragment.as_bytes().chunks(2) {
        bytes.push(hex_byte(pair[0], pair[1])?);
    }
    printable_text(bytes)
}

pub fn base64_decode_text(fragment: &str) -> Option<String> {
    if fragment.len() < 12 || !fragment.len().is_multiple_of(4) {
        return None;
    }
    if !fragment.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
    }) {
        return None;
    }
    // The first decoded byte opens the text: a byte no UTF-8 character starts
    // with, or a control character, rejects the fragment before it is decoded.
    let bytes = fragment.as_bytes();
    let first = (base64_value(bytes[0])? << 2) | (base64_value(bytes[1])? >> 4);
    if !may_open_text(first) {
        return None;
    }

    let mut out = Vec::with_capacity(fragment.len() * 3 / 4);
    let mut chunk = [0u8; 4];
    for raw in fragment.as_bytes().chunks(4) {
        for (idx, byte) in raw.iter().enumerate() {
            chunk[idx] = base64_value(*byte)?;
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if raw[2] != b'=' {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if raw[3] != b'=' {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }

    printable_text(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        b'=' => Some(0),
        _ => None,
    }
}

pub fn rot13_decode_text(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            'a'..='m' | 'A'..='M' => char::from_u32(character as u32 + 13).unwrap(),
            'n'..='z' | 'N'..='Z' => char::from_u32(character as u32 - 13).unwrap(),
            _ => character,
        })
        .collect()
}

pub fn hex_byte(high: u8, low: u8) -> Option<u8> {
    Some(hex_nibble(high)? << 4 | hex_nibble(low)?)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Whether printable text can start with `byte`: not with a byte no UTF-8
/// character starts with, nor with a control character other than whitespace.
fn may_open_text(byte: u8) -> bool {
    !matches!(byte, 0x00..=0x08 | 0x0E..=0x1B | 0x7F..=0xC1 | 0xF5..=0xFF)
}

/// The bytes as text when they are UTF-8 without control characters other than
/// whitespace (`Grüße` decodes, a digest or an image does not). A character cut
/// at the end of a truncated run is dropped.
fn printable_text(mut bytes: Vec<u8>) -> Option<String> {
    if let Err(error) = std::str::from_utf8(&bytes) {
        if error.error_len().is_some() {
            return None;
        }
        bytes.truncate(error.valid_up_to());
    }
    let decoded = String::from_utf8(bytes).ok()?;
    decoded
        .chars()
        .all(|ch| !ch.is_control() || ch.is_whitespace())
        .then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoders_return_printable_text_only() {
        assert_eq!(
            base64_decode_text("R3LDvMOfZSBhdXMgS8O2bG4=").as_deref(),
            Some("Grüße aus Köln")
        );
        assert_eq!(
            continuous_hex_decode("4772c3bc c39f65").as_deref(),
            None,
            "a fragment with a space is not one hex run"
        );
        assert_eq!(
            continuous_hex_decode("4772c3bcc39f65").as_deref(),
            Some("Grüße")
        );
        // A SHA-256 digest and an image header decode to binary.
        assert_eq!(
            continuous_hex_decode(
                "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
            ),
            None
        );
        assert_eq!(base64_decode_text("iVBORw0KGgoAAAANSUhEUg=="), None);
        assert_eq!(rot13_decode_text("Uryyb, Jbeyq!"), "Hello, World!");
    }

    #[test]
    fn a_first_byte_that_cannot_open_text_never_decodes() {
        for byte in (0..=u8::MAX).filter(|&byte| !may_open_text(byte)) {
            for tail in [&b"abcdefgh"[..], &[0x80, 0x80, 0x80, b'a', b'b']] {
                let mut bytes = vec![byte];
                bytes.extend_from_slice(tail);
                assert_eq!(printable_text(bytes), None, "{byte:#04x}");
            }
        }
        // Words that open with g..v decode to a continuation byte first.
        assert_eq!(base64_decode_text("instructions"), None);
    }

    #[test]
    fn pieces_split_like_the_character_predicate() {
        let separator = |ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '"' | '\'' | ',' | ':' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
                )
        };
        for ch in (0x80..=0x10FFFF).filter_map(char::from_u32) {
            if ch.is_whitespace() {
                let mut lead = [0u8; 4];
                assert!(SEPARATOR_BYTES[ch.encode_utf8(&mut lead).as_bytes()[0] as usize]);
            }
        }
        for text in [
            "",
            ",",
            "a,b",
            "payload=4772c3bcc39f65 pad=R3LDvMOfZSBhdXMgS8O2bG4=",
            "  {\"k\": [\"QUJDREVGR0g=\", 'x']}\t\x0b\x0c\r\n\x1c end",
            "Grüße\u{a0}aus\u{2003}Köln\u{3000}並\u{85}x\u{1680}y\u{205f}z;",
            "ends with separator ",
        ] {
            assert_eq!(
                pieces(text).collect::<Vec<_>>(),
                text.split(separator).collect::<Vec<_>>(),
                "{text:?}"
            );
        }
    }

    #[test]
    fn long_runs_decode_their_first_bytes() {
        let hex = "41".repeat(MAX_FRAGMENT);
        let fragments: Vec<_> = split_fragments(&hex).collect();
        assert_eq!(fragments, vec![&hex[..MAX_FRAGMENT]]);
        assert_eq!(
            continuous_hex_decode(fragments[0]).map(|text| text.len()),
            Some(MAX_FRAGMENT / 2)
        );
        // "ü" (c3 bc) cut after its first byte loses only that character.
        assert_eq!(continuous_hex_decode("41424344c3").as_deref(), Some("ABCD"));
        assert!(split_fragments("short abc").next().is_none());
        assert_eq!(
            split_fragments("payload=4772c3bcc39f65 pad=R3LDvMOfZSBhdXMgS8O2bG4=")
                .collect::<Vec<_>>(),
            vec!["4772c3bcc39f65", "R3LDvMOfZSBhdXMgS8O2bG4="]
        );
    }
}
