// SPDX-License-Identifier: MIT OR Apache-2.0
//! The text-view decoders on any text: fragments are slices of the text, hex
//! and base64 decoding never panic, and ROT13 twice is the identity.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::detectors::text_views::decode::{
    base64_decode_text, continuous_hex_decode, rot13_decode_text, split_fragments,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let bounds = text.as_ptr() as usize..=text.as_ptr() as usize + text.len();
    for fragment in split_fragments(text) {
        let start = fragment.as_ptr() as usize;
        assert!(
            bounds.contains(&start) && bounds.contains(&(start + fragment.len())),
            "fragment {fragment:?} is not a slice of the text"
        );
        let _ = continuous_hex_decode(fragment);
        let _ = base64_decode_text(fragment);
    }
    let _ = continuous_hex_decode(text);
    let _ = base64_decode_text(text);
    assert_eq!(rot13_decode_text(&rot13_decode_text(text)), text);
});
