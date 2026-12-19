// SPDX-License-Identifier: MIT OR Apache-2.0
//! The DLP decoded view (base64/base64url runs, decoded twice at most): every
//! range of the view maps back to a range inside the text and on its char
//! boundaries.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::test_fixtures::DecodedView;

fuzz_target!(|data: &[u8]| {
    // The first four bytes choose a range of the view; the rest is the text.
    let (choice, rest) = data.split_at(data.len().min(4));
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let Some(view) = DecodedView::new(text) else {
        return;
    };
    let decoded = view.text();
    // The whole view, each line (one decoded run per line) and a chosen range.
    let mut ranges = Vec::new();
    ranges.push(0..decoded.len());
    let mut start = 0;
    for line in decoded.split('\n') {
        ranges.push(start..start + line.len());
        start += line.len() + 1;
    }
    if let [a, b, c, d] = *choice {
        let mut from = usize::from(u16::from_le_bytes([a, b])) % (decoded.len() + 1);
        let mut to = usize::from(u16::from_le_bytes([c, d])) % (decoded.len() + 1);
        if from > to {
            std::mem::swap(&mut from, &mut to);
        }
        while !decoded.is_char_boundary(from) {
            from -= 1;
        }
        while !decoded.is_char_boundary(to) {
            to += 1;
        }
        ranges.push(from..to);
    }
    for range in ranges {
        let Some(original) = view.original(range.clone()) else {
            continue;
        };
        assert!(
            original.start <= original.end && original.end <= text.len(),
            "view {range:?} maps to {original:?} outside the text"
        );
        assert!(
            text.is_char_boundary(original.start) && text.is_char_boundary(original.end),
            "view {range:?} maps to {original:?} off the char boundaries"
        );
    }
});
