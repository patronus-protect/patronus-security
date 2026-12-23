// SPDX-License-Identifier: MIT OR Apache-2.0
//! The full L1 scan of every native category on any text: no error, no panic,
//! and every evidence span inside the text and on its char boundaries.
#![no_main]

use std::sync::{LazyLock, Mutex};

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::{
    cascade::SecurityLevel, native::NATIVE_CATEGORIES, Scanner, ScannerConfig,
};

static SCANNER: LazyLock<Mutex<Scanner>> = LazyLock::new(|| {
    Mutex::new(
        Scanner::new(ScannerConfig {
            categories: NATIVE_CATEGORIES.to_vec(),
            max_level: SecurityLevel::L1,
            ..ScannerConfig::default()
        })
        .expect("L1 scanner with every native category"),
    )
});

fuzz_target!(
    // Build the scanner (rule compilation) before the first input, outside
    // the per-input timeout.
    init: {
        LazyLock::force(&SCANNER);
    },
    |data: &[u8]| {
        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        check(text);
        // The same text with spaces of two bytes, as copied from a web page.
        if text.contains(' ') {
            check(&text.replace(' ', "\u{a0}"));
        }
    }
);

fn check(text: &str) {
    let report = SCANNER
        .lock()
        .unwrap()
        .scan(text)
        .unwrap_or_else(|error| panic!("scan failed: {error:?}"));
    assert_eq!(report.input_bytes, text.len());
    for result in &report.native {
        for span in &result.evidence_spans {
            assert!(
                span.start_byte <= span.end_byte && span.end_byte <= text.len(),
                "{} span {span:?} outside the text",
                result.category
            );
            assert!(
                text.is_char_boundary(span.start_byte) && text.is_char_boundary(span.end_byte),
                "{} span {span:?} not on char boundaries",
                result.category
            );
        }
    }
}
