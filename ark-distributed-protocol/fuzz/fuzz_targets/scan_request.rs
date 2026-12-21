// SPDX-License-Identifier: AGPL-3.0-only
//! A `POST /v1/scan` request config and a configured key hash from any input:
//! parsed or refused, never a panic; a parsed key hash is the lowercase bare
//! digest and parses to itself.
#![no_main]

use ark_distributed_protocol::{parse_key_hash, RequestScanConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(config) = serde_json::from_slice::<RequestScanConfig>(data) {
        let _ = config.validate();
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(digest) = parse_key_hash(text) {
        assert!(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_eq!(parse_key_hash(&digest).as_deref(), Some(digest.as_str()));
    }
});
