// SPDX-License-Identifier: MIT OR Apache-2.0
//! The shell facts of any command (deobfuscation, heredocs, segment parser):
//! no panic, and the facts survive their JSON document unchanged.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::detectors::shell::{facts::extract, Facts};

fuzz_target!(|data: &[u8]| {
    let Ok(command) = std::str::from_utf8(data) else {
        return;
    };
    let facts = extract(command, None, &[]);
    let json = facts.to_json();
    let back = Facts::from_json(&json).unwrap_or_else(|error| panic!("{error}: {json}"));
    assert_eq!(back.canonical_json(), facts.canonical_json());
});
