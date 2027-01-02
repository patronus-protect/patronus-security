// SPDX-License-Identifier: MIT OR Apache-2.0
//! The shell facts of any command (deobfuscation, heredocs, segment parser):
//! no panic, and the facts survive their JSON document unchanged. Joining
//! wrapped lines first only drops blanks, newlines and backslashes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::detectors::shell::{
    continuation::join_continued_lines, facts::extract, Facts,
};

fuzz_target!(|data: &[u8]| {
    let Ok(command) = std::str::from_utf8(data) else {
        return;
    };
    let joined = join_continued_lines(command);
    let kept = |c: &char| !matches!(c, ' ' | '\t' | '\n' | '\\');
    assert!(command.chars().filter(kept).eq(joined.chars().filter(kept)));
    let facts = extract(&joined, None, &[]);
    let json = facts.to_json();
    let back = Facts::from_json(&json).unwrap_or_else(|error| panic!("{error}: {json}"));
    assert_eq!(back.canonical_json(), facts.canonical_json());
});
