// SPDX-License-Identifier: MIT OR Apache-2.0
//! Orca Sonar Commander's featurizers on any text: the structural features,
//! the parts and cues and the markers never panic, the features and cues are
//! finite and the parts are slices of the text.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::detectors::orca::{cues, markers, split, struct_features};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    assert!(struct_features(text).iter().all(|value| value.is_finite()));
    assert!(cues(text).iter().all(|value| value.is_finite()));
    for part in split(text) {
        let start = part.as_ptr() as usize - text.as_ptr() as usize;
        assert!(part.is_empty() || text.get(start..start + part.len()) == Some(part));
    }
    let found = markers(text);
    assert!(found.len() <= 6);
});
