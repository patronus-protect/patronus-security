// SPDX-License-Identifier: MIT OR Apache-2.0
//! Narrowing any text, where the first line of the input is the attack: no
//! panic, the result holds no attack, and only the masked bytes changed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::narrowing::narrow;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let Some((attack, text)) = input.split_once('\n') else {
        return;
    };
    let Some(narrowed) = narrow(text, "[REMOVED]", |text| Some(text.contains(attack))) else {
        return;
    };
    assert!(!narrowed.text.trim().contains(attack));
    let mut rest = narrowed.text.as_str();
    let mut end = 0;
    for part in &narrowed.masked {
        rest = rest
            .strip_prefix(&text[end..part.start])
            .and_then(|rest| rest.strip_prefix("[REMOVED]"))
            .expect("the text before a masked part stays");
        end = part.end;
    }
    assert_eq!(rest, &text[end..]);
});
