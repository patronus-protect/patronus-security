// SPDX-License-Identifier: MIT OR Apache-2.0
//! Narrowing any text, where the first line of the input is the attack and the
//! length of a part decides what L1 says of it: no panic, the result holds no
//! attack, and only the masked bytes changed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::{
    cascade::StageOutcome,
    narrowing::{narrow, Checks},
};

struct Contains<'a>(&'a str);

impl Checks for Contains<'_> {
    fn rank(&mut self, part: &str) -> Option<(StageOutcome, f64)> {
        let outcome = match (part.len() % 4, part.contains(self.0)) {
            (0, true) => StageOutcome::Detected,
            (0, false) => StageOutcome::Clear,
            _ => StageOutcome::Escalate,
        };
        Some((outcome, (part.len() % 7) as f64))
    }
    fn flagged(&mut self, part: &str) -> Option<bool> {
        Some(part.contains(self.0))
    }
    fn clean(&mut self, text: &str) -> Option<bool> {
        Some(!text.contains(self.0))
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let Some((attack, text)) = input.split_once('\n') else {
        return;
    };
    let Some(narrowed) = narrow(text, "[REMOVED]", None, Contains(attack)) else {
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
