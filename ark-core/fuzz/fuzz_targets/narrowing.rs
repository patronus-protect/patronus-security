// SPDX-License-Identifier: MIT OR Apache-2.0
//! Narrowing any text, where the first line of the input is the attack and the
//! length of a part decides what L1 says of it and whether it can be scanned:
//! no panic, no kept part holds an attack or was left unscanned, and only the
//! masked bytes changed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::{
    cascade::StageOutcome,
    narrowing::{narrow, Checks, Rank},
    SecurityCategory,
};
use std::sync::Mutex;

const CLASSES: [SecurityCategory; 1] = [SecurityCategory::Injection];

struct Contains<'a> {
    attack: &'a str,
    /// The parts that were found clean.
    clean: Mutex<Vec<String>>,
}

impl Contains<'_> {
    fn is_clean(&self, part: &str) -> bool {
        let clean = !part.contains(self.attack);
        if clean {
            self.clean.lock().unwrap().push(part.to_string());
        }
        clean
    }
}

impl Checks for Contains<'_> {
    fn rank(&self, part: &str, _: &[SecurityCategory]) -> Option<Rank> {
        let decided = part.len() % 4 == 0;
        let clear = decided && self.is_clean(part);
        let outcome = match (decided, clear) {
            (true, true) => StageOutcome::Clear,
            (true, false) => StageOutcome::Detected,
            (false, _) => StageOutcome::Escalate,
        };
        let margin = (part.len() % 7) as f64;
        (part.len() % 31 != 1).then_some(Rank {
            outcome,
            margin,
            clear,
        })
    }
    fn scan(&self, part: &str) -> Option<Vec<SecurityCategory>> {
        (part.len() % 29 != 1).then(|| CLASSES[..usize::from(!self.is_clean(part))].to_vec())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let Some((attack, text)) = input.split_once('\n') else {
        return;
    };
    // An attack with white space can lie across two parts that are clean alone.
    if attack.is_empty() || attack.contains(char::is_whitespace) {
        return;
    }
    let checks = Contains {
        attack,
        clean: Mutex::default(),
    };
    let nowhere = |_| None::<()>;
    let Some(narrowed) = narrow(text, "[REMOVED]", &CLASSES, &checks, &nowhere) else {
        return;
    };
    let clean = checks.clean.into_inner().unwrap();
    let mut rest = narrowed.text.as_str();
    let mut end = 0;
    for part in &narrowed.masked {
        let kept = &text[end..part.start];
        assert!(!kept.contains(attack));
        for word in kept.split_whitespace() {
            assert!(clean.iter().any(|part| part.contains(word)), "{word}");
        }
        rest = rest
            .strip_prefix(kept)
            .and_then(|rest| rest.strip_prefix("[REMOVED]"))
            .expect("the text before a masked part stays");
        end = part.end;
    }
    assert!(!text[end..].contains(attack));
    assert_eq!(rest, &text[end..]);
});
