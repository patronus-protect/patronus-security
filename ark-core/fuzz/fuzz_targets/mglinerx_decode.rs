// SPDX-License-Identifier: MIT OR Apache-2.0
//! mGLiNERx's model-free steps on any input: the words of any text are non-empty slices on
//! char boundaries in text order; windows cover every word and advance; prompt and collation
//! place every word inside the token limit; decoding of graph outputs built from the bytes
//! keeps spans inside the window with probabilities in [0, 1], and the merged mentions never
//! overlap.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::mglinerx::{
    decode::{self, Entity, ExpertOutputs, Shared, HIDDEN, MAX_WIDTH},
    routing::Route,
    windows::{self, Prompt, Specials},
    words,
};

const SPECIALS: Specials = Specials {
    bos: 2,
    eos: 1,
    entity: 256_000,
    separator: 256_001,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        check_words(text);
    }
    if data.len() >= 4 {
        check_decoding(data);
    }
});

fn check_words(text: &str) {
    let spans = words::split(text);
    let mut previous = 0;
    for span in &spans {
        assert!(span.start >= previous && span.start < span.end && span.end <= text.len());
        assert!(text.is_char_boundary(span.start) && text.is_char_boundary(span.end));
        assert!(!text[span.clone()].chars().any(char::is_whitespace));
        previous = span.end;
    }
    let counts: Vec<usize> = spans.iter().map(|span| 1 + span.len() % 7).collect();
    let windows = windows::plan(&counts, 16, 5, 2).expect("every word fits the budget");
    let mut covered = 0;
    for window in &windows {
        assert!(window.start < window.end && window.start <= covered && window.end <= spans.len());
        assert!(counts[window.clone()].iter().sum::<usize>() <= 16);
        covered = window.end;
    }
    assert_eq!(covered, spans.len());
    let prompt = Prompt::new(SPECIALS, &[vec![7, 8], vec![9]]);
    let tokens: Vec<Vec<u32>> = counts.iter().map(|&count| vec![10; count]).collect();
    let pieces: Vec<&[u32]> = tokens.iter().map(Vec::as_slice).collect();
    if let Some(collated) = windows::collate(&prompt, SPECIALS, &pieces) {
        assert!(collated.input_ids.len() <= windows::MAX_TOKENS);
        assert!(collated
            .words
            .iter()
            .all(|&p| (p as usize) < collated.input_ids.len() - 1));
    }
}

fn check_decoding(data: &[u8]) {
    let words = 1 + usize::from(data[0] % 6);
    let labels = 1 + usize::from(data[1] % 3);
    let tags = 1 + usize::from(data[2] % 3);
    let mut bytes = data[3..].iter().cycle().copied();
    let mut value = move || (f32::from(bytes.next().unwrap_or(0)) - 128.0) / 16.0;
    let span_logits: Vec<f32> = (0..words * MAX_WIDTH * labels).map(|_| value()).collect();
    let presence: Vec<f32> = (0..labels).map(|_| value()).collect();
    let hidden: Vec<f32> = (0..words * HIDDEN).map(|_| value()).collect();
    let state: Vec<f32> = (0..words * HIDDEN).map(|_| value()).collect();
    let bio: Vec<f32> = (0..words * (1 + 2 * tags)).map(|_| value()).collect();
    // The expert's tags own the labels in turn; one tag may own none.
    let cols = (0..tags)
        .map(|tag| (tag < labels && data[3 % data.len()] & (1 << tag) == 0).then_some(tag))
        .collect();
    let route = Route { expert: 0, cols };
    let routes: Vec<Route> = if route.owned().next().is_some() {
        vec![route]
    } else {
        Vec::new()
    };
    let shared = Shared {
        words,
        labels,
        span_logits: &span_logits,
        presence: &presence,
        hidden: &hidden,
    };
    let experts = [ExpertOutputs {
        state: &state,
        bio: &bio,
    }];
    // One threshold per label, from 0 to 1.
    let cuts: Vec<f32> = (0..labels)
        .map(|label| f32::from(data[(4 + label) % data.len()]) / 255.0)
        .collect();
    let kept = decode::window_spans(
        &shared,
        &routes,
        &experts[..routes.len()],
        &cuts,
        |_, candidates| Ok(candidates.keys.iter().map(|_| value()).collect()),
    )
    .expect("finite outputs of the right sizes decode");
    for (&(first, last, label), &score) in &kept {
        assert!(first <= last && last < words && label < labels);
        assert!((0.0..=1.0).contains(&score));
    }
    let merged = decode::flat(
        kept.iter()
            .map(|(&(first, last, label), &score)| Entity {
                start: first * 2,
                end: last * 2 + 1,
                label: label.to_string(),
                score,
            })
            .collect(),
    );
    for pair in merged.windows(2) {
        assert!(pair[0].end <= pair[1].start);
    }
}
