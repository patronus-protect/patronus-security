use std::ops::Range;

use crate::wolf_options::WolfWindows;

/// Keeps only the current window. Retained overlap alone never creates a final window.
pub(super) struct Windows<T> {
    pending: Vec<T>,
    capacity: usize,
    overlap: usize,
    fresh: bool,
    emitted: bool,
}
impl<T: Clone> Windows<T> {
    pub(super) fn new(options: WolfWindows) -> Self {
        Self {
            pending: Vec::with_capacity(options.content_tokens()),
            capacity: options.content_tokens(),
            overlap: options.overlap_tokens,
            fresh: false,
            emitted: false,
        }
    }
    pub(super) fn push(&mut self, token: T) -> Option<Vec<T>> {
        self.pending.push(token);
        self.fresh = true;
        if self.pending.len() < self.capacity {
            return None;
        }
        let window = std::mem::replace(&mut self.pending, Vec::with_capacity(self.capacity));
        self.pending
            .extend_from_slice(&window[self.capacity - self.overlap..]);
        self.fresh = false;
        self.emitted = true;
        Some(window)
    }
    pub(super) fn finish(self) -> Option<Vec<T>> {
        (self.fresh || !self.emitted).then_some(self.pending)
    }
}

/// One of Wolf's windows of a text: its model ids (without the special tokens)
/// and the bytes of the text its tokens cover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WolfWindow {
    /// The window's model ids, without the special tokens.
    pub ids: Vec<u32>,
    /// The bytes of the text from the window's first token to its last.
    pub bytes: Range<usize>,
}

/// Wolf's windows of a text given as its model ids with the bytes each covers:
/// the same windows [`Windows`] cuts when Wolf scans the text. A text without
/// tokens is one empty window.
pub(super) fn with_bytes(
    tokens: impl IntoIterator<Item = (u32, Range<usize>)>,
    options: WolfWindows,
) -> Vec<WolfWindow> {
    fn window(tokens: Vec<(u32, Range<usize>)>) -> WolfWindow {
        let bytes = match (tokens.first(), tokens.last()) {
            (Some(first), Some(last)) => first.1.start..last.1.end,
            _ => 0..0,
        };
        WolfWindow {
            ids: tokens.into_iter().map(|(id, _)| id).collect(),
            bytes,
        }
    }
    let mut windows = Windows::new(options);
    let mut result = Vec::new();
    for token in tokens {
        if let Some(tokens) = windows.push(token) {
            result.push(window(tokens));
        }
    }
    result.extend(windows.finish().map(window));
    result
}

pub(super) fn count(tokens: u64, options: WolfWindows) -> u64 {
    let capacity = options.content_tokens() as u64;
    1 + tokens
        .saturating_sub(capacity)
        .div_ceil(capacity - options.overlap_tokens as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlap_and_exact_boundaries() {
        for capacity in [1, 3, 254, 2046] {
            for overlap in [0, capacity / 2, capacity - 1] {
                let options = WolfWindows {
                    window_tokens: capacity + 2,
                    overlap_tokens: overlap,
                    batch_size: 4,
                };
                for size in [0, 1, capacity, capacity + 1, capacity * 3, capacity * 3 + 1] {
                    let tokens: Vec<u32> = (0..size as u32).collect();
                    let mut windows = Windows::new(options);
                    let mut actual = Vec::new();
                    for &token in &tokens {
                        if let Some(window) = windows.push(token) {
                            actual.push(window);
                        }
                    }
                    if let Some(window) = windows.finish() {
                        actual.push(window);
                    }
                    let mut expected = Vec::new();
                    let mut start = 0;
                    loop {
                        let end = (start + capacity).min(size);
                        expected.push(tokens[start..end].to_vec());
                        if end == size {
                            break;
                        }
                        start += capacity - overlap;
                    }
                    assert_eq!(actual, expected);
                    assert_eq!(actual.len() as u64, count(size as u64, options));
                    // With bytes: the same ids, each window covering its tokens' bytes.
                    let with = with_bytes(
                        tokens
                            .iter()
                            .map(|&t| (t, t as usize * 2..t as usize * 2 + 1)),
                        options,
                    );
                    let ids: Vec<Vec<u32>> = with.iter().map(|w| w.ids.clone()).collect();
                    assert_eq!(ids, expected);
                    for window in &with {
                        let bytes = match (window.ids.first(), window.ids.last()) {
                            (Some(&first), Some(&last)) => {
                                first as usize * 2..last as usize * 2 + 1
                            }
                            _ => 0..0,
                        };
                        assert_eq!(window.bytes, bytes);
                    }
                }
            }
        }
    }
}
