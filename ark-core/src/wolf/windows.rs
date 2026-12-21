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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Windows cover every token in order: each holds at most `capacity`
        /// tokens, the next starts `overlap` tokens before the previous ends,
        /// the last ends at the last token, and each spans its tokens' bytes.
        #[test]
        fn windows_cover_the_text_in_order_with_the_overlap(
            (capacity, overlap) in (1usize..64).prop_flat_map(|c| (Just(c), 0..c)),
            size in 0usize..400,
        ) {
            let options = WolfWindows {
                window_tokens: capacity + 2,
                overlap_tokens: overlap,
                batch_size: 4,
            };
            let windows = with_bytes(
                (0..size as u32).map(|t| (t, t as usize * 2..t as usize * 2 + 1)),
                options,
            );
            let mut start = 0;
            for (index, window) in windows.iter().enumerate() {
                let end = (start + capacity).min(size);
                prop_assert_eq!(&window.ids, &(start as u32..end as u32).collect::<Vec<_>>());
                let bytes = if start < end { start * 2..end * 2 - 1 } else { 0..0 };
                prop_assert_eq!(&window.bytes, &bytes);
                if index + 1 == windows.len() {
                    prop_assert_eq!(end, size);
                }
                start += capacity - overlap;
            }
        }
    }
}
