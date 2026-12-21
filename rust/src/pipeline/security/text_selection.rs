// SPDX-License-Identifier: AGPL-3.0-only
//! The `text_selection` hook of [`crate::extensions`]: after L1, the extension that serves it
//! picks the parts of an undecided module's text that L2 and L3 read. The kept parts are joined
//! by [`SEPARATOR`] into one text; L1 always reads the whole text.
//!
//! L2 reads the joined text with the tokens the L1 cut already read of the kept parts
//! ([`Selection::tokens`]), so nothing is tokenized twice. Every result of the module leaves the
//! gateway with its offsets counted in the whole text again ([`Selection::publish`]).
use std::ops::Range;
use std::sync::Arc;

use crate::dynamic_pii::{DynamicPiiSourceChunk, DynamicPiiTextRange};
use crate::ml::ntdb_executor::L2ChunkOutput;
use crate::{ExternalL1Input, LayerResult, SecurityCategory, SecurityScanResult};

use super::{L1Tokens, SecurityGateway, TokenStream};

/// The modules whose L2 and L3 read a selection: those Wolf answers.
const SELECTED: [SecurityCategory; 1] = [SecurityCategory::Injection];

/// What stands between two kept parts of a text.
const SEPARATOR: &str = "\n\n";

/// The parts of one module's text that L2 and L3 read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selection {
    category: SecurityCategory,
    extension: String,
    /// Each kept part: where it starts in the joined text, and its bytes in the whole text.
    parts: Vec<(usize, Range<usize>)>,
}

impl SecurityGateway {
    /// Cut the text of each undecided input of [`SELECTED`] to what the `text_selection`
    /// extension keeps of it, and add the joined text's token stream to `tokens` when the L1
    /// cut kept one of the whole text. An input it keeps whole, or one it fails on (logged),
    /// stays as it is: a failed selection never fails the request.
    pub(super) fn select_texts(
        &self,
        inputs: &mut [ExternalL1Input],
        tokens: &mut L1Tokens,
    ) -> Vec<Selection> {
        let Some(extension) = self
            .extensions()
            .serving(crate::extensions::HOOK_TEXT_SELECTION)
        else {
            return Vec::new();
        };
        let name = &extension.description().name;
        let mut selections = Vec::new();
        for input in inputs
            .iter_mut()
            .filter(|input| SELECTED.contains(&input.category))
        {
            let ranges = match extension.select_text(input.category.as_str(), &input.text) {
                Ok(ranges) => ranges,
                Err(error) => {
                    log::warn!(
                        "extension {name}: no text selection for {}, L2 and L3 read the whole \
                         text: {error}",
                        input.category.as_str()
                    );
                    continue;
                }
            };
            let Some((text, selection)) = Selection::of(input.category, name, &input.text, &ranges)
            else {
                continue;
            };
            let text = Arc::<str>::from(text);
            let joined = tokens
                .iter()
                .find(|(read, _)| Arc::ptr_eq(read, &input.text))
                .map(|(_, stream)| selection.tokens(stream));
            if let Some(stream) = joined {
                tokens.push((Arc::clone(&text), stream));
            }
            input.text = text;
            selections.push(selection);
        }
        selections
    }
}

impl Selection {
    /// The kept `ranges` of `text` joined by [`SEPARATOR`], and the selection that maps the
    /// joined text back; `None` when they keep all of it.
    fn of(
        category: SecurityCategory,
        extension: &str,
        text: &str,
        ranges: &[Range<usize>],
    ) -> Option<(String, Self)> {
        if let [only] = ranges {
            if *only == (0..text.len()) {
                return None;
            }
        }
        let mut joined = String::with_capacity(
            ranges
                .iter()
                .map(|range| range.len() + SEPARATOR.len())
                .sum(),
        );
        let mut parts = Vec::with_capacity(ranges.len());
        for range in ranges {
            if !parts.is_empty() {
                joined.push_str(SEPARATOR);
            }
            parts.push((joined.len(), range.clone()));
            joined.push_str(&text[range.clone()]);
        }
        let selection = Self {
            category,
            extension: extension.to_string(),
            parts,
        };
        Some((joined, selection))
    }

    /// The tokens of `stream` (of the whole text) that lie inside a kept part, at their bytes in
    /// the joined text. A token across a part's edge is left out.
    fn tokens(&self, stream: &TokenStream) -> TokenStream {
        let mut ids = Vec::new();
        let mut offsets = Vec::new();
        let mut parts = self.parts.iter().peekable();
        for (id, bytes) in stream.ids.iter().zip(&stream.offsets) {
            while parts
                .peek()
                .is_some_and(|(_, part)| part.end <= bytes.start)
            {
                parts.next();
            }
            let Some((joined, part)) = parts.peek() else {
                break;
            };
            if part.start <= bytes.start && bytes.end <= part.end {
                ids.push(*id);
                let shift = |at: usize| at - part.start + joined;
                offsets.push(shift(bytes.start)..shift(bytes.end));
            }
        }
        TokenStream { ids, offsets }
    }

    /// Where the joined text's byte `at` starts in the whole text: in a separator, at the next
    /// kept part.
    fn start(&self, at: usize) -> usize {
        let index = self.parts.partition_point(|(joined, _)| *joined <= at);
        let (joined, part) = &self.parts[index.saturating_sub(1)];
        if at - joined < part.len() {
            part.start + (at - joined)
        } else {
            self.parts
                .get(index)
                .map_or(part.end, |(_, next)| next.start)
        }
    }

    /// Where an end at the joined text's byte `at` (exclusive) ends in the whole text: in a
    /// separator, at the end of the kept part before it.
    fn end(&self, at: usize) -> usize {
        let index = self.parts.partition_point(|(joined, _)| *joined < at);
        let (joined, part) = &self.parts[index.saturating_sub(1)];
        part.start + at.saturating_sub(*joined).min(part.len())
    }

    /// The L2 chunk `output` of the module of `category` as a source chunk of the conditional
    /// dynamic-PII rules: its bytes mapped back to the whole text when that module read a
    /// selection, as they are otherwise.
    pub(crate) fn source_chunk(
        selections: &[Self],
        category: &str,
        output: &L2ChunkOutput,
    ) -> DynamicPiiSourceChunk {
        let (start_byte, end_byte) = match selections
            .iter()
            .find(|selection| selection.category.as_str() == category)
        {
            Some(selection) => (
                selection.start(output.span.start),
                selection.end(output.span.end),
            ),
            None => (output.span.start, output.span.end),
        };
        DynamicPiiSourceChunk {
            class_name: output.class_name.clone(),
            range: DynamicPiiTextRange {
                start_byte,
                end_byte,
            },
        }
    }

    /// `result` as it leaves the gateway when it is of this selection's module: every byte
    /// offset in the details of its L2 and L3 layers, the module decision's included, counted
    /// in the whole text, and each of them naming the kept parts (`text_selection`). L1 read
    /// the whole text, so its layers stay as they are.
    pub(crate) fn publish(selections: &[Self], result: &mut SecurityScanResult) {
        let Some(selection) = selections
            .iter()
            .find(|selection| selection.category.as_str() == result.category)
        else {
            return;
        };
        let detail = serde_json::json!({
            "extension": selection.extension,
            "ranges": selection
                .parts
                .iter()
                .map(|(_, part)| [part.start, part.end])
                .collect::<Vec<_>>(),
        });
        let publish_layers = |layers: &mut [LayerResult]| {
            for layer in layers.iter_mut().filter(|layer| layer.level != "L1") {
                if layer.details.contains_key("text_selection") {
                    continue; // published already (a provisional result, published again)
                }
                for value in layer.details.values_mut() {
                    selection.map_offsets(value);
                }
                layer
                    .details
                    .insert("text_selection".to_string(), detail.clone());
            }
        };
        publish_layers(&mut result.layers);
        if let Some(decision) = result.module_decision.as_mut() {
            publish_layers(&mut decision.layers);
        }
    }

    fn map_offsets(&self, value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Array(values) => {
                values.iter_mut().for_each(|value| self.map_offsets(value))
            }
            serde_json::Value::Object(fields) => {
                for (key, value) in fields.iter_mut() {
                    let at = value.as_u64().and_then(|at| usize::try_from(at).ok());
                    match (key.as_str(), at) {
                        ("start" | "start_byte", Some(at)) => *value = self.start(at).into(),
                        ("end" | "end_byte", Some(at)) => *value = self.end(at).into(),
                        _ => self.map_offsets(value),
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "aaaa MARK bbbb MARK cccc";

    fn selection(ranges: &[Range<usize>]) -> (String, Selection) {
        Selection::of(SecurityCategory::Injection, "example", TEXT, ranges).unwrap()
    }

    #[test]
    fn kept_parts_are_joined_and_a_whole_text_stays_as_is() {
        let whole = 0..TEXT.len();
        let kept = std::slice::from_ref(&whole);
        assert!(Selection::of(SecurityCategory::Injection, "x", TEXT, kept).is_none());
        let (joined, _) = selection(&[5..9, 15..19]);
        assert_eq!(joined, "MARK\n\nMARK");
    }

    #[test]
    fn offsets_of_the_joined_text_map_back_to_the_whole_text() {
        let (joined, selection) = selection(&[5..9, 15..19]);
        // "MARK" at 0..4 and 6..10 of the joined text are 5..9 and 15..19 of the whole text.
        assert_eq!((selection.start(0), selection.end(4)), (5, 9));
        assert_eq!((selection.start(6), selection.end(10)), (15, 19));
        assert_eq!(&TEXT[selection.start(1)..selection.end(3)], &joined[1..3]);
        // A span across the separator covers both parts in the whole text.
        assert_eq!((selection.start(2), selection.end(8)), (7, 17));
        // Inside the separator: a start moves to the next part, an end back to the part before.
        assert_eq!((selection.start(4), selection.end(5)), (15, 9));
    }

    #[test]
    fn the_joined_text_reads_the_tokens_the_l1_cut_kept_of_its_parts() {
        let (joined, selection) = selection(&[5..9, 15..19]);
        // One token per word of the whole text, and one across the first part's edge.
        let stream = TokenStream {
            ids: vec![1, 2, 3, 4, 5, 6],
            offsets: vec![0..4, 5..9, 8..11, 10..14, 15..19, 20..24],
        };
        let kept = selection.tokens(&stream);
        assert_eq!(kept.ids, vec![2, 5]);
        assert_eq!(kept.offsets, vec![0..4, 6..10]);
        for bytes in &kept.offsets {
            assert_eq!(&joined[bytes.clone()], "MARK");
        }
    }

    #[test]
    fn a_published_result_counts_its_offsets_in_the_whole_text_and_names_the_parts() {
        let (_, selection) = selection(&[5..9, 15..19]);
        let layer = crate::LayerResult {
            level: "L3".into(),
            layer_type: "layered".into(),
            class_name: "safe".into(),
            confidence: 0.9,
            matched: false,
            duration_ms: 0.0,
            thresholds: Default::default(),
            details: std::collections::HashMap::from([(
                "chunks".to_string(),
                serde_json::json!([{"start": 6, "end": 10, "layer": 4, "logits": [0.1, 0.2]}]),
            )]),
        };
        let mut results = [
            SecurityScanResult::from(patronus_ark_core::NativeResult {
                category: "injection".into(),
                layers: vec![layer.clone()],
                ..Default::default()
            }),
            SecurityScanResult::from(patronus_ark_core::NativeResult {
                category: "dlp".into(),
                layers: vec![layer],
                ..Default::default()
            }),
        ];
        let selections = [selection];
        for result in &mut results {
            Selection::publish(&selections, result);
            // Published again (a provisional result first), it is not mapped twice.
            Selection::publish(&selections, result);
        }
        let details = &results[0].layers[0].details;
        assert_eq!(details["chunks"][0]["start"], 15);
        assert_eq!(details["chunks"][0]["end"], 19);
        assert_eq!(details["chunks"][0]["layer"], 4);
        assert_eq!(
            details["text_selection"]["ranges"],
            serde_json::json!([[5, 9], [15, 19]])
        );
        assert_eq!(results[1].layers[0].details["chunks"][0]["start"], 6);
        assert!(!results[1].layers[0].details.contains_key("text_selection"));
    }

    #[test]
    fn l1_layers_keep_their_offsets_and_the_module_decision_is_mapped_too() {
        let (_, selection) = selection(&[5..9, 15..19]);
        let layer = |level: &str| crate::LayerResult {
            level: level.into(),
            layer_type: "native".into(),
            class_name: "safe".into(),
            confidence: 0.9,
            matched: false,
            duration_ms: 0.0,
            thresholds: Default::default(),
            details: std::collections::HashMap::from([(
                "chunks".to_string(),
                serde_json::json!([{"start": 6, "end": 10}]),
            )]),
        };
        let mut result = SecurityScanResult::from(patronus_ark_core::NativeResult {
            category: "injection".into(),
            layers: vec![layer("L1"), layer("L2")],
            ..Default::default()
        });
        result.module_decision = Some(crate::ModuleDecision {
            module: SecurityCategory::Injection,
            outcome: patronus_ark_core::cascade::StageOutcome::Clear,
            decided_by: patronus_ark_core::cascade::Stage::L2,
            score: 0.1,
            layers: vec![layer("L1"), layer("L2")],
        });
        Selection::publish(&[selection], &mut result);
        let decision = result.module_decision.as_ref().unwrap();
        for layers in [&result.layers, &decision.layers] {
            // L1 read the whole text: its offsets and details stay as they are.
            assert_eq!(layers[0].details["chunks"][0]["start"], 6);
            assert!(!layers[0].details.contains_key("text_selection"));
            assert_eq!(layers[1].details["chunks"][0]["start"], 15);
            assert_eq!(layers[1].details["chunks"][0]["end"], 19);
            assert!(layers[1].details.contains_key("text_selection"));
        }
    }

    #[test]
    fn a_range_of_a_selected_module_maps_to_the_whole_text_and_others_stay() {
        let (_, selection) = selection(&[5..9, 15..19]);
        let selections = [selection];
        let output = L2ChunkOutput {
            span: crate::ml::ntdb_executor::ByteSpan { start: 6, end: 10 },
            class_name: "secret".to_string(),
            confidence: 0.9,
            promoted: false,
            promote_score: None,
            promote_threshold: None,
            source_pipeline: "injection".to_string(),
            source_model: String::new(),
            embedding: Vec::new(),
            embedding_space: String::new(),
            token_ids: Vec::new(),
            tokenizer_family: String::new(),
            class_probabilities: Vec::new(),
            joint_v3_decision: None,
        };
        let range = |category| {
            let chunk = Selection::source_chunk(&selections, category, &output);
            assert_eq!(chunk.class_name, "secret");
            chunk.range.start_byte..chunk.range.end_byte
        };
        assert_eq!(range("injection"), 15..19);
        assert_eq!(range("dlp"), 6..10);
    }

    /// A gateway whose `text_selection` extension is the example with `options`.
    fn selecting_gateway(
        dir: &crate::extensions::tests::TempDir,
        options: serde_json::Value,
    ) -> SecurityGateway {
        let config = crate::GatewayConfig::new(
            vec![SecurityCategory::Injection, SecurityCategory::Dlp],
            crate::SecurityLevel::L1,
        );
        let mut gateway = SecurityGateway::new(config).unwrap();
        let extension = crate::extensions::tests::example(&dir.0, options).unwrap();
        Arc::get_mut(&mut gateway.core).unwrap().extensions =
            crate::extensions::Extensions::from_loaded(vec![extension]).unwrap();
        gateway
    }

    fn both_modules(text: &str) -> Vec<ExternalL1Input> {
        let text = Arc::<str>::from(text);
        [SecurityCategory::Injection, SecurityCategory::Dlp]
            .into_iter()
            .map(|category| ExternalL1Input::from_shared_text(category, Arc::clone(&text)))
            .collect()
    }

    #[test]
    fn l2_and_l3_of_injection_read_what_the_extension_keeps_with_the_l1_tokens() {
        let dir = crate::extensions::tests::TempDir::new("select-texts");
        let gateway = selecting_gateway(&dir, serde_json::json!({"marker": "MARK", "context": 0}));
        let mut inputs = both_modules(TEXT);
        let mut tokens = vec![(
            Arc::clone(&inputs[0].text),
            TokenStream {
                ids: vec![1, 2, 3, 4, 5],
                offsets: vec![0..4, 5..9, 10..14, 15..19, 20..24],
            },
        )];
        let selections = gateway.select_texts(&mut inputs, &mut tokens);
        assert_eq!(&*inputs[0].text, "MARK\n\nMARK");
        assert_eq!(&*inputs[1].text, TEXT, "DLP reads the whole text");
        assert_eq!(selections.len(), 1);
        let (read, joined) = &tokens[1];
        assert!(Arc::ptr_eq(read, &inputs[0].text));
        assert_eq!(joined.ids, vec![2, 4]);

        // A text the extension keeps whole stays the same text, with no new token stream.
        let mut whole = both_modules("no marker here");
        assert!(gateway.select_texts(&mut whole, &mut tokens).is_empty());
        assert!(Arc::ptr_eq(&whole[0].text, &whole[1].text));
        assert_eq!(tokens.len(), 2);
    }

    #[test]
    fn a_failed_selection_leaves_the_whole_text() {
        for (name, options) in [
            ("select-fails", serde_json::json!({"fail": "select"})),
            (
                "select-invalid",
                serde_json::json!({"invalid_ranges": true}),
            ),
        ] {
            let dir = crate::extensions::tests::TempDir::new(name);
            let gateway = selecting_gateway(&dir, options);
            let mut inputs = both_modules(TEXT);
            assert!(gateway
                .select_texts(&mut inputs, &mut Vec::new())
                .is_empty());
            assert_eq!(&*inputs[0].text, TEXT);
        }
    }

    #[test]
    fn without_an_extension_nothing_is_selected() {
        let config =
            crate::GatewayConfig::new(vec![SecurityCategory::Injection], crate::SecurityLevel::L1);
        let gateway = SecurityGateway::new(config).unwrap();
        let mut inputs = both_modules(TEXT);
        assert!(gateway
            .select_texts(&mut inputs, &mut Vec::new())
            .is_empty());
    }
}
