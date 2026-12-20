// SPDX-License-Identifier: AGPL-3.0-only
//! The `text_selection` hook of [`crate::extensions`]: after L1, the extension that serves it
//! picks the parts of an undecided module's text that L2 and L3 read. The kept parts are joined
//! by [`SEPARATOR`] into one text; L1 always reads the whole text.
use std::ops::Range;
use std::sync::Arc;

use crate::{ExternalL1Input, SecurityCategory, SecurityScanResult};

use super::SecurityGateway;

/// The modules whose L2 and L3 read a selection: those Wolf answers.
const SELECTED: [SecurityCategory; 1] = [SecurityCategory::Injection];

/// What stands between two kept parts of a text.
const SEPARATOR: &str = "\n\n";

/// The parts of one module's text that L2 and L3 read, as byte ranges of the whole text.
pub(super) struct Selection {
    category: SecurityCategory,
    extension: String,
    ranges: Vec<Range<usize>>,
}

impl SecurityGateway {
    /// Cut the text of each undecided input of [`SELECTED`] to what the `text_selection`
    /// extension keeps of it. An input it keeps whole, or one it fails on (logged), stays as it
    /// is: a failed selection never fails the request.
    pub(super) fn select_texts(&self, inputs: &mut [ExternalL1Input]) -> Vec<Selection> {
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
            match extension.select_text(input.category.as_str(), &input.text) {
                Ok(ranges) => {
                    if let Some(text) = condense(&input.text, &ranges) {
                        input.text = Arc::from(text);
                        selections.push(Selection {
                            category: input.category,
                            extension: name.clone(),
                            ranges,
                        });
                    }
                }
                Err(error) => log::warn!(
                    "extension {name}: no text selection for {}, L2 and L3 read the whole text: \
                     {error}",
                    input.category.as_str()
                ),
            }
        }
        selections
    }
}

/// The parts `ranges` of `text` joined by [`SEPARATOR`]; `None` when they keep all of it.
fn condense(text: &str, ranges: &[Range<usize>]) -> Option<String> {
    if let [only] = ranges {
        if *only == (0..text.len()) {
            return None;
        }
    }
    let mut condensed = String::with_capacity(
        ranges
            .iter()
            .map(|range| range.len() + SEPARATOR.len())
            .sum(),
    );
    for (index, range) in ranges.iter().enumerate() {
        if index > 0 {
            condensed.push_str(SEPARATOR);
        }
        condensed.push_str(&text[range.clone()]);
    }
    Some(condensed)
}

/// Note on every layer of the results of a selected module which parts of the text it read
/// (`text_selection`): offsets in its details count in the selected text.
pub(super) fn annotate(results: &mut [SecurityScanResult], selections: &[Selection]) {
    for result in results {
        let Some(selection) = selections
            .iter()
            .find(|selection| selection.category.as_str() == result.category)
        else {
            continue;
        };
        let detail = serde_json::json!({
            "extension": selection.extension,
            "separator": SEPARATOR,
            "ranges": selection
                .ranges
                .iter()
                .map(|range| [range.start, range.end])
                .collect::<Vec<_>>(),
        });
        for layer in &mut result.layers {
            layer
                .details
                .insert("text_selection".to_string(), detail.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn l2_and_l3_of_injection_read_what_the_extension_keeps() {
        let dir = crate::extensions::tests::TempDir::new("select-texts");
        let gateway = selecting_gateway(&dir, serde_json::json!({"marker": "MARK", "context": 0}));
        let mut inputs = both_modules("aaaa MARK bbbb MARK cccc");
        let selections = gateway.select_texts(&mut inputs);
        assert_eq!(&*inputs[0].text, "MARK\n\nMARK");
        assert_eq!(
            &*inputs[1].text, "aaaa MARK bbbb MARK cccc",
            "DLP reads the whole text"
        );
        assert_eq!(selections.len(), 1);
        assert_eq!(selections[0].ranges, vec![5..9, 15..19]);

        // A text the extension keeps whole stays the same text.
        let mut whole = both_modules("no marker here");
        assert!(gateway.select_texts(&mut whole).is_empty());
        assert!(Arc::ptr_eq(&whole[0].text, &whole[1].text));
    }

    #[test]
    fn a_failed_selection_leaves_the_whole_text() {
        let dir = crate::extensions::tests::TempDir::new("select-fails");
        let gateway = selecting_gateway(&dir, serde_json::json!({"fail": "select"}));
        let mut inputs = both_modules("aaaa MARK bbbb");
        assert!(gateway.select_texts(&mut inputs).is_empty());
        assert_eq!(&*inputs[0].text, "aaaa MARK bbbb");

        let dir = crate::extensions::tests::TempDir::new("select-invalid");
        let gateway = selecting_gateway(&dir, serde_json::json!({"invalid_ranges": true}));
        let mut inputs = both_modules("aaaa MARK bbbb");
        assert!(gateway.select_texts(&mut inputs).is_empty());
        assert_eq!(&*inputs[0].text, "aaaa MARK bbbb");
    }

    #[test]
    fn without_an_extension_nothing_is_selected() {
        let config =
            crate::GatewayConfig::new(vec![SecurityCategory::Injection], crate::SecurityLevel::L1);
        let gateway = SecurityGateway::new(config).unwrap();
        let mut inputs = both_modules("aaaa MARK bbbb");
        assert!(gateway.select_texts(&mut inputs).is_empty());
    }

    #[test]
    #[allow(clippy::single_range_in_vec_init)] // one range over the whole text is the case
    fn kept_parts_are_joined_and_a_whole_text_stays_as_is() {
        let text = "aaaa MARK bbbb MARK cccc";
        assert_eq!(condense(text, &[0..text.len()]), None);
        assert_eq!(
            condense(text, &[5..9, 15..19]).as_deref(),
            Some("MARK\n\nMARK")
        );
        assert_eq!(condense(text, &[]).as_deref(), Some(""));
    }

    #[test]
    #[allow(clippy::single_range_in_vec_init)] // one kept range
    fn the_results_of_a_selected_module_name_what_they_read() {
        let layer = crate::LayerResult {
            level: "L2".into(),
            layer_type: "ntdb".into(),
            class_name: "safe".into(),
            confidence: 0.9,
            matched: false,
            duration_ms: 0.0,
            thresholds: Default::default(),
            details: Default::default(),
        };
        let mut results = vec![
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
        let selections = [Selection {
            category: SecurityCategory::Injection,
            extension: "example".into(),
            ranges: vec![4..10],
        }];
        annotate(&mut results, &selections);
        let detail = &results[0].layers[0].details["text_selection"];
        assert_eq!(detail["extension"], "example");
        assert_eq!(detail["ranges"], serde_json::json!([[4, 10]]));
        assert!(!results[1].layers[0].details.contains_key("text_selection"));
    }
}
