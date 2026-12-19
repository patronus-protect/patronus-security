//! Core's test fixtures and source catalogs for host tests (Ark), so a host
//! never reads Core's files by path.

/// The compact mmBERT tokenizer of the synthetic Wolf fixtures.
pub const TOKENIZER_MMBPE: &[u8] = include_bytes!("../tests/fixtures/tokenizer.mmbpe");
/// A tiny binary-head Wolf graph that scores batches.
pub const WOLF_BATCH_BINARY_ONNX: &[u8] =
    include_bytes!("../tests/fixtures/wolf_batch_binary.onnx");
/// A tiny scalar-head Wolf graph that scores batches.
pub const WOLF_BATCH_SCALAR_ONNX: &[u8] =
    include_bytes!("../tests/fixtures/wolf_batch_scalar.onnx");
/// A Wolf graph slow enough to be cancelled mid-run.
pub const WOLF_CANCELLABLE_ONNX: &[u8] = include_bytes!("../tests/fixtures/wolf_cancellable.onnx");
/// The synthetic fp16 Wolf graph.
pub const WOLF_SYNTHETIC_FP16_ONNX: &[u8] =
    include_bytes!("../tests/fixtures/wolf_synthetic_fp16.onnx");
/// One positive and negative case per registered L1 rule (DE/EN).
pub const L1_BILINGUAL_RULES: &str = include_str!("../tests/fixtures/l1_bilingual_rules.json");
/// The Threat L1 rule catalog.
pub const THREAT_RULES: &str = include_str!("detectors/threat/rules.json");
/// The SkillSpector injection rule catalog.
pub const SKILLSPECTOR_INJECTION_RULES: &str =
    include_str!("detectors/injection/rules/skillspector_0_1_7.json");
/// The PII anchor lexicon.
pub const PII_ANCHOR_LEXICON: &str = include_str!("detectors/anchor_lexicons/pii.json");

/// The DLP decoded view of a text: its base64 and base64url runs decoded (a
/// decoded run once more), with each range of the view mapped back to the
/// encoded characters of the original text. For fuzzing and host tests.
pub struct DecodedView(crate::detectors::dlp::decoder::Decoded);

impl DecodedView {
    /// The decoded view of `text`, or `None` if no run decodes to text.
    pub fn new(text: &str) -> Option<Self> {
        crate::detectors::dlp::decoder::Decoded::new(text).map(Self)
    }

    /// The decoded text.
    pub fn text(&self) -> &str {
        &self.0.text
    }

    /// The original range of the encoded characters that hold `range` of the
    /// view; `None` for a range that is not inside one decoded run.
    pub fn original(&self, range: std::ops::Range<usize>) -> Option<std::ops::Range<usize>> {
        self.0.original(range).map(|(original, _)| original)
    }
}

#[cfg(test)]
mod tests {
    use super::DecodedView;

    #[test]
    fn decoded_view_maps_a_decoded_range_to_its_encoded_characters() {
        // "password=hunter2-secret!" in base64, after a German prefix.
        let text = "Grüße: cGFzc3dvcmQ9aHVudGVyMi1zZWNyZXQh";
        let view = DecodedView::new(text).expect("the run decodes");
        assert_eq!(view.text(), "password=hunter2-secret!");
        let start = text.find('c').unwrap();
        assert_eq!(view.original(0..8), Some(start..start + 12));
        assert_eq!(view.original(0..view.text().len()), Some(start..text.len()));
        assert_eq!(view.original(0..view.text().len() + 1), None);
        assert!(DecodedView::new("plain text, nothing encoded").is_none());
    }
}
