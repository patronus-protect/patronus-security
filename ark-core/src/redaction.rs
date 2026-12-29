// SPDX-License-Identifier: MIT OR Apache-2.0
//! Replace the findings of a scan report in the scanned text: the one
//! implementation behind `redact` in the Python and Node bindings.

use crate::SecurityCategory;
use serde::Deserialize;

#[derive(Deserialize)]
struct Result {
    category: String,
    #[serde(default)]
    evidence_spans: Vec<Span>,
}

#[derive(Deserialize)]
struct Span {
    label: String,
    start_byte: usize,
    end_byte: usize,
}

/// The categories `redact` masks when the caller names none: the ones that
/// find personal and confidential data, whichever of them the scan ran. Attack
/// classes (`injection`, `tool_poisoning`, ...) stay in the text unless named;
/// `sensitive_document` carries no evidence spans.
const MASKED_BY_DEFAULT: [&str; 3] = ["pii", "dlp", "dynamic_pii"];

/// `text` with every evidence span of `categories` in `native` (a scan
/// report's `native` list, as JSON) replaced by `replacement`, in which
/// `{label}` stands for the span's label. A category may be spelled as in the
/// config or as in the report (`dynamic_pii` or `dynamic-pii`); an unknown one is
/// refused. `None` masks the privacy categories `pii`, `dlp` and `dynamic_pii`.
///
/// `native` must come from scanning exactly `text`. Overlapping spans become
/// one replacement with the label of the span that starts first (the longer
/// one on a tie), so no finding is left half visible.
pub fn redact(
    text: &str,
    native: &serde_json::Value,
    categories: Option<&[&str]>,
    replacement: &str,
) -> std::result::Result<String, String> {
    let categories = categories
        .unwrap_or(&MASKED_BY_DEFAULT)
        .iter()
        .map(|category| category.parse::<SecurityCategory>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let results = Vec::<Result>::deserialize(native).map_err(|error| format!("native: {error}"))?;
    let mut spans: Vec<Span> = results
        .into_iter()
        .filter(|result| {
            result
                .category
                .parse::<SecurityCategory>()
                .is_ok_and(|category| categories.contains(&category))
        })
        .flat_map(|result| result.evidence_spans)
        .collect();
    spans.sort_by_key(|span| (span.start_byte, std::cmp::Reverse(span.end_byte)));
    let mut out = String::with_capacity(text.len());
    let mut end = 0;
    for span in spans {
        if span.end_byte > text.len()
            || !text.is_char_boundary(span.start_byte)
            || !text.is_char_boundary(span.end_byte)
            || span.start_byte > span.end_byte
        {
            return Err(format!(
                "span {}..{} does not fit the text: the report must come from scanning exactly this text",
                span.start_byte, span.end_byte
            ));
        }
        if span.start_byte < end {
            end = end.max(span.end_byte);
            continue;
        }
        out.push_str(&text[end..span.start_byte]);
        out.push_str(&replacement.replace("{label}", &span.label));
        end = span.end_byte;
    }
    out.push_str(&text[end..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::strategy::Strategy;
    use serde_json::json;

    fn span(label: &str, start: usize, end: usize) -> serde_json::Value {
        json!({"label": label, "start_byte": start, "end_byte": end})
    }

    #[test]
    fn replaces_only_the_chosen_categories() {
        let native = json!([
            {"category": "pii", "evidence_spans": [span("EMAIL", 5, 11)]},
            {"category": "dlp", "evidence_spans": [span("CREDENTIAL", 16, 19)]},
            {"category": "injection", "evidence_spans": [span("x", 20, 26)]},
        ]);
        let text = "mail a@b.de key XYZ attack";
        assert_eq!(
            redact(text, &native, Some(&["pii", "dlp"]), "[{label}]").unwrap(),
            "mail [EMAIL] key [CREDENTIAL] attack"
        );
        assert_eq!(
            redact(text, &native, Some(&["pii"]), "<{label}>").unwrap(),
            "mail <EMAIL> key XYZ attack"
        );
    }

    #[test]
    fn privacy_categories_by_default_and_both_spellings_of_a_category() {
        let native = json!([
            {"category": "pii", "evidence_spans": [span("EMAIL", 0, 6)]},
            {"category": "dynamic-pii", "evidence_spans": [span("person", 7, 15)]},
            {"category": "injection", "evidence_spans": [span("x", 16, 22)]},
        ]);
        let text = "a@b.de Jane Doe ignore";
        // The privacy categories mask the names too and leave the attack's evidence.
        assert_eq!(
            redact(text, &native, None, "[{label}]").unwrap(),
            "[EMAIL] [person] ignore"
        );
        assert_eq!(
            redact(text, &native, Some(&["injection"]), "[{label}]").unwrap(),
            "a@b.de Jane Doe [x]"
        );
        for spelling in ["dynamic_pii", "dynamic-pii"] {
            assert_eq!(
                redact(text, &native, Some(&[spelling]), "[{label}]").unwrap(),
                "a@b.de [person] ignore"
            );
        }
        assert!(redact(text, &native, Some(&["names"]), "[{label}]")
            .unwrap_err()
            .contains("names"));
    }

    #[test]
    fn overlapping_spans_become_one_replacement() {
        let native = json!([
            {"category": "pii", "evidence_spans": [span("B", 5, 15), span("A", 2, 8)]},
            {"category": "dlp", "evidence_spans": [span("C", 3, 6)]},
        ]);
        assert_eq!(
            redact(
                "0123456789abcdefghij",
                &native,
                Some(&["pii", "dlp"]),
                "[{label}]"
            )
            .unwrap(),
            "01[A]fghij"
        );
    }

    #[test]
    fn offsets_are_bytes_of_utf8_text() {
        let text = "Grüße an a@b.de";
        let start = text.find("a@").unwrap();
        let native =
            json!([{"category": "pii", "evidence_spans": [span("EMAIL", start, text.len())]}]);
        assert_eq!(
            redact(text, &native, Some(&["pii"]), "[{label}]").unwrap(),
            "Grüße an [EMAIL]"
        );
    }

    #[test]
    fn a_report_of_another_text_is_refused() {
        let native = json!([{"category": "pii", "evidence_spans": [span("EMAIL", 2, 40)]}]);
        assert!(redact("short", &native, Some(&["pii"]), "[{label}]").is_err());
        let native = json!([{"category": "pii", "evidence_spans": [span("EMAIL", 2, 3)]}]);
        assert!(redact("Grüße", &native, Some(&["pii"]), "[{label}]").is_err());
    }

    proptest::proptest! {
        /// Redacting the DLP findings of a scan leaves no 16-byte piece of a
        /// found secret (the whole secret when it is shorter) in the text.
        #[test]
        fn dlp_redaction_leaves_no_piece_of_a_found_secret(
            parts in proptest::collection::vec(proptest::prop_oneof![
                proptest::sample::select(vec![
                    "the deploy log", "Hallo Team,", "see ticket 42", "\n", " ", "\"", "=", ":",
                ]).prop_map(|piece: &str| piece.to_string()),
                "AKIA[A-Z2-7]{16}",
                "sk_live_[A-Za-z0-9]{24}",
                "(password|api_key|secret)[=:] ?[A-Za-z0-9!$%]{12,24}",
                "xoxb-[0-9]{12}-[0-9]{12}-[A-Za-z0-9]{24}",
                "glpat-[A-Za-z0-9_-]{20}",
            ], 1..8),
        ) {
            let text = parts.join(" ");
            let report = SCANNER.lock().unwrap().scan(&text).unwrap();
            let native = serde_json::to_value(&report.native).unwrap();
            let redacted = redact(&text, &native, Some(&["dlp"]), "[{label}]").unwrap();
            for span in report.native.iter().flat_map(|result| &result.evidence_spans) {
                let secret = &text.as_bytes()[span.start_byte..span.end_byte];
                for piece in secret.windows(secret.len().clamp(1, 16)) {
                    proptest::prop_assert!(
                        !redacted.as_bytes().windows(piece.len()).any(|window| window == piece),
                        "{:?} of {:?} left in {:?}", String::from_utf8_lossy(piece), span, redacted
                    );
                }
            }
        }
    }

    static SCANNER: std::sync::LazyLock<std::sync::Mutex<crate::Scanner>> =
        std::sync::LazyLock::new(|| {
            std::sync::Mutex::new(
                crate::Scanner::new(crate::ScannerConfig {
                    categories: vec![crate::SecurityCategory::Dlp],
                    max_level: crate::cascade::SecurityLevel::L1,
                    ..crate::ScannerConfig::default()
                })
                .unwrap(),
            )
        });
}
