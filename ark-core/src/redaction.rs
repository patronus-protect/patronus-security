// SPDX-License-Identifier: MIT OR Apache-2.0
//! Replace the findings of a scan report in the scanned text: the one
//! implementation behind `redact` in the Python and Node bindings.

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

/// `text` with every evidence span of `categories` in `native` (a scan
/// report's `native` list, as JSON) replaced by `replacement`, in which
/// `{label}` stands for the span's label.
///
/// `native` must come from scanning exactly `text`. Overlapping spans become
/// one replacement with the label of the span that starts first (the longer
/// one on a tie), so no finding is left half visible.
pub fn redact(
    text: &str,
    native: &serde_json::Value,
    categories: &[&str],
    replacement: &str,
) -> std::result::Result<String, String> {
    let results = Vec::<Result>::deserialize(native).map_err(|error| format!("native: {error}"))?;
    let mut spans: Vec<Span> = results
        .into_iter()
        .filter(|result| categories.contains(&result.category.as_str()))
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
            redact(text, &native, &["pii", "dlp"], "[{label}]").unwrap(),
            "mail [EMAIL] key [CREDENTIAL] attack"
        );
        assert_eq!(
            redact(text, &native, &["pii"], "<{label}>").unwrap(),
            "mail <EMAIL> key XYZ attack"
        );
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
                &["pii", "dlp"],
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
            redact(text, &native, &["pii"], "[{label}]").unwrap(),
            "Grüße an [EMAIL]"
        );
    }

    #[test]
    fn a_report_of_another_text_is_refused() {
        let native = json!([{"category": "pii", "evidence_spans": [span("EMAIL", 2, 40)]}]);
        assert!(redact("short", &native, &["pii"], "[{label}]").is_err());
        let native = json!([{"category": "pii", "evidence_spans": [span("EMAIL", 2, 3)]}]);
        assert!(redact("Grüße", &native, &["pii"], "[{label}]").is_err());
    }
}
