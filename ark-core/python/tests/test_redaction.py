"""`redact` replaces the evidence spans of the chosen categories in the scanned text."""
import pytest
from patronus_ark_core import Scanner, redact


def span(label, start, end):
    return {"label": label, "text": "", "score": 1.0, "start_byte": start, "end_byte": end,
            "start_char": start, "end_char": end}


def report(*results):
    return {"input_bytes": 0, "wolf": None,
            "native": [{"category": category, "evidence_spans": spans} for category, spans in results]}


def test_redacts_pii_and_dlp_by_default_and_keeps_other_categories():
    text = "mail a@b.de key XYZ attack"
    scanned = report(("pii", [span("EMAIL", 5, 11)]), ("dlp", [span("CREDENTIAL", 16, 19)]),
                     ("injection", [span("ark.injection.x", 20, 26)]))

    assert redact(text, scanned) == "mail [EMAIL] key [CREDENTIAL] attack"
    assert redact(text, scanned, categories=["pii"], replacement="<{label}>") == \
        "mail <EMAIL> key XYZ attack"


def test_overlapping_spans_become_one_replacement():
    text = "0123456789abcdefghij"
    scanned = report(("pii", [span("B", 5, 15), span("A", 2, 8)]), ("dlp", [span("C", 3, 6)]))

    assert redact(text, scanned) == "01[A]fghij"


def test_redacts_a_real_report_of_non_ascii_text():
    text = "Grüße an anna.schmidt@example.com, Passwort 'Kx7#pLm2-vQ9z'."
    scanner = Scanner({"categories": ["pii", "dlp"]})

    redacted = redact(text, scanner.scan(text))

    assert "anna.schmidt@example.com" not in redacted
    assert redacted.startswith("Grüße an [EMAIL]")


def test_a_report_of_another_text_is_refused():
    with pytest.raises(ValueError, match="exactly this text"):
        redact("short", report(("pii", [span("EMAIL", 2, 40)])))
