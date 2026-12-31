"""`extract_file` and `undecodable_note` reach Core; what they read is tested there."""
from patronus_ark_core import extract_file, undecodable_note

NOTE = "Patronus did not check this file (image)."


def test_a_file_gives_its_text_or_a_note():
    assert extract_file(b"%PDF- is only text here") == ("%PDF- is only text here", None)
    image = b"\x89PNG\r\n\x1a\n" + b"\xff" * 64
    assert extract_file(image) == (None, NOTE)
    assert undecodable_note(image.decode(errors="replace")) == NOTE
    assert undecodable_note("plain text") is None
