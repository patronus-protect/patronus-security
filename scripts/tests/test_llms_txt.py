from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("_ark_generate_docs_llms", ROOT / "scripts" / "generate_docs.py")
GENERATE_DOCS = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = GENERATE_DOCS
SPEC.loader.exec_module(GENERATE_DOCS)

CONFIG = {
    "site_name": "Ark",
    "site_description": "A scanner.",
    "site_url": "https://example.org/ark/",
    "nav": [
        {"Home": "index.md"},
        {"How-to": [{"Deploy": [{"API": "how-to/api.md"}]}]},
        {"Compare": [{"Overview": "compare/index.md"}]},
        {"Changelog": "changelog.md"},
    ],
}


def page(name: str) -> str:
    return f"---\ntitle: T\ndescription: >-\n  About\n  {name}.\n---\n\n# Page\n"


def test_llms_txt_lists_every_page_with_url_and_description():
    assert GENERATE_DOCS.generate_llms_txt(CONFIG, page) == (
        "# Ark\n\n> A scanner.\n\n"
        "- [Home](https://example.org/ark/): About index.md.\n\n"
        "## How-to\n\n- [API](https://example.org/ark/how-to/api/): About how-to/api.md.\n\n"
        "## Compare\n\n- [Overview](https://example.org/ark/compare/): About compare/index.md.\n\n"
        "## More\n\n- [Changelog](https://example.org/ark/changelog/): About changelog.md.\n"
    )


def test_a_page_without_description_is_refused():
    with pytest.raises(SystemExit, match="index.md has no description"):
        GENERATE_DOCS.generate_llms_txt(CONFIG, lambda name: "# Page\n")
