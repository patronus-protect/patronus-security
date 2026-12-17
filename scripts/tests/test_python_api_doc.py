from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("_ark_generate_docs_python_api", ROOT / "scripts" / "generate_docs.py")
GENERATE_DOCS = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = GENERATE_DOCS
SPEC.loader.exec_module(GENERATE_DOCS)


def test_async_methods_and_keyword_options_are_documented():
    source = '''
class SecurityGateway:
    async def scan_async(self, text: str, **options) -> ScanReport:
        """Scan on a worker thread."""
    def _private(self):
        """Hidden."""
'''
    (node,) = ast.parse(source).body
    lines = GENERATE_DOCS._python_class_doc(node)
    assert "### `async scan_async(text: str, **options) -> ScanReport`" in lines
    assert not any("_private" in line for line in lines)
