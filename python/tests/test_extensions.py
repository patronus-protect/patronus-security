"""Extensions from Python: the gateway config carries `extensions` and `licence_file` to the Rust
core, which refuses an extension without a licence and a licence it cannot trust, before it
fetches anything. Loading a package is tested in Rust (`rust/tests/extensions.rs`): only the
Patronus key signs packages and licences, and a wheel trusts no other."""

import json
import tempfile
import unittest
from pathlib import Path

from patronus_ark import SecurityGateway, WarmupError

EXTENSION = {"repo": "patronus-test/example", "revision": "0" * 40}


def gateway(models, **config):
    return SecurityGateway(
        {
            "categories": ["injection"],
            "max_level": "l1",
            "download": "never",
            "cache_root": models,
            **config,
        }
    )


class ExtensionTests(unittest.TestCase):
    def test_an_extension_needs_a_licence_file(self):
        with tempfile.TemporaryDirectory() as models:
            with self.assertRaisesRegex(WarmupError, "extensions need a licence_file"):
                gateway(models, extensions=[EXTENSION]).warmup()

    def test_a_licence_not_signed_by_patronus_is_refused(self):
        with tempfile.TemporaryDirectory() as models:
            licence = Path(models) / "licence.json"
            payload = json.dumps(
                {"customer": "acme", "repos": [EXTENSION["repo"]], "issued": "2026-12-20"}
            )
            licence.write_text(json.dumps({"payload": payload, "signature": "00" * 64}))
            with self.assertRaisesRegex(WarmupError, "not signed by a trusted key"):
                gateway(models, extensions=[EXTENSION], licence_file=str(licence)).warmup()

    def test_a_missing_licence_file_is_named(self):
        with tempfile.TemporaryDirectory() as models:
            missing = str(Path(models) / "missing.json")
            with self.assertRaisesRegex(WarmupError, "missing.json"):
                gateway(models, extensions=[EXTENSION], licence_file=missing).warmup()


if __name__ == "__main__":
    unittest.main()
