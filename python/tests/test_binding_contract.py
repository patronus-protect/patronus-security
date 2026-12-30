"""The Python vs Rust contract of `SecurityGateway`: the gateway gives each row of
`tests/fixtures/binding_parity.jsonl` its expected L1 report, as the Rust
gateway does (`rust/tests/binding_parity.rs`), and every public method of the Rust
`SecurityGateway` has a Python counterpart or a reason on `NOT_IN_PYTHON`."""
import importlib.util
import re
import unittest
from pathlib import Path

from patronus_ark import SecurityGateway

REPO = Path(__file__).resolve().parents[2]
SECURITY = REPO / "rust/src/pipeline/security.rs"

_spec = importlib.util.spec_from_file_location(
    "core_binding_parity", REPO / "ark-core/python/tests/test_binding_parity.py"
)
core_binding_parity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(core_binding_parity)

# Rust methods without a Python method of the same name, each with the reason.
NOT_IN_PYTHON = {
    "new": "the constructor: `SecurityGateway(config)`",
    "check_categories": "`scan` checks its `categories` and raises `ValueError`",
    "register_external_l1": "takes a Rust `ExternalL1Detector` trait object",
    "should_download_assets_for": "doc(hidden) warmup helper for Rust tests",
    "distributed_execution": "distributed worker API of the Rust coordinator and ark-api",
    "extensions": "the loaded extensions for ark-api's status route; Python reads `warmup` logs",
    "scan_distributed_l1": "distributed worker API of the Rust coordinator",
    "shell_verdict": "Python takes it from Ark Core's `Scanner.shell_verdict`",
    "tool_verdict": "Python takes it from Ark Core's `Scanner.tool_verdict`",
    "gates_for_request": "per-request gate overlay of ark-api's HTTP layer",
    "dynamic_pii_request_config": "`enqueue(dynamic_pii=...)` checks the request with it and raises `ValueError`",
    "scan_with_control": "`scan(control=...)`",
    "scan_with_metadata": "`scan(metadata=...)`",
    "try_scan_categories": "Python raises instead of returning a `Result`: `scan_categories`",
    "scan_input": "takes a Rust `ExternalL1Input`; Python scans text with `scan`",
    "try_scan_input": "takes a Rust `ExternalL1Input`; Python scans text with `scan`",
    "prepare_assets_with_progress": "`prepare_assets(progress=...)`",
    "warmup_from_local_assets": "`warmup(local_only=True)`",
    "enqueue_test_work_delay_request": "test-util hook of the Rust queue tests",
    "enqueue_test_l3_delay_request": "test-util hook of the Rust queue tests",
    "enqueue_test_l3_delay_request_with_ttl": "test-util hook of the Rust queue tests",
    "enqueue_test_l3_delay_requests": "test-util hook of the Rust queue tests",
    "enqueue_test_l3_scheduler_requests": "test-util hook of the Rust queue tests",
    "enqueue_test_cancel_l3_request": "test-util hook of the Rust queue tests",
    "enqueue_test_dynamic_pii_dependency_request": "test-util hook of the Rust queue tests",
}

_IMPL = re.compile(r"^impl SecurityGateway \{\n(.*?)^\}", re.M | re.S)
_PUB_FN = re.compile(r"^    pub (?:async )?fn ([a-z0-9_]+)", re.M)


def rust_public_methods():
    """The public methods of the Rust `SecurityGateway`, from its `impl` blocks in
    `security.rs` and its submodules."""
    sources = [SECURITY, *sorted((SECURITY.parent / "security").glob("*.rs"))]
    return {
        name
        for source in sources
        for block in _IMPL.findall(source.read_text(encoding="utf-8"))
        for name in _PUB_FN.findall(block)
    }


class BindingContractTests(unittest.TestCase):
    def test_gateway_matches_the_binding_parity_file(self):
        rows = core_binding_parity.parity_rows()
        self.assertGreaterEqual(len(rows), 10, "the parity file lost rows")
        for row in rows:
            with self.subTest(row=row["id"]):
                report = SecurityGateway(row["config"]).scan(row["text"])
                self.assertEqual(core_binding_parity.project(report), row["expect"])

    def test_every_rust_method_has_a_python_counterpart_or_a_reason(self):
        rust = rust_public_methods()
        self.assertIn("scan_with_metadata", rust, "the impl blocks were not found")
        missing = sorted(
            name for name in rust - NOT_IN_PYTHON.keys() if not hasattr(SecurityGateway, name)
        )
        self.assertEqual(missing, [], "add a Python method or a reason to NOT_IN_PYTHON")
        stale = sorted(NOT_IN_PYTHON.keys() - rust)
        self.assertEqual(stale, [], "NOT_IN_PYTHON names methods Rust no longer has")
        bound = sorted(name for name in NOT_IN_PYTHON if hasattr(SecurityGateway, name))
        self.assertEqual(bound, [], "these have a Python method now: drop them from NOT_IN_PYTHON")


if __name__ == "__main__":
    unittest.main()
