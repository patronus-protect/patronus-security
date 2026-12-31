"""Exercise the real Python/Core/ORT boundary in bounded child processes."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


SCRIPT = r'''
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from patronus_ark_core import Scanner, ScanControl, CancelledError

scanner = Scanner({
    "categories": ["injection"],
    "models": {"native:injection_l1": False},
    "execution_backend": "cpu",
    "wolf": {"bundle_dir": sys.argv[1], "threshold": 0.8, "precision": "fp16"},
})
mode = sys.argv[2]
control = ScanControl(timeout_ms=5000 if mode == "cancel" else 1000)
with ThreadPoolExecutor(max_workers=2) as pool:
    future = pool.submit(scanner.scan, " a", categories=["injection"], control=control)
    # Allow the first call to start.
    time.sleep(0.01)
    other = pool.submit(scanner.scan, "", categories=["injection"])
    assert other.result(timeout=0.8)["wolf"]["document_logit"] == 0.0
    assert not future.done(), "a simultaneous call must not wait for the running scan"
    if mode == "cancel":
        control.cancel()
    done, _ = wait([future], timeout=3)
    assert done == {future}, "Core must finish cancelled/deadline work before the host wait expires"
    try:
        future.result()
    except (CancelledError if mode == "cancel" else TimeoutError):
        pass
    else:
        raise AssertionError("active work must not return a partial successful report")
assert scanner.scan("", categories=["injection"])["wolf"]["document_logit"] == 0.0
'''


@pytest.mark.parametrize("mode", ["cancel", "deadline"])
def test_same_scanner_runs_calls_at_once_cancellation_and_reuse(tmp_path, mode):
    fixtures = Path(__file__).resolve().parents[2] / "tests/fixtures"
    shutil.copyfile(fixtures / "wolf_cancellable.onnx", tmp_path / "model_fp16.onnx")
    shutil.copyfile(fixtures / "tokenizer.mmbpe", tmp_path / "tokenizer.mmbpe")
    (tmp_path / "config.json").write_text(json.dumps({"num_labels": 1}))
    child = subprocess.run(
        [sys.executable, "-c", SCRIPT, str(tmp_path), mode],
        capture_output=True, text=True, timeout=30,
    )
    assert child.returncode == 0, child.stdout + child.stderr
