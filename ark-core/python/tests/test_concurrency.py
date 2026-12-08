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
with ThreadPoolExecutor(max_workers=3) as pool:
    future = pool.submit(scanner.scan, " a", categories=["injection"], control=control)
    # Allow the worker to acquire the scanner before the second call queues behind it.
    time.sleep(0.01)
    queued = pool.submit(scanner.scan, "", categories=["injection"])
    # A deadline counts the wait for the scanner, too.
    expiring = pool.submit(scanner.scan, "", categories=["injection"],
                           control=ScanControl(timeout_ms=20))
    time.sleep(0.05)
    assert not future.done()
    assert not queued.done(), "a simultaneous call must wait for the running scan"
    if mode == "cancel":
        control.cancel()
    done, _ = wait([future, queued, expiring], timeout=3)
    assert done == {future, queued, expiring}, "Core must finish cancelled/deadline work before the host wait expires"
    try:
        future.result()
    except (CancelledError if mode == "cancel" else TimeoutError):
        pass
    else:
        raise AssertionError("active work must not return a partial successful report")
    assert queued.result()["wolf"]["document_logit"] == 0.0, "the queued call runs once the scanner is free"
    try:
        expiring.result()
    except TimeoutError:
        pass
    else:
        raise AssertionError("a deadline that expires while waiting must fail the call")
assert scanner.scan("", categories=["injection"])["wolf"]["document_logit"] == 0.0
'''


@pytest.mark.parametrize("mode", ["cancel", "deadline"])
def test_same_scanner_queues_calls_cancellation_and_reuse(tmp_path, mode):
    fixtures = Path(__file__).resolve().parents[2] / "tests/fixtures"
    shutil.copyfile(fixtures / "wolf_cancellable.onnx", tmp_path / "model_fp16.onnx")
    shutil.copyfile(fixtures / "tokenizer.mmbpe", tmp_path / "tokenizer.mmbpe")
    (tmp_path / "config.json").write_text(json.dumps({"num_labels": 1}))
    child = subprocess.run(
        [sys.executable, "-c", SCRIPT, str(tmp_path), mode],
        capture_output=True, text=True, timeout=30,
    )
    assert child.returncode == 0, child.stdout + child.stderr
