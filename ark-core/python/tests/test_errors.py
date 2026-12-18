import pytest

from patronus_ark_core import (
    AssetError, CancelledError, ConfigError, DeadlineExceededError, DetectorError,
    FindingLimitError, GatedOffError, InferenceError, InputLimitError, PatronusError, ScanControl,
    Scanner, prepare_assets,
)
from patronus_ark_core.errors import _SCAN_ERRORS


def test_every_error_keeps_the_builtin_class_raised_before():
    legacy = {
        ConfigError: (ValueError, RuntimeError),
        InputLimitError: (RuntimeError,),
        FindingLimitError: (RuntimeError,),
        AssetError: (RuntimeError,),
        InferenceError: (RuntimeError,),
        DetectorError: (RuntimeError,),
        CancelledError: (RuntimeError,),
        DeadlineExceededError: (TimeoutError,),
        GatedOffError: (RuntimeError,),
    }
    for error, bases in legacy.items():
        assert issubclass(error, PatronusError)
        assert all(issubclass(error, base) for base in bases), error


def test_every_rust_scan_error_kind_has_a_class():
    # The names of `ScanError::kind()` in `ark-core/src/scanner.rs`.
    assert set(_SCAN_ERRORS) == {
        "config", "input_limit", "finding_limit", "detector", "cancelled", "deadline_exceeded",
        "asset", "inference", "shell", "tool", "gated_off",
    }


def test_config_errors_are_config_error_and_still_value_error():
    with pytest.raises(ConfigError, match="invalid scanner configuration") as raised:
        Scanner({"max_findings": 0})
    assert isinstance(raised.value, ValueError)
    with pytest.raises(ConfigError, match="shell is not configured"):
        Scanner().shell_verdict("ls")


def test_limits_deadline_and_cancellation_raise_their_classes():
    scanner = Scanner({"max_input_bytes": 8})
    with pytest.raises(InputLimitError, match="input exceeds 8 bytes"):
        scanner.scan("x" * 9)
    with pytest.raises(DeadlineExceededError):
        scanner.scan("hello", control=ScanControl(timeout_ms=0))
    control = ScanControl()
    control.cancel()
    with pytest.raises(CancelledError):
        control.check()
    with pytest.raises(FindingLimitError, match="findings exceed 1"):
        Scanner({"categories": ["pii"], "max_findings": 1}).scan(
            "alice" + "@example.org and bob" + "@example.net", categories=["pii"]
        )


def test_missing_assets_raise_asset_error(tmp_path):
    with pytest.raises(AssetError, match="holds no Cat block"):
        prepare_assets({"shell": {"block_path": str(tmp_path / "cat.safetensors")}})


def test_gated_off_is_a_patronus_error(tmp_path):
    missing = {"block_path": str(tmp_path / "missing.safetensors"), "block_sha256": "0" * 64}
    with pytest.raises(PatronusError) as raised:
        Scanner({"l1": False, "shell": missing}).shell_verdict("ls")
    assert type(raised.value) is GatedOffError
