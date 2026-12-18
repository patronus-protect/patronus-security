# SPDX-License-Identifier: MIT OR Apache-2.0
"""The errors Ark Core and Ark raise. Every class derives from `PatronusError` and from the
built-in class the call raised before, so existing `except ValueError`, `except RuntimeError`
and `except TimeoutError` branches keep catching it."""


class PatronusError(Exception):
    """Base class of the errors Ark Core and Ark raise for a scan, a verdict or a warmup."""


class ConfigError(PatronusError, ValueError, RuntimeError):
    """An invalid scanner configuration. A `ValueError` as Core raised it and a
    `RuntimeError` as Ark's `scan` raised it."""


class InputLimitError(PatronusError, RuntimeError):
    """The input exceeds `max_input_bytes`."""


class FindingLimitError(PatronusError, RuntimeError):
    """The findings exceed `max_findings`."""


class AssetError(PatronusError, RuntimeError):
    """A model asset is missing, unverified or cannot be downloaded."""


class InferenceError(PatronusError, RuntimeError):
    """A model inference (Wolf) failed."""


class DetectorError(PatronusError, RuntimeError):
    """A native detector, a Cat shell verdict or a Husky tool-call verdict failed."""


class CancelledError(PatronusError, RuntimeError):
    """The scan's `ScanControl` was cancelled."""


class DeadlineExceededError(PatronusError, TimeoutError):
    """The scan's `ScanControl` deadline passed."""


class GatedOffError(PatronusError, RuntimeError):
    """`shell_verdict`/`tool_verdict` while the `l1` gate or the model's `models` gate
    switches Cat or Husky off."""


# `ScanError::kind()` of the Rust scanner to its class; the bindings raise through it.
_SCAN_ERRORS = {
    "config": ConfigError,
    "input_limit": InputLimitError,
    "finding_limit": FindingLimitError,
    "detector": DetectorError,
    "shell": DetectorError,
    "tool": DetectorError,
    "cancelled": CancelledError,
    "deadline_exceeded": DeadlineExceededError,
    "asset": AssetError,
    "inference": InferenceError,
    "gated_off": GatedOffError,
}


def _scan_error(kind: str, message: str) -> PatronusError:
    """The error of a Rust `ScanError` with `kind` and `message`."""
    return _SCAN_ERRORS[kind](message)


__all__ = [
    "PatronusError", "ConfigError", "InputLimitError", "FindingLimitError", "AssetError",
    "InferenceError", "DetectorError", "CancelledError", "DeadlineExceededError", "GatedOffError",
]
