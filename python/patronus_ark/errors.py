# SPDX-License-Identifier: AGPL-3.0-only
"""Ark's own error, on top of the error classes of `patronus_ark_core.errors`."""
from patronus_ark_core.errors import PatronusError


class WarmupError(PatronusError, ValueError, RuntimeError):
    """`SecurityGateway.warmup()` or `prepare_assets()` failed. A `ValueError` as warmup
    raised it before and a `RuntimeError`, as a failed download or model initialization is
    one. Its fields are those of a `SecurityFailure`: `stage`, `kind`, `retryable`,
    `detector_id` and `level`; `str(error)` is the failure's message."""

    stage: str
    kind: str
    retryable: bool
    detector_id: str | None
    level: str | None

    def __init__(
        self, message: str, stage: str, kind: str, retryable: bool,
        detector_id: str | None = None, level: str | None = None,
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.kind = kind
        self.retryable = retryable
        self.detector_id = detector_id
        self.level = level


__all__ = ["WarmupError"]
