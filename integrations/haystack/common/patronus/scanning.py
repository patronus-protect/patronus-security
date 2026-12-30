# SPDX-License-Identifier: MIT
"""Detectors on the scanners of Patronus Ark Core, which are built once per configuration and process."""
from collections.abc import Collection
from typing import Any

from haystack.core.serialization import default_from_dict, default_to_dict
from patronus_ark_core import ScanControl, ScanReport, Scanner
from patronus_ark_core.presets import detected, shared_scanner


class Detector:
    """Scans texts with the scanner of a configuration, each scan within `timeout_ms` if set. The scanner, and with it
    any model download, is built on the first call or by `warm_up()`."""

    def __init__(self, config: dict[str, Any], timeout_ms: int | None = None) -> None:
        self.config = config
        self.timeout_ms = timeout_ms
        self._scanner: Scanner | None = None

    def warm_up(self) -> None:
        if self._scanner is None:
            self._scanner = shared_scanner(self.config)

    def scan(self, text: str) -> ScanReport:
        """The scan report for `text`; `TimeoutError` past `timeout_ms`."""
        self.warm_up()
        control = None if self.timeout_ms is None else ScanControl(self.timeout_ms)
        return self._scanner.scan(text, control=control)  # type: ignore[union-attr]

    def detect(self, text: str, ignored: Collection[str] = ()) -> list[str]:
        """The classes of the configuration found in `text`, without the `ignored` ones."""
        return detected(self.scan(text), ignored)


class Configured:
    """A component configured by `settings` (its init parameters) that detects with `detector`."""

    settings: dict[str, Any]
    detector: Detector

    def warm_up(self) -> None:
        """Build the scanner and download missing models. Pipelines and Agents call this before the first run."""
        self.detector.warm_up()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the component to a dictionary."""
        return default_to_dict(self, **self.settings)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Any:
        """Deserialize the component from a dictionary."""
        return default_from_dict(cls, data)
