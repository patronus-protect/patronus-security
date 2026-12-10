# SPDX-License-Identifier: MIT
"""Detectors on the scanners of Patronus Ark Core, which are built once per configuration and process."""
from typing import Any

from haystack.core.serialization import default_from_dict, default_to_dict
from patronus_ark_core import Scanner
from patronus_ark_core.presets import detected, shared_scanner


class Detector:
    """Finds the classes of a scanner configuration in a text. The scanner, and with it any model download, is built
    on the first call or by `warm_up()`."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self._scanner: Scanner | None = None

    def warm_up(self) -> None:
        if self._scanner is None:
            self._scanner = shared_scanner(self.config)

    def detect(self, text: str) -> list[str]:
        self.warm_up()
        return detected(self._scanner.scan(text))  # type: ignore[union-attr]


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
