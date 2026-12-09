# SPDX-License-Identifier: MIT
"""Scanners of Patronus Ark Core, built once per configuration and process."""
import json
import threading
from collections.abc import Sequence
from typing import Any, Literal

from haystack.core.serialization import default_from_dict, default_to_dict
from patronus_ark_core import Scanner

Download = Literal["missing", "never"]

_scanners: dict[str, Scanner] = {}
_lock = threading.Lock()


def scanner(config: dict[str, Any]) -> Scanner:
    """The scanner for `config`. Components and hooks with the same configuration share one, and with it the
    loaded models; Core queues simultaneous calls."""
    key = json.dumps(config, sort_keys=True)
    with _lock:
        if key not in _scanners:
            _scanners[key] = Scanner(config)
        return _scanners[key]


def model_settings(model_dir: str | None, download: Download) -> dict[str, Any]:
    """The part of a scanner configuration that says where models live and whether they may be downloaded."""
    if download not in ("missing", "never"):
        raise ValueError(f"Unknown download value '{download}'. Valid values are: missing, never.")
    return {"download": download, **({"cache_root": model_dir} if model_dir else {})}


def detected(report: Any) -> list[str]:
    """The classes a scan report detected, sorted."""
    return sorted({d["module"] for d in report.get("decision") or [] if d["outcome"] == "detected"})


class Detector:
    """Finds the classes of a scanner configuration in a text. The scanner, and with it any model download, is built
    on the first call or by `warm_up()`."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self._scanner: Scanner | None = None

    def warm_up(self) -> None:
        if self._scanner is None:
            self._scanner = scanner(self.config)

    def detect(self, text: str) -> list[str]:
        self.warm_up()
        return detected(self._scanner.scan(text))  # type: ignore[union-attr]


def check_classes(classes: Sequence[str], valid: Sequence[str]) -> list[str]:
    """`classes` as a list, or raise if it is empty or names a class not in `valid`."""
    if not classes:
        raise ValueError(f"`classes` must name at least one of: {', '.join(valid)}.")
    if unknown := sorted(set(classes) - set(valid)):
        raise ValueError(f"Unknown classes: {', '.join(unknown)}. Valid classes are: {', '.join(valid)}.")
    return list(classes)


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
