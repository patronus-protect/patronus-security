# SPDX-License-Identifier: MIT OR Apache-2.0
"""Scanner configurations for the checks the Patronus integrations offer: one place for the classes, the models
behind them and what gets downloaded."""
import json
import threading
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal

from ._patronus_ark_core import Scanner
from .types import ScanReport, ScannerConfig

Download = Literal["missing", "never"]

PRIVACY_CATEGORIES = ("pii", "dlp")
SECURITY_CLASSES = ("injection", "jailbreak", "prompt_extraction", "tool_poisoning", "exfiltration")
# Exfiltration is off by default: its built-in model reports ordinary messages with an address too often.
DEFAULT_SECURITY_CLASSES = SECURITY_CLASSES[:4]
MODERATION_CLASSES = ("toxic_language", "harmful_content")


def check_classes(classes: Sequence[str], valid: Sequence[str], *, name: str = "classes") -> list[str]:
    """`classes` as a list, or `ValueError` if it is empty or names one not in `valid`."""
    if not classes:
        raise ValueError(f"`{name}` must name at least one of: {', '.join(valid)}.")
    _check_known(classes, valid, name)
    return list(classes)


def model_settings(cache_root: str | None = None, download: Download = "missing") -> dict[str, Any]:
    """The part of a scanner configuration that says where models live and whether they may be downloaded."""
    if download not in ("missing", "never"):
        raise ValueError(f"Unknown download value '{download}'. Valid values are: missing, never.")
    return {"download": download, **({"cache_root": cache_root} if cache_root else {})}


def security_config(
    classes: Iterable[str] = DEFAULT_SECURITY_CLASSES, *, wolf: bool = True, cache_root: str | None = None,
    download: Download = "missing",
) -> ScannerConfig:
    """The L1 cascade for each attack class in `classes`; with `wolf`, Wolf Defender Edge checks unclear injection
    cases. An empty `classes` names nothing to check: Core builds no scanner from that configuration, so check
    `config["categories"]` before building one."""
    classes = _check_known(list(classes), SECURITY_CLASSES, "classes")
    config: dict[str, Any] = {
        "categories": classes,
        "cascade": {"modules": {
            c: {"l1_model": {"builtin": "instruction_injection" if c == "injection" else c}} for c in classes
        }},
        **model_settings(cache_root, download),
    }
    if wolf and "injection" in classes:
        config.update({"max_level": "l3", "wolf": {"model": "edge"}, "download_categories": ["injection"]})
    return config  # type: ignore[return-value]


def moderation_config(
    classes: Iterable[str] = MODERATION_CLASSES, *, tiger_guard: bool = True, cache_root: str | None = None,
    download: Download = "missing",
) -> ScannerConfig:
    """The L1 model for each class in `classes`; with `tiger_guard`, Tiger Guard checks unclear cases. An empty
    `classes` names nothing to check: Core builds no scanner from that configuration, so check
    `config["categories"]` before building one."""
    classes = _check_known(list(classes), MODERATION_CLASSES, "classes")
    config: dict[str, Any] = {
        "categories": classes,
        "cascade": {"modules": {c: {"l1_model": {"builtin": c}} for c in classes}},
        **model_settings(cache_root, download),
    }
    if tiger_guard and classes:
        config.update({"max_level": "l3", "tiger_guard": {}, "download_categories": classes})
    return config  # type: ignore[return-value]


def shell_config(*, cache_root: str | None = None, download: Download = "missing") -> ScannerConfig:
    """A verdict-only scanner for `Scanner.shell_verdict` with Cat's command model: no text rules, so it starts
    fast; `scan` on it is an error."""
    return {"categories": [], "shell": {}, "download_categories": ["shell_command"],  # type: ignore[return-value]
            **model_settings(cache_root, download)}


_scanners: dict[str, Scanner] = {}
_scanners_lock = threading.Lock()


def shared_scanner(config: Mapping[str, Any]) -> Scanner:
    """The scanner for `config`, built once per process: callers with the same configuration share it and its
    loaded models. Core queues simultaneous calls."""
    key = json.dumps(config, sort_keys=True)
    with _scanners_lock:
        if key not in _scanners:
            _scanners[key] = Scanner(dict(config))
        return _scanners[key]


def detected(report: ScanReport) -> list[str]:
    """The classes a scan report detected, sorted."""
    return sorted({d["module"] for d in report.get("decision") or [] if d["outcome"] == "detected"})


def _check_known(classes: list[str], valid: Sequence[str], name: str) -> list[str]:
    if unknown := sorted(set(classes) - set(valid)):
        raise ValueError(f"Unknown {name}: {', '.join(unknown)}. Valid {name} are: {', '.join(valid)}.")
    return classes
