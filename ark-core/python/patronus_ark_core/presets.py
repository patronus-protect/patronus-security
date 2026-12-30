# SPDX-License-Identifier: MIT OR Apache-2.0
"""Scanner configurations for the checks the Patronus integrations offer: one place for the classes, the models
behind them and what gets downloaded.

Every preset sets `download` to `"missing"` unless you pass `download="never"`: a scanner built from a preset
downloads missing model files once, while it is built. A bare `Scanner` config without `download` never downloads."""
import json
import threading
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any, Literal

from ._patronus_ark_core import Scanner
from .types import ScanReport, ScannerConfig

__all__ = [
    "Download", "L1Cuts", "PRIVACY_CATEGORIES", "DYNAMIC_PII", "SECURITY_CLASSES", "DEFAULT_SECURITY_CLASSES",
    "USER_ONLY_CLASSES", "MODERATION_CLASSES", "check_classes", "model_settings", "merge_config", "privacy_config", "security_config", "moderation_config",
    "shell_config", "shared_scanner", "detected",
]

Download = Literal["missing", "never"]
L1Cuts = Literal["fast", "wolf", "wolf_hard", "default", "hard"]
# The injection model's `l1_model.cuts` per `l1_cuts` value; None leaves them to Core. "default" and "hard" are the
# earlier names of "wolf" and "wolf_hard".
_L1_CUTS: dict[str, str | None] = {
    "fast": "fast", "wolf": None, "wolf_hard": "wolf_hard", "default": None, "hard": "wolf_hard",
}

PRIVACY_CATEGORIES = ("pii", "dlp")
# Names, places and other entities by label, found by mGLiNERx (about 320 MB with the shared graph,
# plus about 6 MB per expert); its results carry the category `dynamic-pii`.
DYNAMIC_PII = "dynamic_pii"
SECURITY_CLASSES = ("injection", "jailbreak", "prompt_extraction", "tool_poisoning", "exfiltration")
# Exfiltration is off by default: its built-in model reports ordinary messages with an address too often.
DEFAULT_SECURITY_CLASSES = SECURITY_CLASSES[:4]
# To look for only in what a user writes, not in tool results or documents: users try jailbreaks, and the model
# takes harmless output, such as a test log, for one.
USER_ONLY_CLASSES = ("jailbreak",)
MODERATION_CLASSES = ("toxic_language", "harmful_content")


def check_classes(classes: Sequence[str], valid: Sequence[str], *, name: str = "classes") -> list[str]:
    """`classes` as a list, or `ValueError` if it is empty or names one not in `valid`."""
    if not classes:
        raise ValueError(f"`{name}` must name at least one of: {', '.join(valid)}.")
    _check_known(classes, valid, name)
    return list(classes)


def model_settings(cache_root: str | None = None, download: Download = "missing") -> dict[str, Any]:
    """The part of a scanner configuration that says where models live and whether they may be downloaded. The
    `"missing"` default differs from a bare `Scanner` config, which never downloads without `download`."""
    if download not in ("missing", "never"):
        raise ValueError(f"Unknown download value '{download}'. Valid values are: missing, never.")
    return {"download": download, **({"cache_root": cache_root} if cache_root else {})}


def merge_config(config: Mapping[str, Any], overrides: Mapping[str, Any] | None) -> dict[str, Any]:
    """`config` with `overrides` laid over it: a mapping merges key by key into the mapping it replaces, `None`
    removes the key, any other value replaces it. Neither argument is changed."""
    merged = dict(config)
    for key, value in (overrides or {}).items():
        if value is None:
            merged.pop(key, None)
        elif isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = merge_config(merged[key], value)
        else:
            merged[key] = value
    return merged


def privacy_config(
    categories: Iterable[str] = PRIVACY_CATEGORIES, *, labels: Sequence[str] | None = None,
    experts: Sequence[str] | None = None, threshold: float | None = None,
    label_thresholds: Mapping[str, float] | None = None, threads: int = 1, cache_root: str | None = None,
    download: Download = "missing", overrides: Mapping[str, Any] | None = None,
) -> ScannerConfig:
    """The rules for personal data (`pii`) and secrets (`dlp`) in `categories`, and with `labels` mGLiNERx's
    entities for those labels (category `dynamic_pii`, added to `categories`; it also runs without `pii` and
    `dlp`). `experts` are the mGLiNERx experts it loads and downloads (none by default: the shared graph alone),
    `threshold` its lowest score (0 to 1), `label_thresholds` one per label and `threads` its ONNX threads. Like
    every preset it sets `download="missing"` by default, unlike a bare `Scanner` config (`"never"`)."""
    categories = list(categories)
    dynamic: dict[str, Any] = {}
    if experts is not None:
        dynamic["experts"] = list(experts)
    if threshold is not None:
        dynamic["threshold"] = threshold
    if label_thresholds is not None:
        dynamic["label_thresholds"] = dict(label_thresholds)
    if labels is None:
        if DYNAMIC_PII in categories or dynamic:
            given = ", ".join(dynamic) or DYNAMIC_PII
            raise ValueError(f"`{given}` needs `labels`: the entity labels for mGLiNERx to find.")
    elif DYNAMIC_PII not in categories:
        categories.append(DYNAMIC_PII)
    categories = check_classes(categories, (*PRIVACY_CATEGORIES, DYNAMIC_PII), name="categories")
    runtime = _threads(threads)
    config: dict[str, Any] = {"categories": categories, **model_settings(cache_root, download)}
    if labels is not None:
        config.update({"dynamic_pii": {"labels": list(labels), **dynamic}, **runtime})
    return merge_config(config, overrides)  # type: ignore[return-value]


def security_config(
    classes: Iterable[str] = DEFAULT_SECURITY_CLASSES, *, wolf: bool = True, l1_cuts: L1Cuts = "wolf",
    routing: bool = False, threads: int = 1, parallel_windows: bool = False, cache_root: str | None = None,
    download: Download = "missing", overrides: Mapping[str, Any] | None = None,
) -> ScannerConfig:
    """The L1 cascade for each attack class in `classes`; with `wolf`, Wolf Defender Edge checks unclear injection
    cases. `l1_cuts` says how many texts the injection L1 model hands to Wolf: `"wolf"` all unclear ones,
    `"wolf_hard"` fewer at clearly more false positives, `"fast"` the fewest (about 95 % less work) at very few false
    positives but lets about two thirds of the attacks pass. With `routing`, Orca Sonar Commander (about 16 MB) first
    tells what kind of text it is, and the injection L1 model reads it with its module for that kind. Both apply only
    where Wolf runs, also after `overrides`; without Wolf the L1 model keeps its own cuts. `threads` are the ONNX
    threads per model run (1 is Core's default), and with `parallel_windows` Wolf reads the windows of a long text
    side by side. `download`
    defaults to `"missing"`, so the scanner fetches Wolf's model files while it is built; a bare `Scanner` config
    never downloads without `download`, so pass `download="never"` for offline use. An empty `classes` names nothing to
    check: Core builds no scanner from that configuration, so check `config["categories"]` before building one.
    `overrides` are Core configuration keys laid over the result (see `merge_config`), e.g.
    `{"wolf": {"threshold": 0.7}}`."""
    classes = _check_known(list(classes), SECURITY_CLASSES, "classes")
    if l1_cuts not in _L1_CUTS:
        raise ValueError(f"Unknown l1_cuts value '{l1_cuts}'. Valid values are: {', '.join(_L1_CUTS)}.")
    config: dict[str, Any] = {
        "categories": classes,
        "cascade": {"modules": {
            c: {"l1_model": {"builtin": "instruction_injection" if c == "injection" else c}} for c in classes
        }},
        **model_settings(cache_root, download), **_threads(threads),
    }
    if wolf and "injection" in classes:
        config.update({"max_level": "l3", "wolf": {"model": "edge", **_execution(parallel_windows)},
                       "download_categories": ["injection"]})
        # Core refuses the cuts in front of Wolf where `overrides` switch Wolf off.
        final = merge_config(config, overrides)
        if final.get("max_level", "l3") == "l3" and "wolf" in final and final.get("l3") is not False:
            if cuts := _L1_CUTS[l1_cuts]:
                config["cascade"]["modules"]["injection"]["l1_model"]["cuts"] = cuts
            if routing:
                config["routing"] = {"enabled": True}
    return merge_config(config, overrides)  # type: ignore[return-value]


def moderation_config(
    classes: Iterable[str] = MODERATION_CLASSES, *, tiger_guard: bool = True, threads: int = 1,
    parallel_windows: bool = False, cache_root: str | None = None, download: Download = "missing",
    overrides: Mapping[str, Any] | None = None,
) -> ScannerConfig:
    """The L1 model for each class in `classes`; with `tiger_guard`, Tiger Guard checks unclear cases.
    `threads` and `parallel_windows` as for `security_config`, here for Tiger Guard. `download`
    defaults to `"missing"` (Tiger Guard's model files are fetched while the scanner is built), unlike a bare
    `Scanner` config; pass `download="never"` for offline use. An empty
    `classes` names nothing to check: Core builds no scanner from that configuration, so check
    `config["categories"]` before building one. `overrides` as for `security_config`."""
    classes = _check_known(list(classes), MODERATION_CLASSES, "classes")
    config: dict[str, Any] = {
        "categories": classes,
        "cascade": {"modules": {c: {"l1_model": {"builtin": c}} for c in classes}},
        **model_settings(cache_root, download), **_threads(threads),
    }
    if tiger_guard and classes:
        config.update({"max_level": "l3", "tiger_guard": _execution(parallel_windows), "download_categories": classes})
    return merge_config(config, overrides)  # type: ignore[return-value]


def shell_config(
    *, cache_root: str | None = None, download: Download = "missing", overrides: Mapping[str, Any] | None = None,
) -> ScannerConfig:
    """A verdict-only scanner for `Scanner.shell_verdict` with Cat's command model: no text rules, so it starts
    fast; `scan` on it is an error. `download` defaults to `"missing"` (Cat's block is fetched while the scanner is
    built), unlike a bare `Scanner` config; pass `download="never"` for offline use. `overrides` as for
    `security_config`, e.g. `{"shell": {"policy_dirs": [...]}}`."""
    config = {"categories": [], "shell": {}, "download_categories": ["shell_command"],
              **model_settings(cache_root, download)}
    return merge_config(config, overrides)  # type: ignore[return-value]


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


def detected(report: ScanReport, ignored: Collection[str] = ()) -> list[str]:
    """The classes a scan report detected, sorted, without the `ignored` ones (such as `USER_ONLY_CLASSES`)."""
    return sorted({d["module"] for d in report.get("decision") or [] if d["outcome"] == "detected"} - set(ignored))


def _threads(threads: int) -> dict[str, Any]:
    if threads < 1:
        raise ValueError(f"`threads` must be at least 1, not {threads}.")
    return {"onnx_runtime": {"intra_threads": threads}} if threads > 1 else {}


def _execution(parallel_windows: bool) -> dict[str, Any]:
    return {"execution": {"parallel_windows": True}} if parallel_windows else {}


def _check_known(classes: list[str], valid: Sequence[str], name: str) -> list[str]:
    if unknown := sorted(set(classes) - set(valid)):
        raise ValueError(f"Unknown {name}: {', '.join(unknown)}. Valid {name} are: {', '.join(valid)}.")
    return classes
