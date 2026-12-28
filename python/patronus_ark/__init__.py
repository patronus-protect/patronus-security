# SPDX-License-Identifier: AGPL-3.0-only
from ._patronus_ark import SecurityGateway as RustSecurityGateway
from ._patronus_ark import __version__
import asyncio
from collections.abc import Callable, Iterator
from copy import deepcopy
import json
import math
from typing import Literal, TypedDict

from patronus_ark_core import (
    ScanControl, ScanGates, ScannerConfig, ScanReport, ShellConfig, ToolConfig, TritonConfig,
    normalize_text,
)
from patronus_ark_core._deprecation import warn_deprecated
from patronus_ark_core.errors import (
    AssetError, CancelledError, ConfigError, DeadlineExceededError, DetectorError,
    FindingLimitError, GatedOffError, InferenceError, InputLimitError, PatronusError,
)

from .errors import WarmupError

from .types import (
    AssetProgress,
    AssetReadiness,
    Completion,
    DynamicPiiAssignment,
    DynamicPiiConditionalExperts,
    DynamicPiiConditionalLabels,
    DynamicPiiRequest,
    DynamicPiiResultCondition,
    GatewayCategory,
    LevelReadiness,
    QueuedResult,
    RequestState,
    RuntimeReadiness,
    ScanCeiling,
    SecurityEvent,
    SecurityFailure,
    SecurityProgress,
)

__all__ = [
    "SecurityGateway", "GatewayConfig", "GatewayCategory", "ExtensionConfig", "normalize_text",
    "AssetProgress",
    "AssetReadiness",
    "Completion", "DynamicPiiAssignment", "DynamicPiiConditionalExperts", "DynamicPiiConditionalLabels",
    "DynamicPiiRequest", "DynamicPiiResultCondition", "LevelReadiness", "QueuedResult",
    "RequestState", "RuntimeReadiness", "ScanCeiling", "SecurityEvent", "SecurityFailure",
    "SecurityProgress", "PatronusError", "ConfigError", "InputLimitError", "FindingLimitError",
    "AssetError", "InferenceError", "DetectorError", "CancelledError", "DeadlineExceededError",
    "GatedOffError", "WarmupError", "__version__",
]


def _failure_to_dict(failure):
    return {
        "stage": failure.stage,
        "level": failure.level,
        "detector_id": failure.detector_id,
        "kind": failure.kind,
        "retryable": failure.retryable,
        "message": failure.message,
    }


def _event_to_dict(event):
    output = {
        "event_type": event.event_type,
        "request_id": event.request_id,
    }
    if event.event_type in ("result", "provisional"):
        output["result"] = event.result
    elif event.event_type == "progress":
        output["progress"] = event.progress
    else:
        output["completion"] = event.completion
        output["failures"] = [_failure_to_dict(failure) for failure in event.failures]
    return output


def _request_state_to_dict(state):
    return {
        "state": state.state,
        "completion": state.completion,
        "failures": [_failure_to_dict(failure) for failure in state.failures],
    }


def _level_readiness_to_dict(readiness):
    return {
        "state": readiness.state,
        "failures": [_failure_to_dict(failure) for failure in readiness.failures],
    }


def _readiness_to_dict(readiness):
    return {
        "l1": _level_readiness_to_dict(readiness.l1),
        "l2": _level_readiness_to_dict(readiness.l2),
        "l3": _level_readiness_to_dict(readiness.l3),
    }


def _dict_json(value, name, required=False):
    """The dict argument `name` as JSON for the native extension, which validates it.
    An optional argument passes `None` on; a required one refuses it."""
    if value is None and not required:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a dict")
    return json.dumps(value)


def _unix_ms_from_ts(value):
    """`until_ts` in Unix milliseconds: a value below 10^12 is read as seconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("until_ts must be a Unix timestamp")
    if not math.isfinite(value) or value < 0:
        raise ValueError("until_ts must be a non-negative finite Unix timestamp")
    if value >= 1_000_000_000_000:
        return int(value)
    return int(value * 1000)


class ExtensionConfig(TypedDict, total=False):
    """One entry of `extensions`: an extension Ark fetches from the pinned Hugging Face
    repository `repo` at `revision`, verifies and loads at warmup; `options` pass to it unread."""

    repo: str
    revision: str
    options: dict[str, object]


class GatewayConfig(ScannerConfig, total=False):
    """`SecurityGateway(config)`: Ark Core's `Scanner` config (`categories`,
    `max_level`, the gate keys, `cascade`, `cache_root`, `download`,
    `download_categories`, `download_timeout_ms`, `execution_backend`,
    `onnx_runtime`, `wolf`, `tiger_guard`, `shell`, `tool`) with the same meaning, plus
    Ark's keys. Unknown keys raise `ValueError`."""

    # Ark's categories extend Core's; a TypedDict cannot widen a field it inherits.
    categories: list[GatewayCategory]  # type: ignore[misc]
    l3_strategy: str
    l3_categories: list[str] | None
    ntdb_operating_point: str
    onnx_batch_mode: str
    queue_workers: int
    dynamic_pii: dict[str, object]
    cache: dict[str, object]
    l3_ttl_secs: int | None
    l3_precision: Literal["quantized", "fp16"] | None
    l3_threads: int | None
    triton: dict[Literal["mglinerx", "unified"], TritonConfig]
    extensions: list[ExtensionConfig]
    licence_file: str


# The arguments of `SecurityGateway.enqueue` after `categories`, in their former positional order,
# with their defaults; passing them by position is deprecated.
_ENQUEUE_KEYWORD_DEFAULTS = {
    "execution_gates": None,
    "metadata": None,
    "ntdb_operating_point": None,
    "chunk_overlap_tokens": 0,
}


class SecurityGateway:
    """Python gateway for Patronus Ark scanners.

    Args:
        config: The gateway config, a dict (see `GatewayConfig`): the keys of
            Ark Core's `Scanner` config with the same meaning, plus Ark's own.

            Core keys: `categories` (any Ark category), `max_level` (`L1`,
            `L2` or `L3`, in any case; default `L3`), the gate keys at the top level
            (`l1`/`l2`/`l3`, `rules`, `models`, `pii_mode`, `dlp_mode`, one
            `<category>_mode` per attack class, `explain`, `conditional`, the
            L3 worker policy `l3_policy` and the `cascade` settings
            (`{"modules": {...}}`: per-category `detect_threshold`/
            `clear_threshold` and L1 models of the cascade, which always runs;
            scan reports carry `decision`, one entry per module)), `cache_root` (the model cache root; default the
            platform cache directory plus `patronus_ark`), `download`
            (`never`, the default; `missing` lets `warmup()` download missing
            model assets), `download_categories` (unset: every category),
            `download_timeout_ms`, `execution_backend` (`auto`, `cpu`, `gpu`,
            `coreml`, `cuda`, `directml`, `tensorrt`) and `onnx_runtime`
            (`intra_threads`, `inter_threads`, `spinning`) of every ONNX
            model, Wolf included, `wolf` (the
            dedicated injection L3: `model` `base`, `small` (default) or
            `edge`; `precision` `auto` (default), `fp32`, `fp16`, `mixed`,
            `mixed_x86`, `int8_int4` or `int8_int4_x86`; `execution` with
            `window_tokens`, `overlap_tokens`, `batch_size`, unset values
            taking the model card's 2048-token windows, overlap 64, batch 1),
            `tiger_guard` (the L3 of `toxic_language` and `harmful_content`:
            `bundle_dir`, `threshold`, `execution`; runs on the L3 worker), `shell` (`block_path`, `block_sha256`,
            `policy_dirs`, inline Cedar `policies` and `allowlist` of the
            `shell_command` verdict) and `tool` (`block_path`, `block_sha256`,
            `policy_dirs` and inline Cedar `policies` of the `tool_call` verdict).

            Ark keys: `l3_strategy` (`dedicated` or `multi`),
            `l3_categories` (the configured categories that may load and run
            L3; unset: all of them),
            `ntdb_operating_point` (the promoter plan and the decision
            thresholds of L2 and L3: `best_promote` (default), `best_f1`,
            `best_fpr_in_f1`, `best_fnr_in_f1`, `best_latency_in_f1`),
            `onnx_batch_mode` (deprecated, `DeprecationWarning`: it changes
            no execution), `queue_workers` (the number of L1/L2 queue
            workers, started with the first `enqueue`; default 2),
            `dynamic_pii` (labels, thresholds,
            chunking, text limit and timeout of the L3-only `dynamic-pii`
            category), `cache` (`storage_location`, `encryption_key_hex` or
            `encryption_key_hex_file`, a file that holds it, `entry_ttl_ms`,
            `memory_max_entries`, `memory_max_bytes`; without a storage
            location the cache stays in memory), `l3_ttl_secs` (idle seconds
            before an L3 session is evicted, `-1` keeps it loaded; unset:
            `PATRONUS_L3_TTL_SECS`, default 300), `l3_precision` (`quantized`
            or `fp16`, the graph of Ark's own L3 models; mGLiNERx always runs
            FP16; unset: `PATRONUS_L3_PRECISION`), `l3_threads` (threads that
            run L3 jobs, default 1) and `triton` (`mglinerx` and `unified`,
            each `url` and `timeout_ms` of a Triton server; unset keys read
            the `PATRONUS_*_TRITON_*` variables). Wolf's Triton server is
            `wolf.triton`. `extensions` lists signed extensions (`repo`,
            `revision`, `options`) that warmup fetches, verifies and loads;
            `licence_file` is the signed licence that must cover each of them.

    `with SecurityGateway(config) as gateway:` calls `close()` on exit.
    A gateway pickles as its config (secrets such as
    `cache.encryption_key_hex` included) for `multiprocessing`, Ray and the
    like: unpickling builds a new gateway from it, without the runtime
    settings set since, and that gateway needs its own `warmup()`.
    """

    def __init__(self, config: GatewayConfig):
        if not isinstance(config, dict):
            raise ValueError("config must be a dict")
        if "onnx_batch_mode" in config:
            warn_deprecated("onnx_batch_mode", "execution_backend")
        categories = {str(category).lower().replace("-", "_") for category in config.get("categories") or ()}
        if "sensitive_document" in categories and not (config.get("routing") or {}).get("enabled"):
            warn_deprecated(
                "the sensitive_document classifier orca-sonar-document-classifier and its NTDB package "
                "sensitive_document_current",
                'routing: {"enabled": True}, which takes sensitive_document from Orca Sonar Commander\'s topics',
            )
        self._config = deepcopy(config)
        self.rust_gateway = RustSecurityGateway(json.dumps(config))

    def __reduce__(self):
        return (SecurityGateway, (self._config,))

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()

    def close(self):
        """Make the queued persistent cache writes durable and unload the
        resident L3 model sessions: `flush_cache()`, then `stop_l3_models()`.

        The gateway stays usable: a later L3 scan loads its sessions again.
        `with SecurityGateway(config) as gateway:` calls it on exit.
        """
        self.flush_cache()
        self.stop_l3_models()

    def warmup(self, *, local_only: bool = False):
        """Initialize model-backed scanners and download allowed missing assets.

        Native scanners are available without calling `warmup()`. Model-backed
        L2/L3 scanners are initialized only when their required assets are
        already cached or, with `download: "missing"`, can be downloaded.
        `warmup()` also loads the configured L3 sessions (the dedicated
        models, or Lion Warden under `multi`, plus mGLiNERx and Tiger Guard) and
        runs one warm-up inference. Wolf behind a layered-exit NTDB package
        loads on its first L3 job instead. A session unloaded after
        `PATRONUS_L3_TTL_SECS` of idleness or by `stop_l3_models()` loads again
        on its next L3 job.

        With `local_only=True`, warmup loads strictly from local assets and
        never downloads, whatever `download` says: the runtime half of
        `prepare_assets()` in a delivery window, then `warmup(local_only=True)`
        at start.

        Raises:
            WarmupError: If an allowed required asset download or model
                initialization fails, or with `local_only=True` an asset is
                missing. A `ValueError` and a `RuntimeError`; its `stage`,
                `kind`, `retryable`, `detector_id` and `level` say what failed.
        """
        self.rust_gateway.warmup(local_only)

    def prepare_assets(
        self, *, progress: Callable[[AssetProgress], None] | None = None
    ) -> AssetReadiness:
        """Download (under `download` and `download_categories`) and verify the
        configured model assets without loading any model, then return their
        readiness per level.

        For container builds and delivery windows: the models land in the
        cache without the memory and ONNX sessions of `warmup()`. `progress`
        is called with an `AssetProgress` dict per model update; it may run
        on several download threads at once, and an exception it raises is
        reported through `sys.unraisablehook` without stopping the download.

        Raises:
            WarmupError: If an allowed download or the verification fails, as
                for `warmup()`.
        """
        if progress is not None and not callable(progress):
            raise TypeError("progress must be callable")
        return _readiness_to_dict(self.rust_gateway.prepare_assets(progress))

    def asset_readiness(self) -> AssetReadiness:
        """Return whether the configured model assets are in place and verified,
        per level, without downloading or loading them."""
        return _readiness_to_dict(self.rust_gateway.asset_readiness())

    @property
    def cache_storage_location(self) -> str | None:
        """The persistent cache's storage location (`cache.storage_location`);
        `None` while the cache stays in memory."""
        return self.rust_gateway.cache_storage_location

    @property
    def categories(self) -> list[str]:
        """The configured categories (`categories`), in their canonical names."""
        return self.rust_gateway.categories

    @property
    def max_level(self) -> str:
        """The deepest level this gateway runs (`max_level`): `L1`, `L2` or `L3`."""
        return self.rust_gateway.max_level

    @property
    def l3_strategy(self) -> str:
        """The active L3 strategy: `dedicated` or `multi`."""
        return self.rust_gateway.l3_strategy

    def set_l3_strategy(self, strategy: str):
        """Deprecated (`DeprecationWarning`): set the config's `l3_strategy`
        instead. `warmup()` loads the models of the configured strategy, so a
        switch after it leaves L3 without the models it needs. Switches the L3
        strategy (`dedicated` or `multi`) of subsequent scans. Raises
        `ValueError` for an unknown strategy."""
        warn_deprecated("SecurityGateway.set_l3_strategy", "the config's l3_strategy")
        self.rust_gateway.set_l3_strategy(strategy)

    @property
    def ntdb_operating_point(self) -> str:
        """The NTDB operating point of subsequent scans (`ntdb_operating_point`)."""
        return self.rust_gateway.ntdb_operating_point

    def set_ntdb_operating_point(self, point: str):
        """Deprecated (`DeprecationWarning`): set the config's
        `ntdb_operating_point`, or `enqueue(ntdb_operating_point=...)` for one
        request. Selects the NTDB operating point (promoter plan and the
        decision thresholds of L2 and L3) of subsequent scans: `best_promote`,
        `best_f1`, `best_fpr_in_f1`, `best_fnr_in_f1` or `best_latency_in_f1`.
        Raises `ValueError` for an unknown point."""
        warn_deprecated(
            "SecurityGateway.set_ntdb_operating_point",
            "the config's ntdb_operating_point, or enqueue(ntdb_operating_point=...)",
        )
        self.rust_gateway.set_ntdb_operating_point(point)

    @property
    def onnx_batch_mode(self) -> str:
        """Deprecated (`DeprecationWarning`): the batch mode changes no
        execution; `execution_backend` alone picks how L3 runs. Returns the
        configured `onnx_batch_mode`, else the backend's default
        (`lazy_batches` on CPU, `tensor_batch` on accelerators)."""
        warn_deprecated("SecurityGateway.onnx_batch_mode", "execution_backend")
        return self.rust_gateway.onnx_batch_mode

    def set_onnx_batch_mode(self, mode: str):
        """Deprecated (`DeprecationWarning`): the batch mode changes no
        execution; `execution_backend` alone picks how L3 runs. Sets the
        value the L3 result reports as `batch_mode`: `lazy_batches` or
        `tensor_batch`. Raises `ValueError` for an unknown mode."""
        warn_deprecated("SecurityGateway.set_onnx_batch_mode", "execution_backend")
        self.rust_gateway.set_onnx_batch_mode(mode)

    @property
    def queue_worker_count(self) -> int:
        """The number of L1/L2 queue workers (`queue_workers`, default 2)."""
        return self.rust_gateway.queue_worker_count

    def set_queue_worker_count(self, worker_count: int):
        """Deprecated (`DeprecationWarning`): set the config's `queue_workers`
        instead. Sets the number of L1/L2 queue workers; `0` counts as `1`.

        Takes effect only before the first `enqueue`: the workers start with
        the first queued request and keep their number afterwards.
        """
        warn_deprecated("SecurityGateway.set_queue_worker_count", "the config's queue_workers")
        self.rust_gateway.set_queue_worker_count(worker_count)

    @property
    def l3_threads(self) -> int:
        """The threads that run L3 jobs, each one document at a time (`l3_threads`, default 1)."""
        return self.rust_gateway.l3_threads

    @property
    def dynamic_pii_config(self) -> dict[str, object]:
        """The `dynamic-pii` config in effect, with every key of `dynamic_pii`."""
        return self.rust_gateway.dynamic_pii_config

    def set_dynamic_pii_config(self, config: dict[str, object]):
        """Replace the `dynamic-pii` config (the keys of `dynamic_pii`; unset
        keys take their defaults) for subsequent scans. Raises `ValueError`
        for an invalid config."""
        self.rust_gateway.set_dynamic_pii_config(_dict_json(config, "config", required=True))

    @property
    def shell_config(self) -> ShellConfig:
        """Core's `shell` config in effect: the block `warmup` loads and the
        user policies and allowlist of the `shell_command` verdict."""
        return self.rust_gateway.shell_config

    def reload_shell(self, shell: ShellConfig):
        """Replace the `shell_command` user policies and allowlist with those
        of `shell`, a `shell` config for the same block, without a new
        gateway: applied to the loaded block, or by `warmup` when it is not
        loaded yet. A refused `shell` (another block, unreadable or invalid
        policies) raises `ValueError` and leaves the gateway unchanged."""
        self.rust_gateway.reload_shell(_dict_json(shell, "shell", required=True))

    @property
    def tool_config(self) -> ToolConfig:
        """Core's `tool` config in effect: the block `warmup` loads and the
        user policies of the `tool_call` verdict."""
        return self.rust_gateway.tool_config

    def reload_tool(self, tool: ToolConfig):
        """Replace the `tool_call` user policies with those of `tool`, a
        `tool` config for the same block, like `reload_shell`."""
        self.rust_gateway.reload_tool(_dict_json(tool, "tool", required=True))

    def stop_l3_models(self):
        """Unload resident L3 model sessions while preserving gateway configuration."""
        self.rust_gateway.stop_l3_models()

    def flush_cache(self):
        """Wait until all queued persistent cache writes are durable."""
        self.rust_gateway.flush_cache()

    def reset_cache_connections(self):
        """Flush and close persistent cache handles.

        The cache database file is preserved. A configured persistent cache is
        reopened lazily on the next cache access.
        """
        self.rust_gateway.reset_cache_connections()

    def reset_cache(
        self, until_ts: int | float | None = None, *, until_unix_ms: int | None = None
    ) -> int:
        """Delete cache records created before `until_unix_ms` (Unix
        milliseconds) and return how many were deleted. The cache database
        file is preserved.

        `until_ts` is deprecated (`DeprecationWarning`): it guesses the unit
        from the size, reading a value below 10^12 as Unix seconds. Pass
        exactly one of the two, otherwise `TypeError`.
        """
        if (until_ts is None) == (until_unix_ms is None):
            raise TypeError("reset_cache takes exactly one of until_unix_ms and until_ts")
        if until_ts is not None:
            warn_deprecated("SecurityGateway.reset_cache(until_ts)", "SecurityGateway.reset_cache(until_unix_ms=...)")
            return self.rust_gateway.reset_cache(_unix_ms_from_ts(until_ts))
        if isinstance(until_unix_ms, bool) or not isinstance(until_unix_ms, int) or until_unix_ms < 0:
            raise ValueError("until_unix_ms must be a non-negative integer of Unix milliseconds")
        return self.rust_gateway.reset_cache(until_unix_ms)

    def scan(
        self,
        text: str,
        *,
        categories: list[str] | None = None,
        control: ScanControl | None = None,
        metadata: dict | None = None,
    ) -> ScanReport:
        """Scan text synchronously, with the same arguments as Core's `Scanner.scan`.

        `categories` selects a subset of the configured categories (unset:
        all of them). `metadata` is the request's JSON metadata, which
        `metadata` conditions of the conditional gates read, as in
        `enqueue`. `control` is Ark Core's `ScanControl`: its timeout or
        `cancel()` stops the scan wherever it is and raises `TimeoutError`
        or `patronus_ark_core.CancelledError`. Every scan error is raised
        with Core's class from `patronus_ark_core.errors` (a `PatronusError`).

        Returns Ark Core's report shape: `input_bytes`, the per-category
        results in `native`, `wolf` (the dedicated injection L3's Wolf result
        when it ran, else `None`) and `decision` (one final answer per
        module).

        Raises `ValueError` when the gateway is not configured for one of
        `categories` or `metadata` is not a dict.
        """
        if categories is None:
            categories = self.categories
        self._require_loaded_dynamic_pii(categories)
        return self.rust_gateway.scan(
            text,
            categories,
            control,
            _dict_json(metadata, "metadata"),
        )

    async def scan_async(self, text: str, **options) -> ScanReport:
        """`scan(text, **options)` on a worker thread (`asyncio.to_thread`),
        so the event loop keeps running: the scan releases the GIL."""
        return await asyncio.to_thread(self.scan, text, **options)

    def scan_all(self, text: str, *, control: ScanControl | None = None) -> ScanReport:
        """Scan text with every category configured on this gateway:
        `scan(text, control=control)`."""
        return self.scan(text, control=control)

    def _require_loaded_dynamic_pii(self, categories: list[str]):
        """Raise instead of silently returning no `dynamic-pii` result when its model is not loaded."""
        if "dynamic-pii" not in categories:
            return
        l3 = self.runtime_readiness()["l3"]
        if l3["state"] == "not_ready":
            reasons = "; ".join(failure["message"] for failure in l3["failures"])
            raise RuntimeError(
                f"dynamic-pii needs its L3 model loaded; call warmup() before scanning ({reasons})"
            )

    def scan_category(
        self, category: str, text: str, *, control: ScanControl | None = None
    ) -> ScanReport:
        """Scan text with a single category:
        `scan(text, categories=[category], control=control)`."""
        return self.scan(text, categories=[category], control=control)

    def scan_categories(
        self, categories: list[str], text: str, *, control: ScanControl | None = None
    ) -> ScanReport:
        """Deprecated (`DeprecationWarning`): it takes the categories before
        the text, unlike `scan` here and in Ark Core's `Scanner`; use
        `scan(text, categories=categories, control=control)`, which it calls."""
        warn_deprecated(
            "SecurityGateway.scan_categories(categories, text)",
            "SecurityGateway.scan(text, categories=categories)",
        )
        return self.scan(text, categories=categories, control=control)

    def enqueue(
        self,
        text: str,
        categories: list[str] | None = None,
        *positional,
        execution_gates: ScanGates | None = None,
        metadata: dict | None = None,
        ntdb_operating_point: str | None = None,
        chunk_overlap_tokens: int = 0,
        control: ScanControl | None = None,
        dynamic_pii: DynamicPiiRequest | None = None,
        max_level: str | None = None,
        ceiling: ScanCeiling | None = None,
    ) -> str:
        """Queue one scan request and return its request id.

        This method does not return scan results. A background gateway worker
        executes L1/L2 and a separate worker executes promoted L3 jobs.
        `consume_events()` yields result and terminal events from the shared
        queue. Every event includes its `request_id`. `execution_gates`, when
        provided, replace the gateway's gates for this request only; without a
        `conditional` key they hold Ark's default conditional gates, and
        `conditional: []` sets none. `ntdb_operating_point`, when provided,
        overrides the gateway's point (promoter plan and decision thresholds)
        for this request.
        `chunk_overlap_tokens` controls classifier chunk overlap for this request
        and must be between 0 and 64. Raises `ValueError` when the gateway is not
        configured for one of `categories`.

        `control` is Ark Core's `ScanControl`: once its timeout passes or it
        is cancelled, the request stops wherever it is, as after
        `cancel(request_id)`. A control that has already stopped raises
        `TimeoutError` or `patronus_ark_core.CancelledError` before anything
        is queued. `dynamic_pii` replaces the gateway's `dynamic-pii` labels
        and thresholds for this request and needs `dynamic-pii` in its
        categories. `max_level` (`L1`, `L2` or `L3`) is the deepest layer this
        request may run. `ceiling` (`max_level`, `l3_categories`) holds the
        limits a service sets on a request from outside it, such as a
        tenant's, as an Ark API key's do. `max_level` and `ceiling` only lower
        the gateway's: the lowest of all holds.

        Pass every argument after `categories` by name: passing them by
        position still works but is deprecated (`DeprecationWarning`).
        """
        if positional:
            warn_deprecated(
                "SecurityGateway.enqueue(text, categories, execution_gates, ...) by position",
                "SecurityGateway.enqueue(text, categories, execution_gates=..., ...)",
            )
            if len(positional) > len(_ENQUEUE_KEYWORD_DEFAULTS):
                raise TypeError(
                    f"enqueue() takes at most {2 + len(_ENQUEUE_KEYWORD_DEFAULTS)} "
                    f"positional arguments ({2 + len(positional)} given)"
                )
            keywords = {
                "execution_gates": execution_gates,
                "metadata": metadata,
                "ntdb_operating_point": ntdb_operating_point,
                "chunk_overlap_tokens": chunk_overlap_tokens,
            }
            for name, value in zip(_ENQUEUE_KEYWORD_DEFAULTS, positional):
                if keywords[name] is not _ENQUEUE_KEYWORD_DEFAULTS[name]:
                    raise TypeError(f"enqueue() got multiple values for argument '{name}'")
                keywords[name] = value
            execution_gates, metadata, ntdb_operating_point, chunk_overlap_tokens = keywords.values()
        return self.rust_gateway.enqueue(
            text,
            categories,
            _dict_json(execution_gates, "execution_gates"),
            _dict_json(metadata, "metadata"),
            ntdb_operating_point,
            chunk_overlap_tokens,
            control=control,
            dynamic_pii_json=_dict_json(dynamic_pii, "dynamic_pii"),
            max_level=max_level,
            ceiling_json=_dict_json(ceiling, "ceiling"),
        )

    async def enqueue_async(
        self, text: str, categories: list[str] | None = None, **options
    ) -> str:
        """`enqueue(text, categories, **options)` on a worker thread
        (`asyncio.to_thread`); the options are `enqueue`'s, by name."""
        return await asyncio.to_thread(self.enqueue, text, categories, **options)

    def cancel(self, request_id: str) -> bool:
        """Stop a queued request wherever it is (queued, L1, L2 or L3).

        The request and its unconsumed events are dropped: no further event
        of it follows, and `has_request` returns `False`. Returns whether the
        request was known (running, or finished with its terminal event not
        yet consumed).
        """
        return self.rust_gateway.cancel(request_id)

    def consume_events(self, timeout: float | None = None) -> Iterator[SecurityEvent]:
        """Yield result and terminal events from the shared queue until timeout."""
        while True:
            event = self.consume_next_event(timeout)
            if event is None:
                return
            yield event

    def consume_next_event(self, timeout: float | None = None) -> SecurityEvent | None:
        """Return the next result or terminal event from the shared queue."""
        event = self.rust_gateway.consume_next_event(timeout)
        return None if event is None else _event_to_dict(event)

    def has_request(self, request_id: str) -> bool:
        """Return whether work or an unconsumed terminal event exists for a request."""
        return self.rust_gateway.has_request(request_id)

    def request_state(self, request_id: str) -> RequestState | None:
        """Return lifecycle state until the terminal event is consumed."""
        state = self.rust_gateway.request_state(request_id)
        return None if state is None else _request_state_to_dict(state)

    def is_finished(self, request_id: str) -> bool | None:
        """Return whether a known request is terminal."""
        return self.rust_gateway.is_finished(request_id)

    def runtime_readiness(self) -> RuntimeReadiness:
        """Return L1/L2/L3 readiness using the request failure schema."""
        return _readiness_to_dict(self.rust_gateway.runtime_readiness())

    def run_local_benchmark(
        self,
        output_dir: str = "benchmark",
        limit_per_pipeline: int | None = None,
        load_requests: int = 200,
        print_summary: bool = True,
        native_l1_iterations: int = 200,
    ) -> dict:
        """Benchmark this gateway against the sample data shipped with the package.

        Runs every benchmark phase once with `dedicated` L3 and once with
        `multi` L3. Each strategy gets its own subdirectory below
        `output_dir`, plus a combined root `BENCHMARK.md` and
        `benchmark_result.json`:
        one complete queued response (`example_result.json`), benign false
        positives (`benign_result.json`), labelled classifier
        validation (`classifier_result.json`), exact-span dynamic PII quality
        by document/tool context and joint L2/L3/mGLiNERx latency plus process
        peak RSS (`dynamic_pii_result.json`), native L1
        scans on exact 10 KiB texts (`native_l1_result.json`), and queue load tests where one
        producer enqueues texts as a burst and at a paced 10 req/s while one consumer drains
        the shared result queue (`load_result.json`). Injection L2/L3 plus mGLiNERx latency and
        peak RSS run in a fresh process containing only those two categories. Only pipelines whose
        category is configured on this gateway are evaluated; the L3 load
        scenario runs only when `max_level` is `L3`. Call `warmup()` first.
        `limit_per_pipeline` caps the labelled samples per category (`None`:
        up to 100 per class), `load_requests` is the number of requests per
        load scenario, and `native_l1_iterations` the number of scans per
        native L1 case. Returns the combined results as a dict.

        Note: the classifier and native L1 phases isolate individual scanners
        with their own gate keys; each such gate set runs on a separate gateway
        built from this gateway's config plus those keys, so this gateway's
        gates stay unchanged.
        """
        from . import benchmark

        return benchmark.run_local_benchmark(
            self,
            output_dir=output_dir,
            limit_per_pipeline=limit_per_pipeline,
            load_requests=load_requests,
            native_l1_iterations=native_l1_iterations,
            print_summary=print_summary,
        )
