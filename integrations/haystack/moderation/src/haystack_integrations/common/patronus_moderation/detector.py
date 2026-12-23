# SPDX-License-Identifier: MIT
"""The scanner configuration of Patronus Moderation: the L1 models per class, Tiger Guard for unclear cases."""
from collections.abc import Sequence
from typing import Any

from patronus_ark_core.presets import MODERATION_CLASSES as CLASSES
from patronus_ark_core.presets import Download, check_classes, merge_config, moderation_config

from .shared.scanning import Configured, Detector, speed


class ModerationSettings(Configured):
    """What every Patronus Moderation component and hook is configured with."""

    def __init__(
        self,
        *,
        classes: Sequence[str] = CLASSES,
        tiger_guard: bool = True,
        threads: int = 1,
        parallel_windows: bool = False,
        model_dir: str | None = None,
        download: Download = "missing",
        scanner_config: dict[str, Any] | None = None,
        timeout_ms: int | None = None,
    ) -> None:
        """
        :param classes: What to look for: `"toxic_language"` (insults, harassment, hate speech) and
            `"harmful_content"` (help with violence, weapons, self-harm, crime). Both by default.
        :param tiger_guard: Check unclear cases with Tiger Guard, a local model downloaded once into `model_dir`.
        :param threads: ONNX threads per model run. More threads answer faster and use more cores.
        :param parallel_windows: Tiger Guard reads the parts of a long text side by side: faster, on more cores and with more
            memory.
        :param model_dir: Where models are stored; `None`: the Patronus Ark Core default.
        :param download: `"missing"` downloads models once; `"never"` works offline and fails if a model is missing.
        :param scanner_config: Patronus Ark Core configuration keys laid over the defaults of this component, for
            example `{"tiger_guard": {"threshold": 0.7}}`: a mapping merges into the default's mapping, `None` removes
            a key, any other value replaces it. `None`: the defaults.
        :param timeout_ms: Time limit for each scan in milliseconds; a slower scan fails with `TimeoutError`.
            `None`: no limit.
        :raises ValueError: If `classes` is empty or unknown, or `download` is unknown, or `threads` is below 1.
        """
        classes = check_classes(classes, CLASSES)
        self.settings = {"classes": classes, "tiger_guard": tiger_guard, "threads": threads,
                         "parallel_windows": parallel_windows, "model_dir": model_dir, "download": download,
                         "scanner_config": scanner_config, "timeout_ms": timeout_ms}
        config = moderation_config(
            classes, tiger_guard=tiger_guard, cache_root=model_dir, download=download,
            overrides=speed("tiger_guard" if tiger_guard else None, threads, parallel_windows))
        self.detector = Detector(merge_config(config, scanner_config), timeout_ms)
