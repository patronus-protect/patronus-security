# SPDX-License-Identifier: MIT
"""The scanner configuration of Patronus Security: the L1 cascade per class, Wolf Defender Edge for injection."""
from collections.abc import Mapping, Sequence
from typing import Any, Literal, get_args

from patronus_ark_core.presets import DEFAULT_SECURITY_CLASSES as DEFAULT_CLASSES
from patronus_ark_core.presets import SECURITY_CLASSES as CLASSES
from patronus_ark_core.presets import Download, L1Cuts, check_classes, merge_config, security_config

from .shared.hook import check_choice
from .shared.scanning import Configured, Detector, speed

Cuts = Literal["fast", "wolf", "wolf_hard"]
# The name of each value in the Core preset.
_L1_CUTS: dict[Cuts, L1Cuts] = {"fast": "fast", "wolf": "default", "wolf_hard": "hard"}


def _wolf_decides(scanner_config: Mapping[str, Any] | None) -> bool:
    """Whether Wolf still runs with `scanner_config` laid over the defaults: Core refuses `cuts` without Wolf."""
    config = merge_config({"max_level": "l3", "wolf": {}}, scanner_config)
    return config.get("max_level", "l3") == "l3" and "wolf" in config and config.get("l3") is not False


class SecuritySettings(Configured):
    """What every Patronus Security component and hook is configured with."""

    def __init__(
        self,
        *,
        classes: Sequence[str] = DEFAULT_CLASSES,
        wolf: bool = True,
        cuts: Cuts = "fast",
        threads: int = 1,
        parallel_windows: bool = False,
        model_dir: str | None = None,
        download: Download = "missing",
        scanner_config: dict[str, Any] | None = None,
        timeout_ms: int | None = None,
    ) -> None:
        """
        :param classes: What to look for: `"injection"` (instructions hidden in documents, web pages and tool results),
            `"jailbreak"` (attempts to switch off the model's rules), `"prompt_extraction"` (attempts to read out the
            system prompt), `"tool_poisoning"` (tool texts that steer the model) and `"exfiltration"` (attempts to send
            data to outside addresses; off by default, more false alarms than the others).
        :param wolf: Check unclear injection cases with Wolf Defender Edge, a local model of about 120 MB.
        :param cuts: How many texts the built-in injection model hands to Wolf Defender Edge: `"fast"` (default) the fewest,
            so it is quick but misses most attacks, `"wolf"` all unclear ones, `"wolf_hard"` fewer than `"wolf"` at
            more false alarms. Used only with `wolf`.
        :param threads: ONNX threads per model run. More threads answer faster and use more cores.
        :param parallel_windows: Wolf reads the parts of a long text side by side: faster, on more cores and with more
            memory.
        :param model_dir: Where models are stored; `None`: the Patronus Ark Core default.
        :param download: `"missing"` downloads models once; `"never"` works offline and fails if a model is missing.
        :param scanner_config: Patronus Ark Core configuration keys laid over the defaults of this component, for
            example `{"wolf": {"threshold": 0.7}}`: a mapping merges into the default's mapping, `None` removes a key,
            any other value replaces it. `None`: the defaults.
        :param timeout_ms: Time limit for each scan in milliseconds; a slower scan fails with `TimeoutError`.
            `None`: no limit.
        :raises ValueError: If `classes` is empty or unknown, or `cuts` or `download` is unknown, or `threads` is below 1.
        """
        classes = check_classes(classes, CLASSES)
        check_choice("cuts value", cuts, get_args(Cuts))
        in_front = wolf and "injection" in classes
        config = security_config(
            classes, wolf=wolf, l1_cuts=_L1_CUTS[cuts] if in_front and _wolf_decides(scanner_config) else "default",
            cache_root=model_dir, download=download, overrides=speed("wolf" if in_front else None, threads, parallel_windows))
        self.settings = {"classes": classes, "wolf": wolf, "cuts": cuts, "threads": threads,
                         "parallel_windows": parallel_windows, "model_dir": model_dir, "download": download,
                         "scanner_config": scanner_config, "timeout_ms": timeout_ms}
        self.detector = Detector(merge_config(config, scanner_config), timeout_ms)
