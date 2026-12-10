# SPDX-License-Identifier: MIT
"""The scanner configuration of Patronus Security: the L1 cascade per class, Wolf Defender Edge for injection."""
from collections.abc import Sequence

from patronus_ark_core.presets import DEFAULT_SECURITY_CLASSES as DEFAULT_CLASSES
from patronus_ark_core.presets import SECURITY_CLASSES as CLASSES
from patronus_ark_core.presets import Download, check_classes, security_config

from .shared.scanning import Configured, Detector


class SecuritySettings(Configured):
    """What every Patronus Security component and hook is configured with."""

    def __init__(
        self,
        *,
        classes: Sequence[str] = DEFAULT_CLASSES,
        wolf: bool = True,
        model_dir: str | None = None,
        download: Download = "missing",
    ) -> None:
        """
        :param classes: What to look for: `"injection"` (instructions hidden in documents, web pages and tool results),
            `"jailbreak"` (attempts to switch off the model's rules), `"prompt_extraction"` (attempts to read out the
            system prompt), `"tool_poisoning"` (tool texts that steer the model) and `"exfiltration"` (attempts to send
            data to outside addresses; off by default, more false alarms than the others).
        :param wolf: Check unclear injection cases with Wolf Defender Edge, a local model of about 120 MB.
        :param model_dir: Where models are stored; `None`: the Patronus Ark Core default.
        :param download: `"missing"` downloads models once; `"never"` works offline and fails if a model is missing.
        :raises ValueError: If `classes` is empty or unknown, or `download` is unknown.
        """
        classes = check_classes(classes, CLASSES)
        self.settings = {"classes": classes, "wolf": wolf, "model_dir": model_dir, "download": download}
        self.detector = Detector(security_config(classes, wolf=wolf, cache_root=model_dir, download=download))
