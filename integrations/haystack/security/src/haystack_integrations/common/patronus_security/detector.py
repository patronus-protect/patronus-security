# SPDX-License-Identifier: MIT
"""The scanner configuration of Patronus Security: the L1 cascade per class, Wolf Defender Edge for injection."""
from collections.abc import Sequence

from .shared.scanning import Configured, Detector, Download, check_classes, model_settings

CLASSES = ("injection", "jailbreak", "prompt_extraction", "tool_poisoning", "exfiltration")
# Exfiltration is off by default: its built-in model reports ordinary messages with an address too often.
DEFAULT_CLASSES = CLASSES[:4]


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
        config = {
            "categories": classes,
            "cascade": {"modules": {
                c: {"l1_model": {"builtin": "instruction_injection" if c == "injection" else c}} for c in classes
            }},
            **model_settings(model_dir, download),
        }
        if wolf and "injection" in classes:
            config.update({"max_level": "l3", "wolf": {"model": "edge"}, "download_categories": ["injection"]})
        self.settings = {"classes": classes, "wolf": wolf, "model_dir": model_dir, "download": download}
        self.detector = Detector(config)
