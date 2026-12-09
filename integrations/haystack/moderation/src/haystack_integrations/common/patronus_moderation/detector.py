# SPDX-License-Identifier: MIT
"""The scanner configuration of Patronus Moderation: the L1 models per class, Tiger Guard for unclear cases."""
from collections.abc import Sequence

from .shared.scanning import Configured, Detector, Download, check_classes, model_settings

CLASSES = ("toxic_language", "harmful_content")


class ModerationSettings(Configured):
    """What every Patronus Moderation component and hook is configured with."""

    def __init__(
        self,
        *,
        classes: Sequence[str] = CLASSES,
        tiger_guard: bool = True,
        model_dir: str | None = None,
        download: Download = "missing",
    ) -> None:
        """
        :param classes: What to look for: `"toxic_language"` (insults, harassment, hate speech) and
            `"harmful_content"` (help with violence, weapons, self-harm, crime). Both by default.
        :param tiger_guard: Check unclear cases with Tiger Guard, a local model downloaded once into `model_dir`.
        :param model_dir: Where models are stored; `None`: the Patronus Ark Core default.
        :param download: `"missing"` downloads models once; `"never"` works offline and fails if a model is missing.
        :raises ValueError: If `classes` is empty or unknown, or `download` is unknown.
        """
        classes = check_classes(classes, CLASSES)
        config = {
            "categories": classes,
            "cascade": {"modules": {c: {"l1_model": {"builtin": c}} for c in classes}},
            **model_settings(model_dir, download),
        }
        if tiger_guard:
            config.update({"max_level": "l3", "tiger_guard": {}, "download_categories": classes})
        self.settings = {"classes": classes, "tiger_guard": tiger_guard, "model_dir": model_dir, "download": download}
        self.detector = Detector(config)
