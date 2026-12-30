# SPDX-License-Identifier: MIT
"""Guardrails that find classes in a text (prompt attacks, harmful content) and block or record the message."""
from typing import Any, ClassVar

from patronus_ark_core.presets import USER_ONLY_CLASSES, detected
from sail.agent_firewall.models import ContentKind, Decision, Outcome, Result

from ._guardrail import Settings, TextGuardrail


class ClassGuardrail(TextGuardrail):
    """Blocks or records a message when a checked text holds one of the chosen classes. A subclass names the
    classes (`valid`, `default`) and the model that checks unclear cases (`model_setting`), and builds its scanner
    configuration from its preset in `scanner_config`."""

    actions = (Outcome.BLOCK, Outcome.AUDIT)
    valid: ClassVar[tuple[str, ...]]
    default: ClassVar[tuple[str, ...]]
    model_setting: ClassVar[str]

    def configure(self, settings: Settings) -> None:
        super().configure(settings)
        self.classes = settings.names("classes", self.default, self.valid)
        self.model = settings.flag(self.model_setting, True)
        #: The settings every preset takes, by the names of its parameters.
        self.preset: dict[str, Any] = {
            "threads": settings.count("threads", 1), "parallel_windows": settings.flag("parallel-windows", False),
            "cache_root": self.cache_root, "download": self.download, "overrides": self.overrides,
        }

    def base_settings(self) -> set[str]:
        return super().base_settings() | {"threads", "parallel-windows"}

    def evaluate(self, result: Result) -> Decision:
        """The first checked text with a finding decides; a block ends the check. A text that could not be checked
        blocks, or with `on-unavailable: audit` is recorded while the other texts are still checked."""
        audit: Decision | None = None
        failed: Decision | None = None
        for candidate, action in self.candidates(result):
            try:
                ignored = () if candidate.kind == ContentKind.USER_CONTENT else USER_ONLY_CLASSES
                found = detected(self.report(candidate.text), ignored)
            except Exception as error:
                failed = failed or self.unavailable(candidate.path, error)
                if failed.outcome == Outcome.BLOCK:
                    return failed
                continue
            if not found:
                continue
            evidence = {"classes": found, "payload_path": candidate.path, "kind": candidate.kind.value}
            if action == Outcome.BLOCK:
                return Decision(Outcome.BLOCK, self.code("detected"), evidence)
            audit = audit or Decision(Outcome.AUDIT, self.code("detected"), evidence)
        return audit or failed or Decision(Outcome.ALLOW, self.code("not_detected"))
