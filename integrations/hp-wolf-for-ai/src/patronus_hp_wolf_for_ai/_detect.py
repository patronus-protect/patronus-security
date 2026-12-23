# SPDX-License-Identifier: MIT
"""Guardrails that find classes in a text (prompt attacks, harmful content) and block or record the message."""
from typing import Any, ClassVar

from patronus_ark_core.presets import detected
from sail.agent_firewall.models import Decision, Outcome, Result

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
        threads = settings.count("threads", 1)
        #: Core keys for `threads` and `parallel-windows`; empty for Core's defaults.
        self.speed: dict[str, Any] = {"onnx_runtime": {"intra_threads": threads}} if threads > 1 else {}
        if settings.flag("parallel-windows", False) and self.model_runs():
            self.speed[self.model_setting.replace("-", "_")] = {"execution": {"parallel_windows": True}}

    def base_settings(self) -> set[str]:
        return super().base_settings() | {"threads", "parallel-windows"}

    def model_runs(self) -> bool:
        """Whether the model for unclear cases is on and has a class to check."""
        return self.model

    def evaluate(self, result: Result) -> Decision:
        """The first checked text with a finding decides; a block ends the check. A text that could not be checked
        blocks, or with `on-unavailable: audit` is recorded while the other texts are still checked."""
        audit: Decision | None = None
        failed: Decision | None = None
        for candidate, action in self.candidates(result):
            try:
                found = detected(self.report(candidate.text))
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
