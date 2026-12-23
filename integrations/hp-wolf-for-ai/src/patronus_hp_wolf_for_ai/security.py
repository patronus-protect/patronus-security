# SPDX-License-Identifier: MIT
"""`patronus-security`: prompt attacks in prompts, tool results and tool descriptions."""
from collections.abc import Mapping
from typing import Any

from patronus_ark_core.presets import DEFAULT_SECURITY_CLASSES, SECURITY_CLASSES, L1Cuts, merge_config, security_config
from sail.agent_firewall.models import ContentKind, ContextDirective, Outcome

from ._detect import ClassGuardrail
from ._guardrail import Settings

# The values of `cuts` and their names in the Core preset.
_L1_CUTS: dict[str, L1Cuts] = {"fast": "fast", "wolf": "default", "wolf_hard": "hard"}


def _wolf_decides(scanner_config: Mapping[str, Any] | None) -> bool:
    """Whether Wolf still runs with `scanner-config` laid over the defaults: Core refuses `cuts` without Wolf."""
    config = merge_config({"max_level": "l3", "wolf": {}}, scanner_config)
    return config.get("max_level", "l3") == "l3" and "wolf" in config and config.get("l3") is not False


class PatronusSecurity(ClassGuardrail):
    """Finds prompt injection, jailbreaks, prompt extraction and tool poisoning (and, when listed, exfiltration)
    with the L1 models of Patronus Ark Core; unclear injection cases go to Wolf Defender Edge, a local model of
    about 120 MB that is downloaded once.

    The system prompt is the agent's own and is skipped by default; earlier answers of the model, tool schemas and
    reasoning are only recorded by default. Each has its own setting."""

    name = "patronus_security"
    valid = SECURITY_CLASSES
    default = DEFAULT_SECURITY_CLASSES
    model_setting = "wolf"
    own_settings = frozenset({"classes", "wolf", "cuts"})
    context_settings = {
        ContentKind.SYSTEM_INSTRUCTION: ("system-message-action", ContextDirective.SKIP),
        ContentKind.DEVELOPER_INSTRUCTION: ("system-message-action", ContextDirective.SKIP),
        ContentKind.ASSISTANT_CONTENT: ("assistant-message-action", Outcome.AUDIT),
        ContentKind.TOOL_SCHEMA: ("tool-schema-action", Outcome.AUDIT),
        ContentKind.TOOL_DESCRIPTION: ("tool-schema-action", Outcome.AUDIT),
        ContentKind.PROVIDER_REASONING: ("reasoning-action", Outcome.AUDIT),
    }

    def configure(self, settings: Settings) -> None:
        super().configure(settings)
        self.cuts = settings.choice("cuts", "fast", _L1_CUTS)

    def model_runs(self) -> bool:
        return self.model and "injection" in self.classes

    def scanner_config(self) -> dict[str, Any]:
        in_front = self.model_runs() and _wolf_decides(self.overrides)
        config = security_config(self.classes, wolf=self.model,
                                 l1_cuts=_L1_CUTS[self.cuts] if in_front else "default",
                                 cache_root=self.cache_root, download=self.download, overrides=self.speed)
        return merge_config(config, self.overrides)
