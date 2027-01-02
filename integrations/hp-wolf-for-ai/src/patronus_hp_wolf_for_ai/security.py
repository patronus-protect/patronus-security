# SPDX-License-Identifier: MIT
"""`patronus-security`: prompt attacks in prompts, tool results and tool descriptions."""
from typing import Any

from patronus_ark_core.presets import DEFAULT_SECURITY_CLASSES, SECURITY_CLASSES, security_config
from sail.agent_firewall.models import ContentKind, ContextDirective, Outcome

from ._detect import ClassGuardrail
from ._guardrail import Settings


class PatronusSecurity(ClassGuardrail):
    """Finds prompt injection, jailbreaks, prompt extraction and tool poisoning (and, when listed, exfiltration)
    with the L1 models of Patronus Ark Core; unclear injection cases go to Wolf Defender Edge, a local model of
    about 120 MB that is downloaded once. In front of it, Orca Sonar Commander (about 16 MB) tells the L1 model what
    kind of text it reads.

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
        self.cuts = settings.choice("cuts", "fast", ("fast", "wolf", "wolf_hard"))

    def scanner_config(self) -> dict[str, Any]:
        return security_config(self.classes, wolf=self.model, l1_cuts=self.cuts, routing=True, **self.preset)
