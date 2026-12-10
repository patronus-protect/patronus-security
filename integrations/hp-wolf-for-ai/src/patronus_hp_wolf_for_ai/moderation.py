# SPDX-License-Identifier: MIT
"""`patronus-moderation`: toxic language and harmful content in prompts and answers."""
from typing import Any

from patronus_ark_core.presets import MODERATION_CLASSES, moderation_config
from sail.agent_firewall.models import ContentKind, ContextDirective, Outcome

from ._detect import ClassGuardrail


class PatronusModeration(ClassGuardrail):
    """Finds toxic language and harmful content with the L1 models of Patronus Ark Core; unclear cases go to Tiger
    Guard, a local model that is downloaded once.

    The system prompt and tool schemas are skipped by default and reasoning is only recorded; each has its own
    setting."""

    name = "patronus_moderation"
    valid = MODERATION_CLASSES
    default = MODERATION_CLASSES
    model_setting = "tiger-guard"
    own_settings = frozenset({"classes", "tiger-guard"})
    context_settings = {
        ContentKind.SYSTEM_INSTRUCTION: ("system-message-action", ContextDirective.SKIP),
        ContentKind.DEVELOPER_INSTRUCTION: ("system-message-action", ContextDirective.SKIP),
        ContentKind.TOOL_SCHEMA: ("tool-schema-action", ContextDirective.SKIP),
        ContentKind.TOOL_DESCRIPTION: ("tool-schema-action", ContextDirective.SKIP),
        ContentKind.PROVIDER_REASONING: ("reasoning-action", Outcome.AUDIT),
    }

    def preset(self, classes: list[str], model: bool, cache_root: str | None, download: Any) -> dict[str, Any]:
        return moderation_config(classes, tiger_guard=model, cache_root=cache_root, download=download)
