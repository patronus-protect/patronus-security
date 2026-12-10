# SPDX-License-Identifier: MIT
"""Runs the guardrails in the real agent firewall of hp-sail, outside Windows.

`sail` imports `keel`, HP's Windows host runtime. The guardrail API does not use it, so on other systems an empty
stand-in is imported instead; on Windows with HP Wolf for AI installed the real one is used."""
import importlib.abc
import importlib.machinery
import importlib.util
import sys
import types


class _Anything:
    def __getattr__(self, name):
        return _Anything()

    def __call__(self, *args, **kwargs):
        return _Anything()

    def __mro_entries__(self, bases):
        return (object,)


class _KeelStandIn(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, name, path=None, target=None):
        if name == "keel" or name.startswith("keel."):
            return importlib.machinery.ModuleSpec(name, self, is_package=True)
        return None

    def create_module(self, spec):
        module = types.ModuleType(spec.name)
        module.__path__ = []
        module.__getattr__ = lambda name: "0" if name == "__version__" else _Anything()
        return module

    def exec_module(self, module):
        pass


if importlib.util.find_spec("keel") is None:
    sys.meta_path.insert(0, _KeelStandIn())

from sail.agent_firewall.config import GuardrailSpec  # noqa: E402
from sail.agent_firewall.models import Outcome, Result  # noqa: E402
from sail.agent_firewall.pipeline import Pipeline  # noqa: E402
from sail.agent_firewall.protocols.openai_chat import OpenAIChatAdapter  # noqa: E402

_ADAPTER = OpenAIChatAdapter()


def spec(type_, action, settings=None, on_unavailable="block"):
    return GuardrailSpec(id=f"test-{type_}", type=type_, enabled=True, action=Outcome(action),
                         on_unavailable=on_unavailable, settings=settings or {})


def run(guardrail, messages, direction="outbound"):
    """Run one OpenAI chat request (`outbound`) or answer (`inbound`) through a firewall pipeline with `guardrail`
    (or a list of guardrails)."""
    payload = {"model": "m", "messages": messages} if direction == "outbound" else {
        "id": "r", "object": "chat.completion", "model": "m",
        "choices": [{"index": 0, "finish_reason": "stop", "message": messages[0]}]}
    envelope = _ADAPTER.extract_envelope(direction, payload)
    result = Result(payload=payload, context={}, model_envelope=envelope, normalized_content=envelope.content)
    return Pipeline(guardrail if isinstance(guardrail, list) else [guardrail]).run(result)


def tool_call(name, arguments, content):
    """An assistant tool call and its tool result, as two chat messages."""
    return [{"role": "assistant", "content": None, "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": name, "arguments": arguments}}]},
        {"role": "tool", "tool_call_id": "c1", "content": content}]

