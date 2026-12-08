# SPDX-License-Identifier: MIT
from typing import Any

import pytest
from haystack import component
from haystack.components.agents import Agent
from haystack.dataclasses import ChatMessage, ToolCall
from haystack.tools import Tool

from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook

CUSTOMER = "Customer record: jane.doe@example.com, phone +49 30 901820"


@component
class ScriptedChat:
    """A chat generator that answers from a script and records every message list it was given."""

    def __init__(self, script: list[Any]):
        self.script, self.seen = script, []

    @component.output_types(replies=list[ChatMessage])
    def run(self, messages: list[ChatMessage], tools: Any = None, **kwargs: Any) -> dict[str, list[ChatMessage]]:
        self.seen.append([m.text or str(m.tool_call_result.result if m.tool_call_result else "") for m in messages])
        item = self.script[min(sum(m.role.value == "assistant" for m in messages), len(self.script) - 1)]
        if isinstance(item, tuple):
            return {"replies": [ChatMessage.from_assistant(tool_calls=[ToolCall(tool_name=item[0], arguments=item[1])])]}
        return {"replies": [ChatMessage.from_assistant(item)]}

    def to_dict(self) -> dict[str, Any]:
        return {"type": "test_privacy_hook.ScriptedChat", "init_parameters": {"script": self.script}}


def lookup() -> str:
    return CUSTOMER


TOOLS = [Tool(name="lookup", description="Look up the customer", function=lookup,
              parameters={"type": "object", "properties": {}})]


def run_agent(script, hook, user="Who is the customer?", points=("before_llm", "after_tool", "after_run")):
    chat = ScriptedChat(script)
    agent = Agent(chat_generator=chat, tools=TOOLS, hooks={point: [hook] for point in points}, max_agent_steps=4)
    agent.warm_up()
    return chat, agent.run(messages=[ChatMessage.from_user(user)])


def seen_text(chat):
    return " ".join(text for call in chat.seen for text in call)


def test_model_never_sees_personal_data_from_user_or_tool():
    chat, result = run_agent([("lookup", {}), "done"], PatronusPrivacyHook(),
                             user="I am max.mustermann@example.org, who is the customer?")
    assert "I am [EMAIL], who is the customer?" in chat.seen[0]
    assert "Customer record: [EMAIL], phone [PHONE]" in chat.seen[1]
    assert "example" not in seen_text(chat)
    assert result["last_message"].text == "done"


def test_final_answer_is_masked_after_the_run():
    _, result = run_agent(["Write to jane.doe@example.com"], PatronusPrivacyHook())
    assert result["last_message"].text == "Write to [EMAIL]"


def test_block_replaces_the_message_and_tells_the_model_what_was_found():
    hook = PatronusPrivacyHook(label_actions={"CREDENTIAL": "block"})
    chat, _ = run_agent(["ok"], hook, user="My password=hunter22, please log in")
    assert chat.seen[0] == [
        "[This message was removed because it contained personal data or secrets.] Found: CREDENTIAL. "
        "Do not ask for, repeat or guess these values."]


def test_block_in_the_final_answer_has_no_note():
    _, result = run_agent(["Your password=hunter22"], PatronusPrivacyHook(label_actions={"CREDENTIAL": "block"}))
    assert result["last_message"].text == (
        "[This message was removed because it contained personal data or secrets.]")


def test_stop_ends_the_run_before_the_model_reads_the_tool_result():
    chat, result = run_agent([("lookup", {}), "done"], PatronusPrivacyHook(label_actions={"PHONE": "stop"}))
    assert result["exit_reason"] == "patronus_privacy"
    assert len(chat.seen) == 1


def test_each_message_is_checked_once(monkeypatch):
    hook = PatronusPrivacyHook()
    checked = []
    mask = hook._finder.mask
    monkeypatch.setattr(hook._finder, "mask", lambda text: checked.append(text) or mask(text))
    run_agent([("lookup", {}), "done"], hook)
    assert checked == ["Who is the customer?", CUSTOMER, "done"]


def test_system_messages_are_not_checked():
    chat = ScriptedChat(["ok"])
    agent = Agent(chat_generator=chat, system_prompt="Support address: help@example.com",
                  hooks={"before_llm": [PatronusPrivacyHook()]})
    agent.warm_up()
    agent.run(messages=[ChatMessage.from_user("hi")])
    assert chat.seen[0][0] == "Support address: help@example.com"


@pytest.mark.parametrize(("on_error", "first_seen"), [
    ("block", "[This message was removed because it contained personal data or secrets.] The privacy check "
              "failed. Continue without this message and do not ask for it again."),
    ("pass", "Who is the customer?"),
    ("stop", None),
])
def test_a_failed_check_follows_on_error(monkeypatch, on_error, first_seen):
    hook = PatronusPrivacyHook(on_error=on_error)

    def fail(text):
        raise RuntimeError("scanner down")

    monkeypatch.setattr(hook._finder, "mask", fail)
    chat, result = run_agent(["ok"], hook, points=("before_llm",))
    assert (result.get("exit_reason") == "patronus_privacy") == (on_error == "stop")
    assert (chat.seen[0][0] if chat.seen else None) == first_seen


def test_unknown_actions_are_refused():
    with pytest.raises(ValueError, match="Unknown action 'mask'"):
        PatronusPrivacyHook(label_actions={"EMAIL": "mask"})
    with pytest.raises(ValueError, match="on_error"):
        PatronusPrivacyHook(on_error="ignore")


def test_agent_with_the_hook_survives_serialization():
    hook = PatronusPrivacyHook(categories=["pii"], label_actions={"IBAN": "stop"}, replacement="<{label}>")
    agent = Agent(chat_generator=ScriptedChat(["ok"]), hooks={"before_llm": [hook], "after_run": [hook]})
    data = agent.to_dict()
    loaded = PatronusPrivacyHook.from_dict(data["init_parameters"]["hooks"]["before_llm"][0])
    assert loaded.to_dict() == hook.to_dict()
    assert data["init_parameters"]["hooks"]["before_llm"][0]["type"] == (
        "haystack_integrations.hooks.patronus_privacy.privacy_hook.PatronusPrivacyHook")
