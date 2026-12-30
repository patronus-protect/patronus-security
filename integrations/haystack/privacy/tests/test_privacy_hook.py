# SPDX-License-Identifier: MIT
import pytest
from conftest import CUSTOMER, ScriptedChat, seen_text
from haystack.components.agents import Agent
from haystack.dataclasses import ChatMessage
from patronus_ark_core.presets import privacy_config

from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook

BLOCKED = "[This message was removed because it contained personal data or secrets.]"
ALL_POINTS = ("before_llm", "after_tool", "after_run")


def hooks(hook, points=ALL_POINTS):
    return {point: [hook] for point in points}


def test_model_never_sees_personal_data_from_user_or_tool(run_agent):
    chat, result = run_agent([("lookup", {}), "done"], hooks(PatronusPrivacyHook()),
                             user="I am max.mustermann@example.org, who is the customer?")
    assert "I am [EMAIL], who is the customer?" in chat.seen[0]
    assert "Customer record: [EMAIL], phone [PHONE]" in chat.seen[1]
    assert "example" not in seen_text(chat)
    assert result["last_message"].text == "done"


def test_final_answer_is_masked_after_the_run(run_agent):
    _, result = run_agent(["Write to jane.doe@example.com"], hooks(PatronusPrivacyHook()))
    assert result["last_message"].text == "Write to [EMAIL]"


def test_block_replaces_the_message_and_tells_the_model_what_was_found(run_agent):
    hook = PatronusPrivacyHook(label_actions={"CREDENTIAL": "block"})
    chat, _ = run_agent(["ok"], hooks(hook), user="My password=hunter22, please log in")
    assert chat.seen[0] == [f"{BLOCKED} Found: CREDENTIAL. Do not ask for, repeat or guess these values."]


def test_block_in_the_final_answer_has_no_note(run_agent):
    _, result = run_agent(["Your password=hunter22"], hooks(PatronusPrivacyHook(label_actions={"CREDENTIAL": "block"})))
    assert result["last_message"].text == BLOCKED


def test_stop_ends_the_run_before_the_model_reads_the_tool_result(run_agent):
    chat, result = run_agent([("lookup", {}), "done"], hooks(PatronusPrivacyHook(label_actions={"PHONE": "stop"})))
    assert result["exit_reason"] == "patronus_privacy"
    assert len(chat.seen) == 1


def test_each_message_is_checked_once(run_agent, monkeypatch):
    hook = PatronusPrivacyHook()
    checked = []
    mask = hook._finder.mask
    monkeypatch.setattr(hook._finder, "mask", lambda text: checked.append(text) or mask(text))
    run_agent([("lookup", {}), "done"], hooks(hook))
    assert checked == ["Who is the customer?", CUSTOMER, "done"]


def test_system_messages_are_not_checked():
    chat = ScriptedChat(["ok"])
    agent = Agent(chat_generator=chat, system_prompt="Support address: help@example.com",
                  hooks={"before_llm": [PatronusPrivacyHook()]})
    agent.warm_up()
    agent.run(messages=[ChatMessage.from_user("hi")])
    assert chat.seen[0][0] == "Support address: help@example.com"


@pytest.mark.parametrize(("on_error", "first_seen"), [
    ("block", f"{BLOCKED} The check failed. Continue without this message and do not ask for it again."),
    ("pass", "Who is the customer?"),
    ("stop", None),
])
def test_a_failed_check_follows_on_error(run_agent, monkeypatch, on_error, first_seen):
    hook = PatronusPrivacyHook(on_error=on_error)

    def fail(text):
        raise RuntimeError("scanner down")

    monkeypatch.setattr(hook._finder, "mask", fail)
    chat, result = run_agent(["ok"], hooks(hook, ("before_llm",)))
    assert (result.get("exit_reason") == "patronus_privacy") == (on_error == "stop")
    assert (chat.seen[0][0] if chat.seen else None) == first_seen


def test_a_scan_past_timeout_ms_follows_on_error(run_agent):
    chat, _ = run_agent(["ok"], hooks(PatronusPrivacyHook(timeout_ms=0), ("before_llm",)))
    assert chat.seen[0][0].startswith(BLOCKED)


def test_scanner_config_is_laid_over_privacy_config():
    assert PatronusPrivacyHook()._finder._detector.config == privacy_config()
    hook = PatronusPrivacyHook(categories=["dlp"], scanner_config={"dlp_mode": "strict"})
    assert hook._finder._detector.config == {**privacy_config(["dlp"]), "dlp_mode": "strict"}


def test_unknown_actions_are_refused():
    with pytest.raises(ValueError, match="Unknown action 'mask'"):
        PatronusPrivacyHook(label_actions={"EMAIL": "mask"})
    with pytest.raises(ValueError, match="on_error"):
        PatronusPrivacyHook(on_error="ignore")


def test_agent_with_the_hook_survives_serialization():
    hook = PatronusPrivacyHook(categories=["pii"], label_actions={"IBAN": "stop"}, replacement="<{label}>",
                               dynamic_labels=["person"], dynamic_label_thresholds={"person": 0.7},
                               scanner_config={"pii_mode": "strict"}, timeout_ms=500)
    agent = Agent(chat_generator=ScriptedChat(["ok"]), hooks={"before_llm": [hook], "after_run": [hook]})
    data = agent.to_dict()["init_parameters"]["hooks"]["before_llm"][0]
    assert data["type"] == "haystack_integrations.hooks.patronus_privacy.privacy_hook.PatronusPrivacyHook"
    assert data["init_parameters"]["scanner_config"] == {"pii_mode": "strict"}
    loaded = PatronusPrivacyHook.from_dict(data)
    assert loaded.to_dict() == hook.to_dict()
    assert loaded._finder._detector.config == hook._finder._detector.config
    assert loaded._finder._detector.timeout_ms == 500
