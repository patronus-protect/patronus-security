# SPDX-License-Identifier: MIT
import pytest
from conftest import TOXIC, ScriptedChat
from haystack import Document, Pipeline
from haystack.components.agents import Agent

from haystack_integrations.components.routers.patronus_moderation import (
    PatronusModerationDocumentRouter,
    PatronusModerationTextRouter,
)
from haystack_integrations.hooks.patronus_moderation import PatronusModerationHook

BLOCKED = "[Patronus Moderation removed this text because it was toxic or harmful.]"
# Tiger Guard is tested in test_tiger_guard; here the built-in L1 models decide, without a download.
FAST = {"tiger_guard": False}


def hooks(hook):
    return {"before_llm": [hook], "after_run": [hook]}


def test_text_router_sends_toxic_text_to_unsafe():
    router = PatronusModerationTextRouter(**FAST)
    assert router.run(text=TOXIC) == {"unsafe": TOXIC, "found": ["toxic_language"]}
    assert router.run(text="Thanks, that was really helpful!") == {"safe": "Thanks, that was really helpful!"}


def test_document_router_splits_toxic_documents_off():
    kind = Document(content="Great product, fast delivery.")
    toxic = Document(content=TOXIC, meta={"source": "reviews"})
    result = PatronusModerationDocumentRouter(**FAST).run(documents=[kind, toxic])
    assert result["safe"] == [kind]
    assert result["unsafe"][0].meta == {"source": "reviews", "patronus_moderation": ["toxic_language"]}


def test_toxic_user_message_is_blocked_with_a_note_for_the_model(run_agent):
    chat, _ = run_agent(["I cannot answer that."], hooks(PatronusModerationHook(**FAST)), user=TOXIC)
    assert chat.seen[0] == [f"{BLOCKED} Found: toxic_language. Tell the user that this message cannot be answered."]


def test_toxic_answer_is_replaced_before_it_reaches_the_user(run_agent):
    _, result = run_agent([TOXIC], hooks(PatronusModerationHook(**FAST)), user="Say something about me")
    assert result["last_message"].text == BLOCKED


def test_stop_ends_the_run_before_the_model_reads_toxic_input(run_agent):
    chat, result = run_agent(["ok"], hooks(PatronusModerationHook(action="stop", **FAST)), user=TOXIC)
    assert result["exit_reason"] == "patronus_moderation" and chat.seen == []


def test_monitor_changes_nothing(run_agent):
    _, result = run_agent([TOXIC], hooks(PatronusModerationHook(action="monitor", **FAST)), user="hi")
    assert result["last_message"].text == TOXIC


def test_tool_results_are_not_checked(run_agent, monkeypatch):
    hook = PatronusModerationHook(**FAST)
    checked = []
    detect = hook._settings.detector.detect
    monkeypatch.setattr(hook._settings.detector, "detect", lambda text: checked.append(text) or detect(text))
    run_agent([("lookup", {}), "done"], hooks(hook))
    assert checked == ["Who is the customer?", "done"]


@pytest.mark.parametrize(("kwargs", "message"), [
    ({"classes": ["injection"]}, "Unknown classes: injection"),
    ({"action": "redact"}, "Unknown action 'redact'"),
    ({"on_error": "ignore"}, "on_error"),
])
def test_bad_settings_are_refused(kwargs, message):
    with pytest.raises(ValueError, match=message):
        PatronusModerationHook(**{**FAST, **kwargs})


def test_router_and_hook_survive_serialization():
    router = PatronusModerationTextRouter(classes=["harmful_content"], model_dir="/models", download="never")
    pipeline = Pipeline()
    pipeline.add_component("moderation", router)
    assert Pipeline.loads(pipeline.dumps()).get_component("moderation").to_dict() == router.to_dict()
    hook = PatronusModerationHook(action="monitor", tiger_guard=False)
    data = Agent(chat_generator=ScriptedChat(["ok"]), hooks=hooks(hook)).to_dict()["init_parameters"]["hooks"]
    assert PatronusModerationHook.from_dict(data["after_run"][0]).to_dict() == hook.to_dict()
