# SPDX-License-Identifier: MIT
import pytest
from conftest import TOXIC, ScriptedChat
from haystack import Document, Pipeline
from haystack.components.agents import Agent
from patronus_ark_core.presets import MODERATION_CLASSES, moderation_config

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
    monkeypatch.setattr(hook._settings.detector, "detect", lambda text, ignored: checked.append(text) or detect(text, ignored))
    run_agent([("lookup", {}), "done"], hooks(hook))
    assert checked == ["Who is the customer?", "done"]


def test_scanner_config_is_laid_over_the_defaults_of_routers_and_hook():
    lower_cut = {"cascade": {"modules": {"toxic_language": {"l1_model": {"detect_threshold": 1.5}}}}}
    router = PatronusModerationDocumentRouter(scanner_config=lower_cut, **FAST)
    assert router.detector.config["cascade"]["modules"]["toxic_language"]["l1_model"] == {
        "builtin": "toxic_language", "detect_threshold": 1.5}
    hook = PatronusModerationHook(scanner_config={"tiger_guard": {"threshold": 0.7}})
    assert hook._settings.detector.config["tiger_guard"] == {"threshold": 0.7}
    expected = moderation_config(MODERATION_CLASSES, tiger_guard=False)
    assert PatronusModerationTextRouter(scanner_config=None, **FAST).detector.config == expected


def test_a_scan_past_timeout_ms_fails_and_the_hook_applies_on_error(run_agent):
    with pytest.raises(TimeoutError):
        PatronusModerationTextRouter(timeout_ms=0, **FAST).run(text="Have a nice day.")
    chat, _ = run_agent(["ok"], {"before_llm": [PatronusModerationHook(timeout_ms=0, **FAST)]})
    assert chat.seen[0][0].startswith(BLOCKED)


@pytest.mark.parametrize(("kwargs", "message"), [
    ({"classes": ["injection"]}, "Unknown classes: injection"),
    ({"action": "redact"}, "Unknown action 'redact'"),
    ({"on_error": "ignore"}, "on_error"),
])
def test_bad_settings_are_refused(kwargs, message):
    with pytest.raises(ValueError, match=message):
        PatronusModerationHook(**{**FAST, **kwargs})


def test_router_and_hook_survive_serialization():
    router = PatronusModerationTextRouter(classes=["harmful_content"], model_dir="/models", download="never",
                                          scanner_config={"tiger_guard": {"threshold": 0.7}}, timeout_ms=500)
    pipeline = Pipeline()
    pipeline.add_component("moderation", router)
    assert Pipeline.loads(pipeline.dumps()).get_component("moderation").to_dict() == router.to_dict()
    hook = PatronusModerationHook(action="monitor", tiger_guard=False,
                                  scanner_config={"tiger_guard": {"threshold": 0.6}}, timeout_ms=500)
    data = Agent(chat_generator=ScriptedChat(["ok"]), hooks=hooks(hook)).to_dict()["init_parameters"]["hooks"]
    loaded = PatronusModerationHook.from_dict(data["after_run"][0])
    assert loaded.to_dict() == hook.to_dict()
    assert loaded._settings.detector.config == hook._settings.detector.config
    assert loaded._settings.detector.timeout_ms == 500


def test_threads_and_parallel_windows_reach_the_scanner():
    config = PatronusModerationHook(threads=2, parallel_windows=True)._settings.detector.config
    assert config["onnx_runtime"] == {"intra_threads": 2}
    assert config["tiger_guard"] == {"execution": {"parallel_windows": True}}
    assert "tiger_guard" not in PatronusModerationTextRouter(parallel_windows=True, **FAST).detector.config
