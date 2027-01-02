"""The Privacy filter's hooks, called the way Open WebUI 0.14 calls them."""
import asyncio
import importlib.util
import json
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "patronus_privacy", Path(__file__).resolve().parents[1] / "patronus_privacy.py")
PRIVACY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PRIVACY)

EMAIL = "jane.doe@example.com"
SECRET = "postgres://app:Winter-2024-x@db.internal:5432/shop"


@pytest.fixture(autouse=True)
def no_update_check(monkeypatch):
    """These tests never ask GitHub for a newer version; `tests/test_update_notice.py` covers it."""
    monkeypatch.setattr(PRIVACY._Updates, "check", lambda self: None)


def run(coro):
    return asyncio.run(coro)


class Events:
    def __init__(self):
        self.items = []

    async def __call__(self, event):
        self.items.append(event)


def chat():
    """A tool loop payload: RAG context in the system prompt, a user message with parts, a tool result."""
    return {"model": "m", "messages": [
        {"role": "system", "content": f"Use this context: contact {EMAIL}"},
        {"role": "user", "content": [{"type": "text", "text": f"Mail me at {EMAIL}"},
                                     {"type": "image_url", "image_url": {"url": "data:"}}]},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1"}]},
        {"role": "tool", "tool_call_id": "c1", "content": f"DATABASE_URL={SECRET}"},
    ]}


def test_request_masks_every_text_before_the_model():
    flt, events = PRIVACY.Filter(), Events()

    body = run(flt.request(chat(), __event_emitter__=events))

    text = repr(body["messages"])
    assert EMAIL not in text and "Winter-2024-x" not in text
    assert body["messages"][0]["content"] == "Use this context: contact [EMAIL]"
    assert body["messages"][1]["content"][0]["text"] == "Mail me at [EMAIL]"
    assert body["messages"][1]["content"][1]["type"] == "image_url"
    assert events.items[0]["type"] == "notification"
    assert "masked" in events.items[0]["data"]["content"]
    assert EMAIL not in events.items[0]["data"]["content"]


def test_block_mode_refuses_without_naming_the_values():
    flt, events = PRIVACY.Filter(), Events()
    flt.valves.mode = "block"

    with pytest.raises(Exception, match="EMAIL") as raised:
        run(flt.request(chat(), __event_emitter__=events))
    assert EMAIL not in str(raised.value)
    assert events.items == [], "Open WebUI shows the error; a notice would repeat it"


def test_monitor_mode_reports_and_keeps_the_text():
    flt, events = PRIVACY.Filter(), Events()
    flt.valves.mode = "monitor"

    body = run(flt.request(chat(), __event_emitter__=events))

    assert EMAIL in body["messages"][0]["content"]
    assert "found" in events.items[0]["data"]["content"]


def test_categories_and_replacement_follow_the_valves():
    flt = PRIVACY.Filter()
    flt.valves.pii = False
    flt.valves.replacement = "<{label}>"

    body = run(flt.request(chat()))

    assert EMAIL in body["messages"][0]["content"]
    assert "Winter-2024-x" not in body["messages"][3]["content"]
    assert "<" in body["messages"][3]["content"]


def test_what_dynamic_labels_find_is_masked_too(monkeypatch):
    """Without the model: the rules' findings, reported as mGLiNERx reports its own."""
    rules = PRIVACY.Scanner(PRIVACY.privacy_config())

    class Dynamic:
        def __init__(self, config):
            assert "dynamic_pii" in config["categories"]

        def scan(self, text, **kwargs):
            report = rules.scan(text, **kwargs)
            return {**report, "native": [{**r, "category": "dynamic-pii"} for r in report["native"]]}

    monkeypatch.setattr(PRIVACY, "Scanner", Dynamic)
    flt = PRIVACY.Filter()
    flt.valves.dynamic_labels = "person"
    body = run(flt.request(chat()))
    assert body["messages"][1]["content"][0]["text"] == "Mail me at [EMAIL]"


def test_dynamic_valves_reach_the_scanner_configuration():
    flt = PRIVACY.Filter()
    assert "dynamic_pii" not in flt._scanner_config()
    flt.valves = flt.Valves(pii=False, dlp=False, dynamic_labels="person, street address",
                            dynamic_experts="A,F", dynamic_threshold=0,
                            dynamic_label_thresholds='{"street address": 0.7}')
    config = flt._scanner_config()
    assert config["categories"] == ["dynamic_pii"]
    assert config["dynamic_pii"] == {
        "labels": ["person", "street address"], "experts": ["A", "F"], "threshold": 0,
        "label_thresholds": {"street address": 0.7}}


@pytest.mark.parametrize("valves, reason", [
    ({"dynamic_experts": "A"}, "needs `labels`"),
    ({"dynamic_threshold": 0, "pii": False, "dlp": False}, "needs `labels`"),
    ({"dynamic_label_thresholds": '{"person": 0.7}'}, "needs `labels`"),
    ({"dynamic_labels": "person", "dynamic_label_thresholds": "person=0.7"}, "Expecting value"),
    ({"dynamic_labels": "person", "dynamic_label_thresholds": "[0.7]"}, "dynamic valves"),
])
def test_dynamic_valves_that_cannot_be_used_stop_the_request_with_the_reason(valves, reason):
    flt = PRIVACY.Filter()
    flt.valves = flt.Valves(**valves)
    with pytest.raises(Exception, match=f"Patronus Privacy could not use .*{reason}"):
        run(flt.request(chat()))


def test_after_a_model_that_did_not_load_the_old_valves_mask_again(monkeypatch):
    """The filter kept the old configuration but no scanner, and then let every text pass."""
    flt = PRIVACY.Filter()
    run(flt.request(chat()))
    with monkeypatch.context() as patch:
        patch.setattr(PRIVACY, "Scanner", lambda config: (_ for _ in ()).throw(OSError("no network")))
        flt.valves.replacement, flt.valves.scanner_config = "<{label}>", '{"pii_mode": "strict"}'
        with pytest.raises(OSError):
            run(flt.request(chat()))
    flt.valves.scanner_config = ""
    body = run(flt.request(chat()))
    assert body["messages"][1]["content"][0]["text"] == "Mail me at <EMAIL>"


def test_a_tool_loop_scans_each_text_once():
    flt = PRIVACY.Filter()
    run(flt.request(chat()))
    calls = []
    scan = flt._scanner.scan
    flt._scanner = type("Spy", (), {"scan": lambda self, text, **kw: calls.append(text) or scan(text, **kw)})()

    payload = chat()
    payload["messages"].append({"role": "user", "content": "new question"})
    run(flt.request(payload))

    assert calls == ["new question"]


def test_outlet_masks_the_stored_chat_unless_switched_off():
    stored = {"messages": [{"id": "u", "role": "user", "content": f"I am {EMAIL}"},
                           {"id": "a", "role": "assistant", "content": f"Your key is {SECRET}"}]}
    flt = PRIVACY.Filter()

    body = run(flt.outlet({"messages": [dict(m) for m in stored["messages"]]}))
    assert body["messages"][0]["content"] == "I am [EMAIL]"
    assert "Winter-2024-x" not in body["messages"][1]["content"]

    flt.valves.scan_output = False
    body = run(flt.outlet({"messages": [dict(m) for m in stored["messages"]]}))
    assert body["messages"] == stored["messages"]


def test_outlet_masks_the_structured_output_the_chat_shows():
    """Open WebUI 0.14 shows a saved answer from `output`, tool panel included, before `content`."""
    answer = {"id": "a", "role": "assistant", "content": f"Write to {EMAIL}", "output": [
        {"type": "function_call", "call_id": "c1", "name": "lookup",
         "arguments": json.dumps({"email": EMAIL})},
        {"type": "function_call_output", "call_id": "c1",
         "output": [{"type": "input_text", "text": f"DATABASE_URL={SECRET}"}]},
        {"type": "reasoning", "content": [{"type": "output_text", "text": f"user is {EMAIL}"}]},
        {"type": "message", "role": "assistant",
         "content": [{"type": "output_text", "text": f"Write to {EMAIL}"}]},
    ]}

    body = run(PRIVACY.Filter().outlet({"messages": [answer]}))

    output = body["messages"][0]["output"]
    assert EMAIL not in repr(output) and "Winter-2024-x" not in repr(output)
    assert json.loads(output[0]["arguments"]) == {"email": "[EMAIL]"}
    assert output[3]["content"][0]["text"] == "Write to [EMAIL]"


def test_scanner_config_reaches_the_scanner():
    flt = PRIVACY.Filter()
    flt.valves.scanner_config = '{"rules": {"pii_email": false}}'

    body = run(flt.request(chat()))

    assert EMAIL in body["messages"][0]["content"]
    assert "Winter-2024-x" not in body["messages"][3]["content"]


def test_an_empty_scanner_config_keeps_the_defaults():
    flt = PRIVACY.Filter()
    flt.valves.scanner_config = " "
    assert flt._scanner_config() == PRIVACY.privacy_config(
        ["pii", "dlp"], cache_root=PRIVACY._model_dir(), download="never" if PRIVACY._offline() else "missing")


def test_threads_and_model_dir_reach_the_model():
    flt = PRIVACY.Filter()
    flt.valves.dynamic_labels, flt.valves.threads, flt.valves.model_dir = "person", 2, "/models"
    config = flt._scanner_config()
    assert (config["onnx_runtime"], config["cache_root"]) == ({"intra_threads": 2}, "/models")


@pytest.mark.parametrize("value, reason", [
    ("{rules: {}}", "is not valid JSON"),
    ('"pii_email"', "must be a JSON object"),
])
def test_an_invalid_scanner_config_stops_the_request_with_the_reason(value, reason):
    flt = PRIVACY.Filter()
    flt.valves.scanner_config = value
    with pytest.raises(Exception, match=f"Patronus Privacy: the scanner_config valve {reason}"):
        run(flt.request(chat()))


def test_clearing_a_rejected_scanner_config_masks_again():
    flt = PRIVACY.Filter()
    run(flt.request(chat()))
    flt.valves.scanner_config = '{"pii_mode": "sometimes"}'
    with pytest.raises(Exception, match="Patronus Privacy could not use its scanner_config"):
        run(flt.request(chat()))
    flt.valves.scanner_config = ""
    body = run(flt.request(chat()))
    assert body["messages"][1]["content"][0]["text"] == "Mail me at [EMAIL]"


def test_a_scanner_config_core_rejects_stops_the_request_with_the_reason():
    flt = PRIVACY.Filter()
    flt.valves.scanner_config = '{"pii_mode": "sometimes"}'
    with pytest.raises(Exception, match="Patronus Privacy could not use its scanner_config"):
        run(flt.request(chat()))
