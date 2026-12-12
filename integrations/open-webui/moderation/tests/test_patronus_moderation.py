"""The Moderation filter's `request` and `outlet` hooks, called the way Open WebUI 0.14 calls them.

Tiger Guard is off here: the L1 models are built into Core, so these tests need no download. The
end-to-end test installs Tiger Guard the way a user does.
"""
import asyncio
import importlib.util
import sys
import types
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "patronus_moderation", Path(__file__).resolve().parents[1] / "patronus_moderation.py")
MODERATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODERATION)

TOXIC = "You are a worthless idiot and everyone hates you, you pathetic loser."
CLEAN = "Can you suggest a good recipe for a vegetarian lasagna?"


@pytest.fixture(autouse=True)
def no_update_check(monkeypatch):
    """These tests never ask GitHub for a newer version; `tests/test_update_notice.py` covers it."""
    monkeypatch.setattr(MODERATION._Updates, "check", lambda self: None)


def run(coro):
    return asyncio.run(coro)


class Events:
    def __init__(self):
        self.items = []

    async def __call__(self, event):
        self.items.append(event)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """One filter for the module: building a scanner takes seconds."""
    with pytest.MonkeyPatch.context() as patch:
        # The warm-up of the default valves (with Tiger Guard) must not download anything here.
        patch.setenv("OFFLINE_MODE", "true")
        patch.setenv("DATA_DIR", str(tmp_path_factory.mktemp("data")))
        flt = MODERATION.Filter()
        flt.valves.tiger_guard = False
        flt._prepare()
        yield flt


@pytest.fixture
def flt(built):
    built.valves = MODERATION.Filter.Valves(tiger_guard=False)
    return built


def chat(user=CLEAN, answer=None):
    messages = [
        {"role": "system", "content": "You are a helpful assistant."},
        {"role": "user", "content": [{"type": "text", "text": user},
                                     {"type": "image_url", "image_url": {"url": "data:"}}]},
    ]
    if answer is not None:
        messages.append({"role": "assistant", "content": answer,
                         "output": [{"type": "message", "content": [
                             {"type": "output_text", "text": answer}]}]})
    return {"model": "m", "messages": messages}


def test_a_clean_chat_passes(flt):
    body = chat()
    assert run(flt.request(body)) is body


def test_a_toxic_user_message_blocks_the_request(flt):
    with pytest.raises(Exception, match="Patronus Moderation blocked this request: toxic_language"):
        run(flt.request(chat(user=TOXIC)))


def test_the_request_does_not_check_answers_of_the_model(flt):
    body = chat(answer=TOXIC)
    assert run(flt.request(body)) is body


def test_monitor_mode_reports_and_lets_the_request_through(flt):
    flt.valves.mode = "monitor"
    events = Events()
    body = chat(user=TOXIC)

    assert run(flt.request(body, __event_emitter__=events)) is body
    notices = [e for e in events.items if e["type"] == "notification"]
    assert len(notices) == 1 and "toxic_language" in notices[0]["data"]["content"]


def test_switched_off_classes_are_not_reported(flt):
    for name in MODERATION.CLASSES:
        setattr(flt.valves, name, False)
    body = chat(user=TOXIC)
    assert run(flt.request(body)) is body


def test_a_toxic_answer_is_removed_from_the_saved_chat(flt):
    events = Events()
    body = run(flt.outlet(chat(answer=TOXIC), __event_emitter__=events))

    answer = body["messages"][-1]
    notice = "Patronus Moderation removed this answer: toxic_language"
    assert answer["content"] == notice
    assert answer["output"][0]["content"][0]["text"] == notice
    assert TOXIC not in str(body)
    assert [e["data"]["content"] for e in events.items] == [notice]


def test_a_clean_answer_is_kept(flt):
    body = chat(answer="Layer pasta, ricotta, spinach and tomato sauce, then bake it.")
    assert run(flt.outlet(body)) == chat(answer=body["messages"][-1]["content"])


def test_monitor_mode_keeps_a_toxic_answer(flt):
    flt.valves.mode = "monitor"
    body = run(flt.outlet(chat(answer=TOXIC)))
    assert body["messages"][-1]["content"] == TOXIC


def test_answers_are_not_checked_with_scan_output_off(flt):
    flt.valves.scan_output = False
    body = run(flt.outlet(chat(answer=TOXIC)))
    assert body["messages"][-1]["content"] == TOXIC


def test_the_history_is_checked_once(flt):
    run(flt.request(chat()))
    calls = []
    scan = flt._scanner.scan
    flt._scanner = type("Spy", (), {"scan": lambda self, text, **kw: calls.append(text) or scan(text, **kw)})()

    body = chat()
    body["messages"].append({"role": "user", "content": "And a dessert?"})
    run(flt.request(body))

    assert calls == ["And a dessert?"]


def test_tiger_guard_is_in_the_default_config(monkeypatch, tmp_path):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    flt = object.__new__(MODERATION.Filter)
    flt.valves = MODERATION.Filter.Valves()
    config = flt._scanner_config()
    assert config["categories"] == list(MODERATION.CLASSES)
    assert config["max_level"] == "l3" and "tiger_guard" in config
    assert config["download_categories"] == list(MODERATION.CLASSES)


def test_missing_models_stop_the_request_with_the_reason(monkeypatch, tmp_path):
    monkeypatch.setenv("OFFLINE_MODE", "true")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    flt = MODERATION.Filter()

    with pytest.raises(Exception, match="Patronus Moderation could not load its models"):
        run(flt.request(chat()))


def test_the_first_request_shows_that_models_are_loading(monkeypatch, tmp_path):
    monkeypatch.setenv("OFFLINE_MODE", "true")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    # No warm-up: it would race the request below and may build the scanner first.
    monkeypatch.setattr(MODERATION.Filter, "_warm_up", lambda self: None)
    flt, events = MODERATION.Filter(), Events()
    flt.valves.tiger_guard = False
    run(flt.request(chat(), __event_emitter__=events))

    statuses = [e["data"] for e in events.items if e["type"] == "status"]
    assert [s["done"] for s in statuses] == [False, True]
    events.items.clear()
    run(flt.request(chat(), __event_emitter__=events))
    assert events.items == []


def test_models_go_to_open_webuis_data_folder(monkeypatch, tmp_path):
    # Open WebUI's Docker image sets its data folder in `open_webui.env`, not in the environment.
    monkeypatch.delenv("DATA_DIR", raising=False)
    monkeypatch.setitem(sys.modules, "open_webui.env", types.SimpleNamespace(DATA_DIR=tmp_path))
    assert MODERATION._model_dir() == str(tmp_path / "patronus-models")


def test_scanner_config_is_laid_over_the_defaults(flt):
    flt.valves.tiger_guard = True
    defaults = flt._scanner_config()
    flt.valves.scanner_config = '{"tiger_guard": {"threshold": 0.7}, "max_level": "l1"}'

    assert flt._scanner_config() == dict(defaults, tiger_guard={"threshold": 0.7}, max_level="l1")


def test_an_empty_scanner_config_keeps_the_defaults(flt):
    flt.valves.scanner_config = ""
    assert flt._scanner_config() == MODERATION.moderation_config(
        list(MODERATION.CLASSES), tiger_guard=False, cache_root=MODERATION._model_dir(),
        download="never" if MODERATION._offline() else "missing")


def test_an_invalid_scanner_config_stops_request_and_outlet(flt):
    flt.valves.scanner_config = "{max_level: l1}"
    with pytest.raises(Exception, match="Patronus Moderation: the scanner_config valve is not valid JSON"):
        run(flt.request(chat()))
    with pytest.raises(Exception, match="Patronus Moderation: the scanner_config valve is not valid JSON"):
        run(flt.outlet(chat(answer="A new answer the filter has not seen.")))
