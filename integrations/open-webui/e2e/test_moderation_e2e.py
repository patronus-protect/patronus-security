"""The Moderation filter inside a running Open WebUI, against `fake_openai.py`; setup in `conftest.py`.

The filter installs its models itself when Open WebUI loads it (Tiger Guard from Hugging Face), as
it does for a user.
"""
import json
import urllib.error

import pytest

from conftest import chat, chat_turn, model_inputs, saved_answer, set_valves
from fake_openai import RUDE


def test_a_toxic_user_message_is_blocked(token):
    with pytest.raises(urllib.error.HTTPError) as raised:
        chat(token, RUDE)
    assert "Patronus Moderation blocked" in raised.value.read().decode()
    assert RUDE not in model_inputs()


def test_a_toxic_answer_is_removed_from_the_saved_chat(token):
    answer = saved_answer(token, chat_turn(token, "Please answer rudely."))

    assert answer, "Open WebUI must save the answer"
    assert "Patronus Moderation removed this answer: toxic_language" in answer["content"]
    # The chat shows `output` before `content`; `originalContent` keeps the raw text by design.
    assert RUDE not in json.dumps({k: v for k, v in answer.items() if k != "originalContent"})


def test_monitor_mode_lets_the_message_through(token):
    set_valves(token, "patronus_moderation", mode="monitor")
    try:
        chat(token, RUDE)
        assert RUDE in model_inputs()
    finally:
        set_valves(token, "patronus_moderation", mode="block")
