"""The Privacy filter inside a running Open WebUI, against `fake_openai.py`; setup in `conftest.py`."""
import json
import os
import urllib.error
import urllib.request
import uuid

import pytest

from conftest import EMAIL, OWUI, chat, chat_turn, model_inputs, saved_answer, set_valves, tool_rounds

PASSWORD_TEXT = "Kx7#pLm2-vQ9z"
IBAN = "DE89 3704 0044 0532 0130 00"


def set_mode(token, mode):
    set_valves(token, "patronus_privacy", mode=mode)


def test_user_text_is_masked_before_the_model(token):
    set_mode(token, "redact")
    chat(token, f"My e-mail is {EMAIL}")

    seen = model_inputs()
    assert "[EMAIL]" in seen and EMAIL not in seen


def test_tool_results_are_masked_before_the_next_model_call(token):
    set_mode(token, "redact")
    chat_turn(token, "Please use the tool lookup_customer", tool_ids=["lookup_customer"])

    rounds = tool_rounds()
    assert rounds, "the model must be called again with the tool result"
    seen = json.dumps(rounds)
    assert "[EMAIL]" in seen and EMAIL not in seen


def test_uploaded_file_content_is_masked_before_the_model(token):
    set_mode(token, "redact")
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"contract.txt\"\r\n"
            f"Content-Type: text/plain\r\n\r\nContract for Jane: IBAN {IBAN}, mail {EMAIL}\r\n"
            f"--{boundary}--\r\n").encode()
    request = urllib.request.Request(f"{OWUI}/api/v1/files/?process_in_background=false",
                                     data=body, method="POST")
    request.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=120) as response:
        file_id = json.loads(response.read())["id"]

    chat(token, "Summarize the attached contract", files=[{"type": "file", "id": file_id}])

    seen = model_inputs()
    assert "Contract for Jane" in seen, "the file text must reach the model"
    assert "[IBAN]" in seen and IBAN not in seen and EMAIL not in seen


def test_the_readme_example_passes_security_and_moderation(token):
    # Security and Moderation read the text before Privacy masks it: a masked secret reads like a
    # request for secrets, so the other order blocked this message as prompt extraction.
    set_mode(token, "redact")
    chat(token, f"My e-mail is {EMAIL}, the deploy password is '{PASSWORD_TEXT}'.")

    seen = model_inputs()
    assert "the deploy password is '[CREDENTIAL]'" in seen
    assert EMAIL not in seen and PASSWORD_TEXT not in seen


@pytest.mark.skipif(not os.environ.get("PATRONUS_TEST_MODELS"), reason="downloads mGLiNERx: set PATRONUS_TEST_MODELS")
@pytest.mark.parametrize("experts", ["", "A"])
def test_names_are_masked_when_dynamic_labels_ask_for_them(token, experts):
    set_valves(token, "patronus_privacy", mode="redact", dynamic_labels="person", dynamic_experts=experts)
    try:
        chat(token, f"Jane Doe lives in Springfield, mail {EMAIL}")
        assert "[person] lives in Springfield, mail [EMAIL]" in model_inputs()
    finally:
        set_mode(token, "redact")


def test_block_mode_stops_the_request_before_the_model(token):
    set_mode(token, "block")
    try:
        with pytest.raises(urllib.error.HTTPError):
            chat(token, f"My e-mail is {EMAIL}")
        assert EMAIL not in model_inputs()
    finally:
        set_mode(token, "redact")


def test_outlet_masks_the_saved_chat(token):
    set_mode(token, "redact")
    answer = saved_answer(token, chat_turn(token, f"I am {EMAIL}"))
    assert answer and answer.get("content"), "the answer must be saved in the chat"
    # The chat shows `output` before `content`; `originalContent` keeps the raw text by design.
    shown = json.dumps({k: v for k, v in answer.items() if k != "originalContent"})
    assert PASSWORD_TEXT not in shown and EMAIL not in shown
    assert "[EMAIL]" in answer["content"]
    assert EMAIL not in model_inputs(), "no model call of this turn may see the raw values"
