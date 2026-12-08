"""The Privacy filter inside a running Open WebUI, against `fake_openai.py`.

Needs `OWUI_URL` (the Open WebUI base URL) and `FAKE_URL` (the fake model server as the test
reaches it); `run.sh` starts both. Skipped without them.
"""
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

OWUI = os.environ.get("OWUI_URL")
FAKE = os.environ.get("FAKE_URL")
pytestmark = pytest.mark.skipif(not (OWUI and FAKE), reason="needs OWUI_URL and FAKE_URL")

EMAIL = "jane.doe@example.com"
PASSWORD_TEXT = "Kx7#pLm2-vQ9z"
IBAN = "DE89 3704 0044 0532 0130 00"
PLUGIN = Path(__file__).resolve().parents[1] / "privacy" / "patronus_privacy.py"
TOOL = f'''
class Tools:
    def lookup_customer(self) -> str:
        """Look up the current customer."""
        return "Customer record: {EMAIL}, phone +49 30 901820"
'''


def call(method, url, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=120) as response:
        payload = response.read()
    return json.loads(payload or b"null")


def model_inputs():
    """Every chat request the fake model received, as one string."""
    return json.dumps(call("GET", f"{FAKE}/_requests"))


@pytest.fixture(scope="module")
def token():
    deadline = time.monotonic() + 300
    while True:
        try:
            call("GET", f"{OWUI}/health")
            break
        except (urllib.error.URLError, ConnectionError):
            if time.monotonic() > deadline:
                raise
            time.sleep(2)
    password = uuid.uuid4().hex
    token = call("POST", f"{OWUI}/api/v1/auths/signup", {
        "name": "e2e", "email": "e2e-admin@example.test", "password": password})["token"]
    call("POST", f"{OWUI}/api/v1/functions/create", {
        "id": "patronus_privacy", "name": "Patronus Privacy & DLP",
        "content": PLUGIN.read_text(), "meta": {"description": "e2e"}}, token)
    call("POST", f"{OWUI}/api/v1/functions/id/patronus_privacy/toggle", {}, token)
    call("POST", f"{OWUI}/api/v1/functions/id/patronus_privacy/toggle/global", {}, token)
    call("POST", f"{OWUI}/api/v1/tools/create", {
        "id": "lookup_customer", "name": "Lookup customer", "content": TOOL,
        "meta": {"description": "e2e"}}, token)
    return token


def set_mode(token, mode):
    call("POST", f"{OWUI}/api/v1/functions/id/patronus_privacy/valves/update", {"mode": mode}, token)


def chat(token, text, **extra):
    call("DELETE", f"{FAKE}/_requests")
    return call("POST", f"{OWUI}/api/chat/completions", {
        "model": "fake", "stream": False,
        "messages": [{"role": "user", "content": text}], **extra}, token)


def chat_turn(token, text, **extra):
    """A streamed turn as the chat UI sends it: only then does Open WebUI run tools and save the answer.

    A bare API call hands tool calls back to the caller instead. Returns the answer's message id.
    """
    user_id, answer_id = str(uuid.uuid4()), str(uuid.uuid4())
    chat(token, text, stream=True, parent_id=None, id=answer_id, user_message={
        "id": user_id, "role": "user", "content": text, "parentId": None, "childrenIds": [],
        "timestamp": int(time.time())}, **extra)
    return answer_id


def test_user_text_is_masked_before_the_model(token):
    set_mode(token, "redact")
    chat(token, f"My e-mail is {EMAIL}")

    seen = model_inputs()
    assert "[EMAIL]" in seen and EMAIL not in seen


def test_tool_results_are_masked_before_the_next_model_call(token):
    set_mode(token, "redact")
    chat_turn(token, "Please use the tool", tool_ids=["lookup_customer"])

    deadline = time.monotonic() + 60
    while True:
        requests = call("GET", f"{FAKE}/_requests")
        tool_rounds = [r for r in requests if any(m.get("role") == "tool" for m in r["messages"])]
        if tool_rounds or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert tool_rounds, "the model must be called again with the tool result"
    seen = json.dumps(tool_rounds)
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
    answer_id = chat_turn(token, f"I am {EMAIL}")
    deadline = time.monotonic() + 60
    answer = None
    while time.monotonic() < deadline:
        for cid in [c["id"] for c in call("GET", f"{OWUI}/api/v1/chats/?page=1", token=token)]:
            stored = call("GET", f"{OWUI}/api/v1/chats/{cid}", token=token)
            messages = stored["chat"].get("history", {}).get("messages", {})
            answer = messages.get(answer_id)
            if answer and answer.get("done") and answer.get("content"):
                break
        if answer and answer.get("done") and answer.get("content"):
            break
        time.sleep(1)
    assert answer, "the answer must be saved in the chat"
    # The chat shows `output` before `content`; `originalContent` keeps the raw text by design.
    shown = json.dumps({k: v for k, v in answer.items() if k != "originalContent"})
    assert PASSWORD_TEXT not in shown and EMAIL not in shown
    assert "[EMAIL]" in answer["content"]
    assert EMAIL not in model_inputs(), "no model call of this turn may see the raw values"
