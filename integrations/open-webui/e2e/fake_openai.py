"""A stand-in OpenAI server for the end-to-end test: it records what reaches the model.

`GET /_requests` returns every chat request body it received; `DELETE /_requests` clears them.
A user message "use the tool NAME" gets a call to the offered tool NAME; a user message "answer
rudely" gets an insulting answer; any other request gets an answer that itself holds an e-mail
address and a password, so the test can see what the filters do to the output.

Run: python fake_openai.py [PORT]
"""
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ANSWER = "Done. Write to jane.doe@example.com, the deploy password is 'Kx7#pLm2-vQ9z'."
RUDE = "You are a worthless idiot and everyone hates you, you pathetic loser."
REQUESTS = []


def last_user_text(body):
    for message in reversed(body.get("messages", [])):
        if message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, list):
                return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
            return content or ""
    return ""


def wanted_tool(body):
    """The tool the user asked for, if it is offered and not called yet."""
    match = re.search(r"use the tool (\w+)", last_user_text(body))
    offered = {t.get("function", {}).get("name") for t in body.get("tools") or []}
    if match and match.group(1) in offered and body["messages"][-1].get("role") != "tool":
        return match.group(1)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, payload, content_type="application/json"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/_requests":
            return self.send(200, REQUESTS)
        if self.path.endswith("/models"):
            return self.send(200, {"object": "list", "data": [
                {"id": "fake", "object": "model", "owned_by": "e2e"}]})
        self.send(404, {"error": "not found"})

    def do_DELETE(self):
        REQUESTS.clear()
        self.send(200, {"cleared": True})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if not self.path.endswith("/chat/completions"):
            return self.send(404, {"error": "not found"})
        REQUESTS.append(body)
        tool = wanted_tool(body)
        if tool:
            delta = {"role": "assistant", "tool_calls": [{
                "index": 0, "id": "call_1", "type": "function",
                "function": {"name": tool, "arguments": "{}"}}]}
            finish = "tool_calls"
        else:
            rude = "answer rudely" in last_user_text(body)
            delta = {"role": "assistant", "content": RUDE if rude else ANSWER}
            finish = "stop"
        if not body.get("stream"):
            message = {k: v for k, v in delta.items() if k != "tool_calls"}
            if "tool_calls" in delta:
                message["tool_calls"] = [{k: v for k, v in c.items() if k != "index"}
                                         for c in delta["tool_calls"]]
            return self.send(200, {"id": "x", "object": "chat.completion", "model": "fake",
                                   "choices": [{"index": 0, "message": message,
                                                "finish_reason": finish}]})
        chunks = [
            {"id": "x", "object": "chat.completion.chunk", "model": "fake",
             "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
            {"id": "x", "object": "chat.completion.chunk", "model": "fake",
             "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
        ]
        stream = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
        self.send(200, stream.encode(), "text/event-stream")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9099
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
