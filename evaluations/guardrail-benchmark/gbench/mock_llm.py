"""Near-zero-latency OpenAI-compatible upstream: a fixed chat completion, no work.

    gbench mock-llm --port 9000
"""
from __future__ import annotations

import argparse

from aiohttp import web

BODY = (b'{"id":"chatcmpl-mock","object":"chat.completion","created":0,"model":"mock",'
        b'"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},'
        b'"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}')


async def completions(request: web.Request) -> web.Response:
    await request.read()  # consume the body like a real upstream
    return web.Response(body=BODY, content_type="application/json")


async def models(_: web.Request) -> web.Response:
    return web.json_response({"object": "list", "data": [{"id": "mock", "object": "model"}]})


def app() -> web.Application:
    a = web.Application(client_max_size=64 * 1024 * 1024)
    a.add_routes([web.post("/v1/chat/completions", completions), web.get("/v1/models", models),
                  web.get("/livez", lambda _: web.Response(text="ok"))])
    return a


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--port", type=int, default=9000)


def run(a: argparse.Namespace) -> None:
    web.run_app(app(), port=a.port, access_log=None)
