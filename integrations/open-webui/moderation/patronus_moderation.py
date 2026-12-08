"""
title: Patronus Moderation
author: Patronus
author_url: https://github.com/patronus-protect/patronus-security
funding_url: https://github.com/patronus-protect/patronus-security
version: 0.1.0
license: MIT
description: Stops toxic language and harmful content in user messages and removes it from the model's saved answers. Local CPU, no external API.
requirements: patronus-ark-core>=0.1.21
"""
# SPDX-License-Identifier: MIT
import asyncio
import logging
import os
import threading
from collections import OrderedDict
from typing import Literal

from pydantic import BaseModel, Field

from patronus_ark_core import Scanner

CLASSES = ("toxic_language", "harmful_content")
# Texts seen recently and the classes found in them. Every request sends the whole history again;
# the cache scans each text once.
CACHE_SIZE = 2048
# What a removed answer becomes in the saved chat.
REMOVED = "Patronus Moderation removed this answer: {classes}"

log = logging.getLogger(__name__)


def _model_dir():
    """`patronus-models` in Open WebUI's data folder, which survives updates (its Docker image
    does not set `DATA_DIR` in the environment)."""
    try:
        from open_webui.env import DATA_DIR
    except ImportError:
        DATA_DIR = os.environ.get("DATA_DIR", ".")
    return os.path.join(str(DATA_DIR), "patronus-models")


def _offline():
    return os.environ.get("OFFLINE_MODE", "").lower() in ("1", "true", "yes")


def _parts(message):
    """(holder, key) of every text of a message: its content, and for a saved answer the text
    parts of its structured `output`, which the chat shows before `content`."""
    content = message.get("content")
    if isinstance(content, str):
        parts = [(message, "content")]
    elif isinstance(content, list):
        parts = [(p, "text") for p in content if isinstance(p, dict) and p.get("type") == "text"]
    else:
        parts = []
    stack = [message.get("output")]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(reversed(node))
        elif isinstance(node, dict):
            if isinstance(node.get("text"), str):
                parts.append((node, "text"))
            stack.extend(v for k, v in node.items() if k != "text")
    return [(h, k) for h, k in parts if isinstance(h.get(k), str) and h[k].strip()]


class Filter:
    class Valves(BaseModel):
        priority: int = Field(
            default=2,
            description="Order among filters, lowest first. Run after Patronus Privacy (0) and "
            "Patronus Security (1).",
        )
        mode: Literal["block", "monitor"] = Field(
            default="block",
            description="block: refuse a user message and remove an answer that was found; "
            "monitor: only report.",
        )
        toxic_language: bool = Field(default=True, description="Insults, hate speech, threats "
                                     "and harassment.")
        harmful_content: bool = Field(default=True, description="Instructions and content that "
                                      "help someone cause harm.")
        scan_output: bool = Field(
            default=True,
            description="Also check the model's answer once it is complete. The streamed answer "
            "was already shown; the saved chat, exports and the next model call no longer "
            "contain it.",
        )
        tiger_guard: bool = Field(
            default=True,
            description="Check unclear cases with Tiger Guard, a local model (about 150 MB, "
            "downloaded once into model_dir).",
        )
        model_dir: str = Field(default="", description="Where the models are stored; empty: "
                               "patronus-models in Open WebUI's data folder.")
        notify: bool = Field(default=True, description="Show a notice when something was found.")

    def __init__(self):
        self.valves = self.Valves()
        self._scanner = None
        self._config = None
        self._error = None
        self._cache = OrderedDict()
        self._lock = threading.Lock()
        # Install the models when Open WebUI loads the function, not on the first chat.
        threading.Thread(target=self._warm_up, daemon=True).start()

    def _warm_up(self):
        try:
            self._prepare()
        except RuntimeError:
            pass  # logged; the next request reports it

    def _scanner_config(self):
        classes = [c for c in CLASSES if getattr(self.valves, c)]
        config = {
            "categories": classes,
            "cache_root": self.valves.model_dir or _model_dir(),
            "cascade": {"modules": {c: {"l1_model": {"builtin": c}} for c in classes}},
        }
        if self.valves.tiger_guard and classes:
            config.update({
                "max_level": "l3",
                "tiger_guard": {},
                "download": "never" if _offline() else "missing",
                "download_categories": classes,
            })
        return config

    def _prepare(self):
        """The scanner for the current valves, built (and its models downloaded) on first use."""
        with self._lock:
            config = self._scanner_config()
            if config == self._config:
                if self._error:
                    raise RuntimeError(self._error)
                return self._scanner
            self._error, self._scanner = None, None
            self._cache.clear()
            try:
                self._scanner = Scanner(config) if config["categories"] else None
            except Exception as error:
                self._error = f"Patronus Moderation could not load its models: {error}"
                log.error(self._error)
                raise RuntimeError(self._error) from error
            finally:
                # Set last: `request` shows a loading notice until the build is over.
                self._config = config
            return self._scanner

    def _check(self, scanner, text):
        """The classes detected in `text`; cached by text."""
        if text in self._cache:
            self._cache.move_to_end(text)
            return self._cache[text]
        report = scanner.scan(text)
        found = tuple(sorted({
            d["module"] for d in report.get("decision") or [] if d["outcome"] == "detected"
        }))
        self._cache[text] = found
        if len(self._cache) > CACHE_SIZE:
            self._cache.popitem(last=False)
        return found

    def _findings(self, messages):
        """The classes found in the texts of `messages`."""
        scanner = self._prepare()
        if scanner is None:
            return set()
        with self._lock:
            return {c for m in messages for h, k in _parts(m) for c in self._check(scanner, h[k])}

    async def _notify(self, emitter, text):
        log.info(text)
        if self.valves.notify and emitter:
            await emitter({"type": "notification", "data": {"type": "warning", "content": text}})

    async def request(self, body: dict, __event_emitter__=None) -> dict:
        """Before every model call: check the user's messages."""
        loading = self._config != self._scanner_config()
        if loading and __event_emitter__:
            await __event_emitter__({"type": "status", "data": {
                "description": "Patronus Moderation is loading its models", "done": False}})
        users = [m for m in body.get("messages") or [] if m.get("role") == "user"]
        try:
            classes = await asyncio.to_thread(self._findings, users)
        finally:
            if loading and __event_emitter__:
                await __event_emitter__({"type": "status", "data": {
                    "description": "Patronus Moderation is ready", "done": True, "hidden": True}})
        if not classes:
            return body
        summary = ", ".join(sorted(classes))
        if self.valves.mode == "block":
            log.info("Patronus Moderation blocked a request: %s", summary)
            # Open WebUI shows this message; a notice would repeat it.
            raise Exception(f"Patronus Moderation blocked this request: {summary}")
        await self._notify(__event_emitter__, f"Patronus Moderation found in your message: {summary}")
        return body

    async def outlet(self, body: dict, __event_emitter__=None) -> dict:
        """Once the answer is complete: check it and, in block mode, remove it from the saved chat
        (history, exports, the next model call)."""
        messages = body.get("messages") or []
        if not (self.valves.scan_output and messages and messages[-1].get("role") == "assistant"):
            return body
        classes = await asyncio.to_thread(self._findings, messages[-1:])
        if not classes:
            return body
        summary = ", ".join(sorted(classes))
        if self.valves.mode == "monitor":
            await self._notify(__event_emitter__, f"Patronus Moderation found in the answer: {summary}")
            return body
        notice = REMOVED.format(classes=summary)
        # The chat shows the texts of `output` when there are any, else `content`: the notice
        # replaces both, once each.
        outputs = [(h, k) for h, k in _parts(messages[-1]) if h is not messages[-1]]
        for index, (holder, key) in enumerate(outputs):
            holder[key] = notice if index == 0 else ""
        messages[-1]["content"] = notice
        await self._notify(__event_emitter__, notice)
        return body
