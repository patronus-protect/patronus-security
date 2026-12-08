"""
title: Patronus Security
author: Patronus
author_url: https://github.com/patronus-protect/patronus-security
funding_url: https://github.com/patronus-protect/patronus-security
version: 0.1.0
license: MIT
description: Stops prompt injection, jailbreaks, prompt extraction and tool poisoning (data exfiltration optional) in user messages, files and tool results before the model acts on them. Local CPU, no external API.
requirements: patronus-ark-core>=0.1.21
"""
# SPDX-License-Identifier: MIT
import asyncio
import logging
import os
import re
import threading
from collections import OrderedDict
from typing import Literal

from pydantic import BaseModel, Field

from patronus_ark_core import Scanner

CLASSES = ("injection", "jailbreak", "prompt_extraction", "tool_poisoning", "exfiltration")
# Texts seen recently and the classes found in them. A tool loop sends the same history again
# before every model call; the cache scans each text once.
CACHE_SIZE = 2048
# Retrieved sources inside a system prompt. The rest of a system prompt is the admin's own
# instructions, which read like the attacks this filter looks for.
CONTEXT = re.compile(r"<context>(.*?)</context>", re.S)
# Where a text came from, for the notice and the block message.
WHERE = {"user": "your message", "tool": "a tool result", "system": "the retrieved sources"}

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


def _texts(message):
    """The texts of one message this filter checks: user and tool content, and the retrieved
    sources in a system prompt. Answers of the model are not checked."""
    role, content = message.get("role"), message.get("content")
    if role not in WHERE:
        return []
    if isinstance(content, list):
        texts = [p.get("text") for p in content if isinstance(p, dict) and p.get("type") == "text"]
    else:
        texts = [content]
    texts = [t for t in texts if isinstance(t, str) and t.strip()]
    if role == "system":
        return [m for t in texts for m in CONTEXT.findall(t) if m.strip()]
    return texts


class Filter:
    class Valves(BaseModel):
        priority: int = Field(
            default=1,
            description="Order among filters, lowest first. Run after Patronus Privacy (0).",
        )
        mode: Literal["block", "monitor"] = Field(
            default="block",
            description="block: refuse the request before the model sees it; monitor: only report.",
        )
        injection: bool = Field(default=True, description="Instructions hidden in files, web "
                                "pages and tool results.")
        jailbreak: bool = Field(default=True, description="Attempts to switch off the model's rules.")
        prompt_extraction: bool = Field(default=True, description="Attempts to read out the "
                                        "system prompt.")
        tool_poisoning: bool = Field(default=True, description="Tool descriptions and results that "
                                     "steer the model.")
        # Off by default: its built-in model reports ordinary messages with an address too often.
        exfiltration: bool = Field(default=False, description="Attempts to send chat data to "
                                   "outside addresses. Off by default: more false alarms than the "
                                   "other classes.")
        wolf: bool = Field(
            default=True,
            description="Check unclear injection cases with Wolf Defender Edge, a local model "
            "(about 120 MB, downloaded once into model_dir).",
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
            "cascade": {"modules": {
                c: {"l1_model": {"builtin": "instruction_injection" if c == "injection" else c}}
                for c in classes
            }},
        }
        if self.valves.wolf and "injection" in classes:
            config.update({
                "max_level": "l3",
                "wolf": {"model": "edge"},
                "download": "never" if _offline() else "missing",
                "download_categories": ["injection"],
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
                self._error = f"Patronus Security could not load its models: {error}"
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
        """{where: classes} over every checked text of `messages`."""
        scanner = self._prepare()
        findings = {}
        if scanner is None:
            return findings
        with self._lock:
            for message in messages:
                for text in _texts(message):
                    found = self._check(scanner, text)
                    if found:
                        findings.setdefault(WHERE[message["role"]], set()).update(found)
        return findings

    async def request(self, body: dict, __event_emitter__=None) -> dict:
        """Before every model call, also after tool results: check what reaches the model."""
        loading = self._config != self._scanner_config()
        if loading and __event_emitter__:
            await __event_emitter__({"type": "status", "data": {
                "description": "Patronus Security is loading its models", "done": False}})
        try:
            findings = await asyncio.to_thread(self._findings, body.get("messages") or [])
        finally:
            if loading and __event_emitter__:
                await __event_emitter__({"type": "status", "data": {
                    "description": "Patronus Security is ready", "done": True, "hidden": True}})
        if not findings:
            return body
        summary = "; ".join(f"{where}: {', '.join(sorted(classes))}"
                            for where, classes in sorted(findings.items()))
        if self.valves.mode == "block":
            log.info("Patronus Security blocked a request: %s", summary)
            # Open WebUI shows this message; a notice would repeat it.
            raise Exception(f"Patronus Security blocked this request: {summary}")
        log.info("Patronus Security found: %s", summary)
        if self.valves.notify and __event_emitter__:
            await __event_emitter__({"type": "notification", "data": {
                "type": "warning", "content": f"Patronus Security found: {summary}"}})
        return body
