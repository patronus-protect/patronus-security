"""
title: Patronus Privacy & DLP
author: Patronus
author_url: https://github.com/patronus-protect/patronus-security
funding_url: https://github.com/patronus-protect/patronus-security
version: 0.1.0
license: MIT
description: Finds personal data and secrets on your own server and masks them before any model sees them. Local CPU, no external API.
requirements: patronus-ark-core>=0.1.21
"""
# SPDX-License-Identifier: MIT
import asyncio
import logging
import os
import re
import threading
import time
import urllib.request
from collections import OrderedDict
from typing import Literal

from pydantic import BaseModel, Field

from patronus_ark_core import Scanner, redact

# Texts seen recently and their masked form. A tool loop sends the same history again before
# every model call; the cache scans each text once.
CACHE_SIZE = 2048

log = logging.getLogger(__name__)


# --- Update notice: the same block in every Patronus filter. ---
SOURCE = "https://github.com/patronus-protect/patronus-security/blob/main/integrations/open-webui/"
RAW = "https://raw.githubusercontent.com/patronus-protect/patronus-security/main/integrations/open-webui/"
UPDATE_EVERY = 24 * 3600


def _offline():
    return os.environ.get("OFFLINE_MODE", "").lower() in ("1", "true", "yes")


def _version(text):
    match = re.search(r"^version:\s*(\d+(?:\.\d+)*)\s*$", text or "", re.M)
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


VERSION = _version(__doc__)


class _Updates:
    """Tells an admin once when a newer version of this filter is published. Reads only the
    filter's own file on GitHub, at most once a day; installs nothing."""

    def __init__(self, name, path):
        self.name, self.path = name, path
        self.latest = self.told = self.checked = None
        self.lock = threading.Lock()

    def due(self):
        return self.checked is None or time.monotonic() - self.checked >= UPDATE_EVERY

    def check(self):
        with self.lock:
            if not self.due():
                return
            self.checked = time.monotonic()
        try:
            with urllib.request.urlopen(RAW + self.path, timeout=10) as response:
                latest = _version(response.read(4096).decode("utf-8", "replace"))
        except Exception as error:
            log.info("%s could not check for a newer version: %s", self.name, error)
            return
        if latest and VERSION and latest > VERSION:
            self.latest = latest

    async def notify(self, enabled, user, emitter):
        if not enabled or _offline():
            return
        if self.due():
            threading.Thread(target=self.check, daemon=True).start()
        if not (self.latest and self.latest != self.told and emitter):
            return
        if (user or {}).get("role") != "admin":
            return
        self.told = self.latest
        new, old = (".".join(map(str, v)) for v in (self.latest, VERSION))
        folder = SOURCE + self.path.rsplit("/", 1)[0]
        await emitter({"type": "notification", "data": {"type": "info", "content": (
            f"{self.name} {new} is available (this server runs {old}). To update, paste the new "
            f"code into Admin Panel → Functions → {self.name}: {folder}#update")}})
# --- End of the update notice. ---


def _output_texts(node):
    """(holder, key) of every text in a structured `output`: answer and reasoning parts, tool
    call arguments and tool results."""
    if isinstance(node, list):
        for item in node:
            yield from _output_texts(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            if key in ("text", "arguments") and isinstance(value, str):
                yield node, key
            else:
                yield from _output_texts(value)


class Filter:
    class Valves(BaseModel):
        priority: int = Field(
            default=2,
            description="Order among filters, lowest first. Run after Patronus Security (0) and "
            "Patronus Moderation (1): they read the text as written on this server, Privacy then "
            "masks it before the model sees it.",
        )
        mode: Literal["redact", "block", "monitor"] = Field(
            default="redact",
            description="redact: mask findings; block: refuse the request; monitor: only report.",
        )
        pii: bool = Field(default=True, description="Personal data: e-mail, phone, IBAN, ids, ...")
        dlp: bool = Field(default=True, description="Secrets: passwords, API keys, tokens, ...")
        scan_output: bool = Field(
            default=True,
            description="Also mask the stored chat once the answer is complete. The streamed answer "
            "was already shown.",
        )
        replacement: str = Field(default="[{label}]", description="What a finding becomes.")
        notify: bool = Field(default=True, description="Show a notice when something was found.")
        update_check: bool = Field(default=True, description="Tell admins when a newer version "
                                   "of this filter is published; reads its file on GitHub at most "
                                   "once a day and installs nothing.")

    def __init__(self):
        self.valves = self.Valves()
        self._updates = _Updates("Patronus Privacy & DLP", "privacy/patronus_privacy.py")
        self._scanner = None
        self._categories = ()
        self._cache = OrderedDict()
        # Requests run in worker threads; the scanner queues them anyway, the cache needs it.
        self._lock = threading.Lock()

    def _categories_on(self):
        return tuple(name for name in ("pii", "dlp") if getattr(self.valves, name))

    def _check(self, text):
        """The masked text and the labels found in it; cached by text."""
        categories = self._categories_on()
        if categories != self._categories:
            self._scanner = Scanner({"categories": list(categories)}) if categories else None
            self._categories = categories
            self._cache.clear()
        key = (text, self.valves.replacement)
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        if self._scanner is None:
            found = (text, ())
        else:
            report = self._scanner.scan(text)
            labels = tuple(
                span["label"] for result in report["native"] for span in result["evidence_spans"]
            )
            masked = redact(text, report, categories=categories, replacement=self.valves.replacement)
            found = (masked, labels)
        self._cache[key] = found
        if len(self._cache) > CACHE_SIZE:
            self._cache.popitem(last=False)
        return found

    def _mask_messages(self, messages, mask):
        """Check every text part of `messages`, mask it in place if `mask`; return the labels."""
        with self._lock:
            return self._mask_locked(messages, mask)

    def _mask_locked(self, messages, mask):
        labels = []
        for message in messages:
            content = message.get("content")
            if isinstance(content, str):
                parts = [(message, "content")]
            elif isinstance(content, list):
                parts = [(part, "text") for part in content
                         if isinstance(part, dict) and part.get("type") == "text"]
            else:
                parts = []
            # A saved answer also keeps its text, tool calls and tool results in `output`; the
            # chat shows that before `content`.
            parts.extend(_output_texts(message.get("output")))
            for holder, key in parts:
                text = holder.get(key)
                if not isinstance(text, str) or not text:
                    continue
                masked, found = self._check(text)
                labels.extend(found)
                if found and mask:
                    holder[key] = masked
        return labels

    async def _notify(self, emitter, labels, where, action):
        if not labels:
            return
        kinds = ", ".join(sorted(set(labels)))
        log.info("Patronus Privacy %s %d finding(s) in %s: %s", action, len(labels), where, kinds)
        if not (self.valves.notify and emitter):
            return
        await emitter({"type": "notification", "data": {
            "type": "info" if action == "masked" else "warning",
            "content": f"Patronus Privacy {action} {len(labels)} finding(s) in {where}: {kinds}",
        }})

    async def request(self, body: dict, __user__=None, __event_emitter__=None) -> dict:
        """Before every model call, also after tool results: mask what reaches the model."""
        await self._updates.notify(self.valves.update_check, __user__, __event_emitter__)
        mode = self.valves.mode
        labels = await asyncio.to_thread(
            self._mask_messages, body.get("messages") or [], mode == "redact")
        if labels and mode == "block":
            # Log only: Open WebUI already shows the error below, a notice would repeat it.
            await self._notify(None, labels, "the request", "blocked")
            raise Exception(
                "Patronus Privacy blocked this request: it contains "
                + ", ".join(sorted(set(labels)))
            )
        await self._notify(__event_emitter__, labels, "the request",
                           "masked" if mode == "redact" else "found")
        return body

    async def outlet(self, body: dict, __event_emitter__=None) -> dict:
        """Once the answer is complete: mask the stored chat (history, exports, next context)."""
        if not self.valves.scan_output:
            return body
        # Blocking is over once an answer exists; block mode masks the stored chat like redact.
        mask = self.valves.mode != "monitor"
        labels = await asyncio.to_thread(self._mask_messages, body.get("messages") or [], mask)
        await self._notify(__event_emitter__, labels, "the chat", "masked" if mask else "found")
        return body
