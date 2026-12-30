"""
title: Patronus Moderation
author: Patronus
author_url: https://github.com/patronus-protect/patronus-security
funding_url: https://github.com/patronus-protect/patronus-security
version: 0.1.3
license: MIT
description: Stops toxic language and harmful content in user messages and removes it from the model's saved answers. Local CPU, no external API.
requirements: patronus-ark-core>=0.2.2
"""
# SPDX-License-Identifier: MIT
import asyncio
import json
import logging
import os
import re
import threading
import time
import urllib.request
from collections import OrderedDict
from typing import Literal

from pydantic import BaseModel, Field

from patronus_ark_core import ScanControl, Scanner
from patronus_ark_core.presets import MODERATION_CLASSES as CLASSES
from patronus_ark_core.presets import detected, merge_config, moderation_config

# Texts seen recently and the classes found in them. Every request sends the whole history again;
# the cache scans each text once.
CACHE_SIZE = 2048
# What a removed answer becomes in the saved chat.
REMOVED = "Patronus Moderation removed this answer: {classes}"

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

# --- Scanner settings: the same block in every Patronus filter. ---
CONFIG_HELP = (
    "Patronus Ark Core configuration keys as a JSON object, laid over this filter's defaults: an "
    "object merges into the default one, null removes a key, any other value replaces it. Empty: "
    "none. The keys: docs/reference/configuration.md in the Patronus repository."
)
TIMEOUT_HELP = ("Longest time to check one text, in milliseconds; past it the request stops "
                "with an error. 0: no limit.")


def _overrides(name, text):
    """The `scanner_config` valve as a dict, None when it is empty; a `RuntimeError` with the
    reason when it is not a JSON object."""
    if not text.strip():
        return None
    try:
        value = json.loads(text)
    except json.JSONDecodeError as error:
        message = f"{name}: the scanner_config valve is not valid JSON: {error}"
    else:
        if isinstance(value, dict):
            return value
        message = f'{name}: the scanner_config valve must be a JSON object, such as {{"max_level": "l1"}}'
    log.error(message)
    raise RuntimeError(message)


def _scan(name, scanner, text, timeout_ms):
    """The scan report of `text`, within `timeout_ms` (0: no limit)."""
    try:
        return scanner.scan(text, control=ScanControl(timeout_ms) if timeout_ms else None)
    except TimeoutError:
        message = f"{name} did not finish checking a text within timeout_ms ({timeout_ms} ms)"
        log.error(message)
        raise RuntimeError(message) from None
# --- End of the scanner settings. ---


def _model_dir():
    """`patronus-models` in Open WebUI's data folder, which survives updates (its Docker image
    does not set `DATA_DIR` in the environment)."""
    try:
        from open_webui.env import DATA_DIR
    except ImportError:
        DATA_DIR = os.environ.get("DATA_DIR", ".")
    return os.path.join(str(DATA_DIR), "patronus-models")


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
            default=1,
            description="Order among filters, lowest first. Run after Patronus Security (0) and "
            "before Patronus Privacy (2), on the text as written.",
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
        threads: int = Field(default=1, ge=1, description="ONNX threads per model run. More "
                             "threads answer faster and use more cores.")
        parallel_windows: bool = Field(default=False, description="Tiger Guard reads the parts of a "
                                       "long text side by side: faster, on more cores.")
        model_dir: str = Field(default="", description="Where the models are stored; empty: "
                               "patronus-models in Open WebUI's data folder.")
        notify: bool = Field(default=True, description="Show a notice when something was found.")
        scanner_config: str = Field(default="", description=CONFIG_HELP)
        timeout_ms: int = Field(default=0, ge=0, description=TIMEOUT_HELP)
        update_check: bool = Field(default=True, description="Tell admins when a newer version "
                                   "of this filter is published; reads its file on GitHub at most "
                                   "once a day and installs nothing.")

    def __init__(self):
        self.valves = self.Valves()
        self._updates = _Updates("Patronus Moderation", "moderation/patronus_moderation.py")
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
        valves = self.valves
        config = moderation_config(
            [c for c in CLASSES if getattr(valves, c)], tiger_guard=valves.tiger_guard,
            cache_root=valves.model_dir or _model_dir(), download="never" if _offline() else "missing",
        )
        if valves.threads > 1:
            config["onnx_runtime"] = {"intra_threads": valves.threads}
        if valves.parallel_windows and "tiger_guard" in config:
            config["tiger_guard"]["execution"] = {"parallel_windows": True}
        return merge_config(config, _overrides("Patronus Moderation", valves.scanner_config))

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
                # Core raises `ValueError` for a configuration it rejects.
                what = "use its scanner_config" if isinstance(error, ValueError) else "load its models"
                self._error = f"Patronus Moderation could not {what}: {error}"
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
        report = _scan("Patronus Moderation", scanner, text, self.valves.timeout_ms)
        found = tuple(detected(report))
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

    async def request(self, body: dict, __user__=None, __event_emitter__=None) -> dict:
        """Before every model call: check the user's messages."""
        await self._updates.notify(self.valves.update_check, __user__, __event_emitter__)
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
