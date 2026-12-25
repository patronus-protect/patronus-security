"""
title: Patronus Security
author: Patronus
author_url: https://github.com/patronus-protect/patronus-security
funding_url: https://github.com/patronus-protect/patronus-security
version: 0.1.3
license: MIT
description: Stops prompt injection, jailbreaks, prompt extraction and tool poisoning (data exfiltration optional) in user messages, files and tool results before the model acts on them. Local CPU, no external API.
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
from patronus_ark_core.presets import SECURITY_CLASSES as CLASSES
from patronus_ark_core.presets import detected, merge_config, security_config

# Texts seen recently and the classes found in them. A tool loop sends the same history again
# before every model call; the cache scans each text once.
CACHE_SIZE = 2048
# The values of the `cuts` valve and their names in the Core preset.
L1_CUTS = {"fast": "fast", "wolf": "default", "wolf_hard": "hard"}
# Retrieved sources inside a system prompt. The rest of a system prompt is the admin's own
# instructions, which read like the attacks this filter looks for.
CONTEXT = re.compile(r"<context>(.*?)</context>", re.S)
# Where a text came from, for the notice and the block message.
WHERE = {"user": "your message", "tool": "a tool result", "system": "the retrieved sources"}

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


def _wolf_decides(overrides):
    """Whether Wolf still runs with `overrides` laid over the defaults: Core refuses `cuts`
    without Wolf."""
    config = merge_config({"max_level": "l3", "wolf": {}}, overrides)
    return config.get("max_level", "l3") == "l3" and "wolf" in config and config.get("l3") is not False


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
            default=0,
            description="Order among filters, lowest first. Run before Patronus Privacy (2): "
            "masked placeholders read like a request for secrets.",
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
        cuts: Literal["fast", "wolf", "wolf_hard"] = Field(
            default="fast",
            description="How many texts the built-in injection model hands to Wolf Defender Edge. "
            "fast: the fewest, so it is quick but misses most attacks; wolf: all unclear ones; "
            "wolf_hard: fewer than wolf, at more false alarms. Used only with the wolf valve.",
        )
        threads: int = Field(default=1, ge=1, description="ONNX threads per model run. More "
                             "threads answer faster and use more cores.")
        parallel_windows: bool = Field(default=False, description="Wolf Defender Edge reads the parts of a "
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
        self._updates = _Updates("Patronus Security", "security/patronus_security.py")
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
        overrides = _overrides("Patronus Security", valves.scanner_config)
        in_front = valves.wolf and valves.injection
        config = security_config(
            [c for c in CLASSES if getattr(valves, c)], wolf=valves.wolf,
            l1_cuts=L1_CUTS[valves.cuts] if in_front and _wolf_decides(overrides) else "default",
            cache_root=valves.model_dir or _model_dir(), download="never" if _offline() else "missing",
        )
        if valves.threads > 1:
            config["onnx_runtime"] = {"intra_threads": valves.threads}
        if in_front and valves.parallel_windows:
            config["wolf"]["execution"] = {"parallel_windows": True}
        return merge_config(config, overrides)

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
                self._error = f"Patronus Security could not {what}: {error}"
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
        report = _scan("Patronus Security", scanner, text, self.valves.timeout_ms)
        found = tuple(detected(report))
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

    async def request(self, body: dict, __user__=None, __event_emitter__=None) -> dict:
        """Before every model call, also after tool results: check what reaches the model."""
        await self._updates.notify(self.valves.update_check, __user__, __event_emitter__)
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
