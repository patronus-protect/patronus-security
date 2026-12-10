# SPDX-License-Identifier: MIT
"""What every Patronus guardrail shares: its settings, one scanner per configuration and process, the scan cache,
the time limit per text, and the answer when a check cannot run."""
from collections.abc import Collection, Iterator, Mapping
from pathlib import Path
from typing import Any, ClassVar

from patronus_ark_core import ScanControl, ScanReport
from patronus_ark_core.presets import Download, check_classes, shared_scanner
from sail.agent_firewall.config import ContextAction, GuardrailSpec
from sail.agent_firewall.guardrails.base import Guardrail, GuardrailConfigurationError, GuardrailStatus
from sail.agent_firewall.guardrails.candidates import ContentCandidate, extract_result_content_candidates
from sail.agent_firewall.models import ContentKind, ContextDirective, Decision, Outcome, Result
from sail.agent_firewall.text_cache import TextScanCache

#: Actions a setting for one kind of text can take.
CONTEXT_ACTIONS: tuple[ContextAction, ...] = (Outcome.ALLOW, Outcome.AUDIT, Outcome.BLOCK, ContextDirective.SKIP)
_COMMON_SETTINGS = frozenset({"cache-dir", "download", "timeout-ms", "scan-cache-max-entries",
                              "scan-cache-ttl-seconds"})


class Settings:
    """Reads and checks `spec.settings`. A wrong value raises `GuardrailConfigurationError`, so the firewall does
    not start and names the setting."""

    def __init__(self, spec: GuardrailSpec, keys: Collection[str]) -> None:
        self.spec = spec
        if unknown := sorted(set(spec.settings) - set(keys)):
            raise GuardrailConfigurationError(f"{spec.id}: unknown settings {', '.join(unknown)}")

    def error(self, key: str, text: str) -> GuardrailConfigurationError:
        return GuardrailConfigurationError(f"{self.spec.id}.settings.{key} {text}")

    def choice[T: str](self, key: str, default: T, choices: Collection[T]) -> T:
        value = self.spec.settings.get(key, default)
        for choice in choices:
            if value == choice:
                return choice
        raise self.error(key, f"must be one of {', '.join(sorted(choices))}")

    def count(self, key: str, default: int, *, minimum: int = 1) -> int:
        value = self.spec.settings.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise self.error(key, f"must be an integer of at least {minimum}")
        return value

    def flag(self, key: str, default: bool) -> bool:
        value = self.spec.settings.get(key, default)
        if not isinstance(value, bool):
            raise self.error(key, "must be true or false")
        return value

    def text(self, key: str, default: str) -> str:
        value = self.spec.settings.get(key, default)
        if not isinstance(value, str) or not value:
            raise self.error(key, "must be a non-empty string")
        return value

    def path(self, key: str) -> str | None:
        value = self.spec.settings.get(key)
        if value is not None and not (isinstance(value, str) and Path(value).is_absolute()):
            raise self.error(key, "must be an absolute path")
        return value

    def names(self, key: str, default: Collection[str], valid: Collection[str]) -> list[str]:
        value = self.spec.settings.get(key, list(default))
        if isinstance(value, str) or not isinstance(value, (list, tuple)):
            raise self.error(key, f"must be a list of: {', '.join(valid)}")
        try:
            return check_classes(value, tuple(valid), name=key)
        except ValueError as error:
            raise self.error(key, str(error)) from None


class PatronusGuardrail(Guardrail):
    """Base of the Patronus guardrails. A subclass names its reason codes (`name`), the policy actions it supports,
    its own settings, the setting that controls each kind of text, and the scanner configuration."""

    name: ClassVar[str]
    actions: ClassVar[tuple[Outcome, ...]]
    own_settings: ClassVar[frozenset[str]] = frozenset()
    #: Kinds of text with their own setting and its default; other kinds get the policy's `action`.
    context_settings: ClassVar[Mapping[ContentKind, tuple[str, ContextAction]]] = {}
    #: Values the settings in `context_settings` accept.
    context_choices: ClassVar[tuple[ContextAction, ...]] = CONTEXT_ACTIONS
    #: Kinds of text never checked.
    skipped_kinds: ClassVar[frozenset[ContentKind]] = frozenset({ContentKind.MEDIA_REFERENCE})

    def __init__(self, spec: GuardrailSpec) -> None:
        super().__init__(spec)
        if spec.action not in self.actions:
            raise GuardrailConfigurationError(
                f"{spec.id}: action must be one of {', '.join(sorted(self.actions))}")
        keys = _COMMON_SETTINGS | self.own_settings | {key for key, _ in self.context_settings.values()}
        settings = Settings(spec, keys)
        self.cache_root = settings.path("cache-dir")
        self.download: Download = settings.choice("download", "missing", ("missing", "never"))
        self.timeout_ms = settings.count("timeout-ms", 5000)
        self._context_actions = {
            kind: settings.choice(key, default, self.context_choices) for kind, (key, default) in
            self.context_settings.items()
        }
        self.configure(settings)
        # Reports of texts seen recently, in memory only. A failed scan raises and is not cached.
        self._cache = TextScanCache(
            lambda text: self._scan(text),
            max_entries=settings.count("scan-cache-max-entries", 4096, minimum=0),
            ttl_seconds=settings.count("scan-cache-ttl-seconds", 3600),
        )
        self._error: str | None = None
        try:
            self._scanner = shared_scanner(self.scanner_config())
        except Exception as error:  # reported by status(); the firewall then does not start
            self._error = f"{type(error).__name__}: {error}"

    def configure(self, settings: Settings) -> None:
        """Read the subclass's own settings."""

    def scanner_config(self) -> dict[str, Any]:
        raise NotImplementedError

    def status(self) -> GuardrailStatus:
        return GuardrailStatus(self.spec.id, self.spec.type, self._error is None,
                               None if self._error is None else self.code("unavailable"), self.spec.on_unavailable,
                               self._error)

    def code(self, suffix: str) -> str:
        """A reason code of this guardrail, such as `patronus_privacy_detected`."""
        return f"{self.name}_{suffix}"

    def candidates(self, result: Result) -> Iterator[tuple[ContentCandidate, ContextAction]]:
        """Each text of `result` to check, with the action for its kind."""
        for candidate in extract_result_content_candidates(result):
            if candidate.kind in self.skipped_kinds or not candidate.text.strip():
                continue
            action = self._context_actions.get(candidate.kind, self.spec.action)  # type: ignore[arg-type]
            if action not in (ContextDirective.SKIP, Outcome.ALLOW):
                yield candidate, action

    def report(self, text: str) -> ScanReport:
        """The scan report of `text`, from the cache when the same text was scanned recently."""
        if self._error is not None:
            raise RuntimeError(self._error)
        return self._cache.scan(text)

    def _scan(self, text: str) -> ScanReport:
        return self._scanner.scan(text, control=ScanControl(self.timeout_ms))

    def unavailable(self, candidate: ContentCandidate, error: Exception) -> Decision:
        """The answer when a text could not be checked: an unchecked text cannot count as clean."""
        outcome = Outcome.BLOCK if self.spec.on_unavailable == "block" else Outcome.AUDIT
        return Decision(outcome, self.code("unavailable"),
                        {"payload_path": candidate.path, "error": type(error).__name__})
