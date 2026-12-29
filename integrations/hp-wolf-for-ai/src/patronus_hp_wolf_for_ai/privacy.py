# SPDX-License-Identifier: MIT
"""`patronus-privacy`: personal data and secrets, found with the rules of Patronus Ark Core and masked, blocked or
recorded."""
from collections import Counter
from typing import Any, ClassVar

from patronus_ark_core import ScanReport, redact
from patronus_ark_core.presets import PRIVACY_CATEGORIES, privacy_config
from sail.agent_firewall.guardrails.projection import project_text
from sail.agent_firewall.models import ContentKind, Decision, Outcome, Result

from ._guardrail import CONTEXT_ACTIONS, Settings, TextGuardrail


class PatronusPrivacy(TextGuardrail):
    """Finds personal data (`pii`: names of people with a context, e-mail addresses, phone numbers, IBANs, card
    numbers, ...) and secrets (`dlp`: API keys, tokens, private keys, ...) in every text of a message, and with
    `dynamic-labels` what they name, with the model mGLiNERx.

    `action: sanitize` replaces each finding with `[LABEL]` before the message goes on; `block` stops the message;
    `audit` only records it. Reasoning the provider returns follows `reasoning-action` (default `audit`), because a
    provider may sign it. A text the firewall may not change is blocked instead of masked."""

    name = "patronus_privacy"
    actions = (Outcome.SANITIZE, Outcome.BLOCK, Outcome.AUDIT)
    own_settings = frozenset({"categories", "replacement", "dynamic-labels", "dynamic-experts", "dynamic-threshold",
                              "dynamic-label-thresholds"})
    context_settings = {ContentKind.PROVIDER_REASONING: ("reasoning-action", Outcome.AUDIT)}
    context_choices = (*CONTEXT_ACTIONS, Outcome.SANITIZE)

    def configure(self, settings: Settings) -> None:
        super().configure(settings)
        self.categories = settings.names("categories", PRIVACY_CATEGORIES, PRIVACY_CATEGORIES)
        self.replacement = settings.text("replacement", "[{label}]")
        # What else to mask, found by mGLiNERx. `privacy_config` and Core check the values.
        dynamic = {
            "labels": settings.optional_strings("dynamic-labels"),
            "experts": settings.optional_strings("dynamic-experts"),
            "threshold": settings.spec.settings.get("dynamic-threshold"),
            "label_thresholds": settings.spec.settings.get("dynamic-label-thresholds"),
        }
        # Only what is set: Ark Core 0.2.2 does not know these settings.
        self.dynamic = {name: value for name, value in dynamic.items() if value is not None}

    def scanner_config(self) -> dict[str, Any]:
        return privacy_config(self.categories, **self.dynamic, cache_root=self.cache_root, download=self.download,
                              overrides=self.overrides)

    def evaluate(self, result: Result) -> Decision:
        """Apply the action to every text with findings; a block discards earlier masking."""
        found: Counter[str] = Counter()
        payload, changed = result.payload, False
        failed: Decision | None = None
        for candidate, action in self.candidates(result):
            try:
                report = _crossing(self.report(candidate.text), candidate.boundaries)
            except Exception as error:
                failed = failed or self.unavailable(candidate.path, error)
                if failed.outcome == Outcome.BLOCK:
                    return failed
                continue
            labels = [span["label"] for native in report["native"] for span in native["evidence_spans"]]
            if not labels:
                continue
            found.update(labels)
            if action == Outcome.BLOCK:
                return Decision(Outcome.BLOCK, self.code("detected"), {"labels": dict(found)})
            if action == Outcome.SANITIZE:
                if not candidate.mutable:
                    # Provider artifacts such as signed reasoning cannot be changed safely.
                    return Decision(Outcome.BLOCK, self.code("not_mutable"), {"payload_path": candidate.path})
                # Personal data, secrets and mGLiNERx's findings, also when `scanner-config` added their category.
                masked = redact(candidate.text, report, replacement=self.replacement)
                payload, changed = project_text(payload, candidate.path, masked), True
        if not found:
            return failed or Decision(Outcome.ALLOW, self.code("not_detected"))
        evidence = {"labels": dict(found), **({"unavailable": dict(failed.evidence)} if failed else {})}
        if changed:
            return Decision(Outcome.SANITIZE, self.code("sanitized"), evidence, payload)
        return Decision(Outcome.AUDIT, self.code("detected"), evidence)


def _crossing(report: ScanReport, boundaries: tuple[int, ...]) -> ScanReport:
    """For a text joined from several parts (`boundaries` are the joins), only the findings that cross a join: each
    part was checked on its own already."""
    if not boundaries:
        return report
    native = [{**result, "evidence_spans": [
        span for span in result["evidence_spans"]
        if any(span["start_char"] < edge < span["end_char"] for edge in boundaries)
    ]} for result in report["native"]]
    return {**report, "native": native}  # type: ignore[typeddict-item]
