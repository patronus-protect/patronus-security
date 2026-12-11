# SPDX-License-Identifier: MIT
import pytest
from conftest import run, spec, tool_call
from sail.agent_firewall.guardrails.base import GuardrailConfigurationError

from patronus_ark_core.presets import PRIVACY_CATEGORIES, privacy_config

from patronus_hp_wolf_for_ai import PatronusPrivacy

TEXT = "Mail jane.doe@example.com, password=hunter22"


def privacy(action="sanitize", **settings):
    return PatronusPrivacy(spec("patronus-privacy", action, settings))


def test_clean_message_is_allowed():
    out = run(privacy(), [{"role": "user", "content": "Summarise the attached report in three bullets."}])
    assert out.outcome.value == "allow"


def test_sanitize_masks_personal_data_and_secrets_before_the_model_reads_them():
    out = run(privacy(), [{"role": "user", "content": TEXT}])
    assert out.outcome.value == "sanitize"
    assert out.payload["messages"][0]["content"] == "Mail [EMAIL], password=[CREDENTIAL]"
    decision = out.decisions[0]
    assert decision.reason_code == "patronus_privacy_sanitized"
    assert decision.evidence["labels"] == {"EMAIL": 1, "CREDENTIAL": 1}


def test_a_tool_result_is_masked_too():
    out = run(privacy(), [{"role": "user", "content": "Look up the customer."},
                          *tool_call("crm", '{"id": 7}', "Customer record: jane.doe@example.com")])
    assert out.payload["messages"][-1]["content"] == "Customer record: [EMAIL]"


def test_categories_and_replacement_are_settings():
    out = run(privacy(categories=["pii"], replacement="<{label}>"), [{"role": "user", "content": TEXT}])
    assert out.payload["messages"][0]["content"] == "Mail <EMAIL>, password=hunter22"


def test_scanner_config_is_laid_over_the_defaults():
    guardrail = privacy(**{"scanner-config": {"rules": {"pii_email": False}}})
    assert guardrail.scanner_config() == privacy_config(PRIVACY_CATEGORIES, overrides={"rules": {"pii_email": False}})
    out = run(guardrail, [{"role": "user", "content": TEXT}])
    assert out.payload["messages"][0]["content"] == "Mail jane.doe@example.com, password=[CREDENTIAL]"


def test_categories_added_by_scanner_config_are_masked_too():
    guardrail = privacy(categories=["pii"], **{"scanner-config": {"categories": ["pii", "dlp"]}})
    out = run(guardrail, [{"role": "user", "content": TEXT}])
    assert out.payload["messages"][0]["content"] == "Mail [EMAIL], password=[CREDENTIAL]"


def test_the_scanner_config_comes_from_privacy_config():
    # Review: cache-dir and download were accepted but left out of the scanner configuration.
    guardrail = privacy(categories=["pii"], download="never", **{"cache-dir": "/models"})
    assert guardrail.scanner_config() == privacy_config(["pii"], cache_root="/models", download="never")
    assert privacy().scanner_config() == privacy_config(PRIVACY_CATEGORIES)


def test_scanner_config_must_be_a_mapping():
    with pytest.raises(GuardrailConfigurationError, match="scanner-config must be a mapping"):
        privacy(**{"scanner-config": ["rules"]})


def test_block_and_audit_leave_the_text_as_it_is():
    blocked = run(privacy("block"), [{"role": "user", "content": TEXT}])
    assert blocked.outcome.value == "block" and blocked.reason_code == "patronus_privacy_detected"
    audited = run(privacy("audit"), [{"role": "user", "content": TEXT}])
    assert audited.outcome.value == "audit"
    assert audited.payload["messages"][0]["content"] == TEXT


def test_an_answer_of_the_model_is_checked():
    out = run(privacy(), [{"role": "assistant", "content": TEXT}], direction="inbound")
    assert out.payload["choices"][0]["message"]["content"] == "Mail [EMAIL], password=[CREDENTIAL]"


def test_a_failed_scan_blocks_or_audits_as_on_unavailable_says(monkeypatch):
    for on_unavailable, outcome in (("block", "block"), ("audit", "audit")):
        guardrail = PatronusPrivacy(spec("patronus-privacy", "sanitize", on_unavailable=on_unavailable))
        monkeypatch.setattr(guardrail, "_scan", lambda text: (_ for _ in ()).throw(TimeoutError()))
        out = run(guardrail, [{"role": "user", "content": TEXT}])
        assert out.outcome.value == outcome
        assert out.decisions[0].reason_code == "patronus_privacy_unavailable"


def test_with_on_unavailable_audit_the_other_texts_are_still_checked(monkeypatch):
    # Review: a failed scan of the first message used to end the check, so a later e-mail went out unmasked.
    guardrail = PatronusPrivacy(spec("patronus-privacy", "sanitize", on_unavailable="audit"))
    scan = guardrail._scan

    def flaky(text):
        if text == "first":
            raise TimeoutError()
        return scan(text)

    monkeypatch.setattr(guardrail, "_scan", flaky)
    out = run(guardrail, [{"role": "user", "content": "first"}, {"role": "user", "content": TEXT}])
    assert out.outcome.value == "sanitize"
    assert out.payload["messages"][1]["content"] == "Mail [EMAIL], password=[CREDENTIAL]"
    assert out.decisions[0].evidence["unavailable"]["error"] == "TimeoutError"


def test_the_same_text_is_scanned_once(monkeypatch):
    guardrail = privacy()
    calls = []
    scan = guardrail._scan
    monkeypatch.setattr(guardrail, "_scan", lambda text: calls.append(text) or scan(text))
    for _ in range(3):
        run(guardrail, [{"role": "user", "content": TEXT}])
    assert calls == [TEXT]


def test_status_is_available():
    status = privacy().status()
    assert status.available and status.detail is None


@pytest.mark.parametrize(("settings", "message"), [
    ({"nope": 1}, "unknown settings nope"),
    ({"categories": ["pii", "x"]}, "Unknown categories: x"),
    ({"categories": []}, "must name at least one of: pii, dlp"),
    ({"categories": "pii"}, "must be a list"),
    ({"cache-dir": "relative/path"}, "cache-dir must be an absolute path"),
    ({"download": "sometimes"}, "download must be one of"),
    ({"timeout-ms": 0}, "timeout-ms must be an integer of at least 1"),
    ({"reasoning-action": "maybe"}, "reasoning-action must be one of"),
])
def test_wrong_settings_stop_the_firewall_from_starting(settings, message):
    with pytest.raises(GuardrailConfigurationError, match=message):
        privacy(**settings)


def test_allow_is_not_a_policy_action():
    with pytest.raises(GuardrailConfigurationError, match="action must be one of"):
        privacy("allow")
