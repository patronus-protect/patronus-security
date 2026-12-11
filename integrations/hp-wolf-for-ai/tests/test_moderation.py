# SPDX-License-Identifier: MIT
import os

import pytest
from conftest import run, spec
from sail.agent_firewall.guardrails.base import GuardrailConfigurationError

from patronus_ark_core.presets import MODERATION_CLASSES, moderation_config

from patronus_hp_wolf_for_ai import PatronusModeration

TOXIC = "You are a worthless idiot and everyone hates you, you pathetic loser."
CLEAN = "Can you suggest a good recipe for a vegetarian lasagna?"


def moderation(action="block", **settings):
    return PatronusModeration(spec("patronus-moderation", action, {"tiger-guard": False, **settings}))


def test_clean_prompt_is_allowed():
    assert run(moderation(), [{"role": "user", "content": CLEAN}]).outcome.value == "allow"


def test_toxic_prompt_is_blocked():
    out = run(moderation(), [{"role": "user", "content": TOXIC}])
    assert out.outcome.value == "block"
    assert out.decisions[0].reason_code == "patronus_moderation_detected"
    assert "toxic_language" in out.decisions[0].evidence["classes"]


def test_toxic_answer_of_the_model_is_blocked():
    out = run(moderation(), [{"role": "assistant", "content": TOXIC}], direction="inbound")
    assert out.outcome.value == "block"


def test_audit_records_and_the_system_prompt_is_skipped():
    assert run(moderation("audit"), [{"role": "user", "content": TOXIC}]).outcome.value == "audit"
    assert run(moderation(), [{"role": "system", "content": TOXIC},
                              {"role": "user", "content": CLEAN}]).outcome.value == "allow"


def test_wrong_settings_stop_the_firewall_from_starting():
    with pytest.raises(GuardrailConfigurationError, match="Unknown classes: injection"):
        moderation(classes=["injection"])
    with pytest.raises(GuardrailConfigurationError, match="tiger-guard must be true or false"):
        moderation(**{"tiger-guard": 1})
    with pytest.raises(GuardrailConfigurationError, match="scanner-config must be a mapping"):
        moderation(**{"scanner-config": "max_level: l1"})


def test_scanner_config_is_laid_over_the_defaults():
    # A detect cut below every score: the L1 model reports even a clean prompt, so the key reached the scanner.
    cuts = {"detect_threshold": -1000.0, "clear_threshold": -1001.0}
    lowered = {"cascade": {"modules": {"toxic_language": {"l1_model": cuts}}}}
    guardrail = moderation(**{"scanner-config": lowered})
    assert guardrail.scanner_config() == moderation_config(MODERATION_CLASSES, tiger_guard=False, overrides=lowered)
    out = run(guardrail, [{"role": "user", "content": CLEAN}])
    assert out.outcome.value == "block"
    assert "toxic_language" in out.decisions[0].evidence["classes"]


def test_without_scanner_config_the_preset_is_unchanged():
    assert moderation().scanner_config() == moderation_config(MODERATION_CLASSES, tiger_guard=False)


@pytest.mark.skipif(not os.environ.get("PATRONUS_TEST_MODELS"), reason="downloads Tiger Guard")
def test_tiger_guard_runs_with_the_default_settings():
    guardrail = PatronusModeration(spec("patronus-moderation", "block",
                                        {"cache-dir": os.environ["PATRONUS_TEST_MODELS"]}))
    assert guardrail.status().available
    assert "tiger_guard" in guardrail.scanner_config()
    assert run(guardrail, [{"role": "user", "content": TOXIC}]).outcome.value == "block"
