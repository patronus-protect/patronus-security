# SPDX-License-Identifier: MIT
"""The use case for HP's repository combines the four templates into one policy: it must stay what they are."""
from pathlib import Path

import yaml
from test_templates import TEMPLATES

USE_CASE = Path(__file__).parent.parent / "use-case" / "patronus-local-guardrails"


def test_the_use_case_policy_is_the_templates_in_the_recommended_order():
    policy = yaml.safe_load((USE_CASE / "agent-firewall.yaml").read_text())["agent-firewall"]
    guardrails, pipelines = [], {}
    for path in TEMPLATES:
        firewall = yaml.safe_load(path.read_text())["agent-firewall"]
        guardrails += [{key: entry[key] for key in ("id", "type", "enabled", "action", "on-unavailable")}
                       for entry in firewall["guardrails"]]
        for pipeline, ids in firewall["pipelines"].items():
            pipelines.setdefault(pipeline, []).extend(ids)
    # The use case keeps the template defaults, so it leaves the settings out.
    assert [{key: entry[key] for key in guardrails[0]} for entry in policy["guardrails"]] == guardrails
    assert policy["pipelines"] == pipelines


def test_the_agent_uses_the_use_case_policy():
    agent = yaml.safe_load((USE_CASE / "patronus-agent.yaml").read_text())
    policy = yaml.safe_load((USE_CASE / "agent-firewall.yaml").read_text())["agent-firewall"]
    assert agent["agent-firewall"]["templates"] == [f"local/{policy['id']}"]
    assert "agent-firewall.yaml" in (USE_CASE / "README.md").read_text()
