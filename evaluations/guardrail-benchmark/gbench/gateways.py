"""AI gateways the speed run can put in front of the guardrail: one adapter folder and one entry here.

    deploy/gateways/<key>/compose.yml   two services, the gateway without and with the guardrail hook
    deploy/gateways/<key>/...           its configuration, the guardrail hook and the script that renders them

`gbench speed --gateway <key>` and `gbench report --gateway <key>` read everything gateway-specific from this
registry; the suite, the load generator and the report know no gateway by name. Adding a gateway means a new
folder and a new entry, no change to them.

A gateway takes OpenAI chat completions (the load generator's `openai` request format), calls the guardrail at
`GUARDRAIL_URL` (the compose environment the suite sets) with the caller's key and answers a blocked request
with `block_status`.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
PORT = 3000   # every adapter's gateway listens on this port inside the compose network


@dataclass(frozen=True)
class Gateway:
    key: str                 # the folder under deploy/gateways and the value of --gateway
    display: str             # the only name reports and the README print
    baseline: str            # compose service: the gateway without the guardrail (path B)
    guarded: str             # compose service: the gateway with the guardrail hook (path C)
    block_status: int        # HTTP status of a blocked request
    rejected_config: str     # regular expression over the gateway's log that matches when it dropped part of its configuration
    request_format: str = "openai"   # the load generator's request shape for this gateway (`loadgen.TARGETS`)

    @property
    def compose_file(self) -> Path:
        return DEPLOY / "gateways" / self.key / "compose.yml"

    @property
    def services(self) -> list[str]:
        return [self.baseline, self.guarded]

    @property
    def urls(self) -> dict[str, str]:
        """The gateway's paths by name: B (alone) and C (with the guardrail)."""
        return {"B": f"http://{self.baseline}:{PORT}", "C": f"http://{self.guarded}:{PORT}"}


REGISTRY: dict[str, Gateway] = {g.key: g for g in (
    Gateway("aisix", "AISIX", baseline="aisix-baseline", guarded="aisix", block_status=422,
            rejected_config=r"rejected=[1-9]|schema validation failed"),
)}


def get(key: str) -> Gateway:
    try:
        return REGISTRY[key]
    except KeyError:
        raise SystemExit(f"unknown gateway {key!r}; known: {', '.join(sorted(REGISTRY))}") from None
