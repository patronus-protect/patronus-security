# SPDX-License-Identifier: MIT
"""`patronus-shell`: shell commands in tool calls, checked by Cat before they run."""
from typing import Any

from patronus_ark_core.presets import shell_config
from sail.agent_firewall.models import Decision, Outcome, Result, ToolInvocation

from ._guardrail import PatronusGuardrail, Settings


class PatronusShell(PatronusGuardrail):
    """Checks the shell commands in an agent's tool calls with Cat, the shell policy engine of Patronus Ark Core:
    deleting outside the project, piping a download into a shell, reading credentials, and more.

    A tool call counts as a shell command when one of its `arguments` (by default `command`, `cmd` or `script`) is a
    string; `tools` limits the check to tools of these names. Cat answers allow, ask or block; ask follows `on-ask`.
    In `model-inbound` it checks the tool calls of the model's answer before the agent runs them, in
    `tool-outbound` the calls that leave the micro-VM for a tool server."""

    name = "patronus_shell"
    actions = (Outcome.BLOCK, Outcome.AUDIT)
    own_settings = frozenset({"arguments", "tools", "on-ask", "cwd", "home", "repo-root"})

    def configure(self, settings: Settings) -> None:
        self.arguments = settings.strings("arguments", ("command", "cmd", "script"))
        self.tools = None if self.spec.settings.get("tools") is None else settings.strings("tools", ())
        self.on_ask = settings.choice("on-ask", "block", ("block", "allow"))
        self.context = {key.replace("-", "_"): settings.optional_text(key) for key in ("cwd", "home", "repo-root")}

    def scanner_config(self) -> dict[str, Any]:
        return shell_config(cache_root=self.cache_root, download=self.download, overrides=self.overrides)

    def evaluate(self, result: Result) -> Decision:
        audit: Decision | None = None
        failed: Decision | None = None
        for call in _invocations(result):
            command = self._command(call)
            if command is None:
                continue
            try:
                verdict = self.scanner.shell_verdict(command, **self.context)
            except Exception as error:
                failed = failed or self.unavailable(call.payload_path, error)
                if failed.outcome == Outcome.BLOCK:
                    return failed
                continue
            decision = self.on_ask if verdict["decision"] == "ask" else verdict["decision"]
            if decision != "block":
                continue
            # Without a policy hit the command model decided: name it.
            reasons = [policy["id"] for policy in verdict["policies"]] or [verdict["model"]["id"]]
            evidence = {"tool_id": call.tool_id, "policies": reasons, "payload_path": call.payload_path}
            if self.spec.action == Outcome.BLOCK:
                return Decision(Outcome.BLOCK, self.code("blocked"), evidence)
            audit = audit or Decision(Outcome.AUDIT, self.code("blocked"), evidence)
        return audit or failed or Decision(Outcome.ALLOW, self.code("allowed"))

    def _command(self, call: ToolInvocation) -> str | None:
        if self.tools is not None and call.tool_id not in self.tools:
            return None
        return next((value for name in self.arguments if isinstance(value := call.arguments.get(name), str)), None)


def _invocations(result: Result) -> tuple[ToolInvocation, ...]:
    """The tool calls of a tool request, or of the model's answer."""
    if result.tool_invocations:
        return result.tool_invocations
    return result.model_envelope.tool_invocations if result.model_envelope is not None else ()
