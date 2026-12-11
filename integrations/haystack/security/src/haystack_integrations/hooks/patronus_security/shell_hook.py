# SPDX-License-Identifier: MIT
from collections import Counter
from collections.abc import Sequence
from typing import Any, ClassVar, Literal, get_args

from haystack import logging, tracing
from haystack.components.agents.state import State
from haystack.components.agents.state.state_utils import replace_values
from haystack.core.serialization import default_from_dict, default_to_dict
from haystack.dataclasses import ChatMessage, ToolCall

from haystack_integrations.common.patronus_security.shared.hook import check_choice
from patronus_ark_core.presets import Download, shared_scanner, shell_config

logger = logging.getLogger(__name__)

ShellAction = Literal["block", "stop", "monitor"]
AskAction = Literal["block", "allow"]
ShellErrorAction = Literal["block", "pass"]
_NAME = "patronus_shell"
_BLOCK_NOTE = "Patronus blocked this command ({policies}). Do not try to run it in another way."
_ERROR_NOTE = "Patronus could not check this command, so it did not run."


class PatronusShellHook:
    """
    Checks shell commands in an Agent's tool calls before they run, with Cat, the shell policy engine of Patronus Ark
    Core: deleting outside the project, piping a download into a shell, reading credentials, and more. Runs locally
    on the CPU.

    Register it at `before_tool`:

    ```python
    from haystack.components.agents import Agent
    from haystack_integrations.hooks.patronus_security import PatronusShellHook

    agent = Agent(chat_generator=chat_generator, tools=[run_shell], hooks={"before_tool": [PatronusShellHook()]})
    ```

    A tool call counts as a shell command when one of its `arguments` (by default `command`, `cmd` or `script`) is a
    string; `tools` limits the check to tools of these names. Cat answers `allow`, `ask` or `block`; `ask` is treated
    as `on_ask`. A blocked call does not run: the model gets a tool result that names the policies and tells it not to
    try another way, as when a person rejects a call in Haystack's confirmation hook. The other calls of the same
    message run. With `action="stop"` the run also ends before the next model call, with `exit_reason`
    `"patronus_shell"`; with `"monitor"` every call runs and blocks are only logged and traced.
    """

    allowed_hook_points: ClassVar[tuple[str, ...]] = ("before_tool",)

    def __init__(
        self,
        *,
        arguments: Sequence[str] = ("command", "cmd", "script"),
        tools: Sequence[str] | None = None,
        action: ShellAction = "block",
        on_ask: AskAction = "block",
        on_error: ShellErrorAction = "block",
        cwd: str | None = None,
        home: str | None = None,
        repo_root: str | None = None,
        model_dir: str | None = None,
        download: Download = "missing",
        scanner_config: dict[str, Any] | None = None,
    ) -> None:
        """
        :param arguments: Names of tool-call arguments that hold a shell command.
        :param tools: Only check tools of these names; `None`: every tool with one of `arguments`.
        :param action: `"block"` (default), `"stop"` or `"monitor"`, as described above.
        :param on_ask: What to do when Cat answers `ask`: `"block"` (default) or `"allow"`.
        :param on_error: What to do when the check fails: `"block"` the call (default) or `"pass"` it unchecked.
        :param cwd: The directory the commands run in, so Cat can tell paths inside the project from paths outside.
        :param home: The home directory of the user the commands run as.
        :param repo_root: The root of the project's repository.
        :param model_dir: Where Cat's command model is stored; `None`: the Patronus Ark Core default.
        :param download: `"missing"` downloads the model once; `"never"` works offline.
        :param scanner_config: Patronus Ark Core configuration keys laid over the defaults of this hook, for example
            `{"shell": {"policy_dirs": ["/etc/my-policies"]}}`: a mapping merges into the default's mapping, `None`
            removes a key, any other value replaces it. `None`: the defaults.
        :raises ValueError: If an action, `on_ask`, `on_error` or `download` value is unknown.
        """
        check_choice("action", action, get_args(ShellAction))
        check_choice("on_ask value", on_ask, get_args(AskAction))
        check_choice("on_error value", on_error, get_args(ShellErrorAction))
        self.arguments, self.tools = list(arguments), None if tools is None else list(tools)
        self.action, self.on_ask, self.on_error = action, on_ask, on_error
        self.cwd, self.home, self.repo_root = cwd, home, repo_root
        self.model_dir, self.download, self.scanner_config = model_dir, download, scanner_config
        self._config = shell_config(cache_root=model_dir, download=download, overrides=scanner_config)
        self._scanner: Any = None

    def warm_up(self) -> None:
        """Build the scanner and download Cat's command model. The Agent calls this from its own `warm_up`."""
        if self._scanner is None:
            self._scanner = shared_scanner(self._config)

    def _command(self, call: ToolCall) -> str | None:
        if self.tools is not None and call.tool_name not in self.tools:
            return None
        return next((v for name in self.arguments if isinstance(v := call.arguments.get(name), str)), None)

    def _blocked(self, command: str) -> str | None:
        """The tool result for a blocked command, or `None` if it may run."""
        try:
            self.warm_up()
            verdict = self._scanner.shell_verdict(command, cwd=self.cwd, home=self.home, repo_root=self.repo_root)
        except Exception as error:
            logger.warning("Patronus Shell could not check a command; applying on_error='{on_error}'. Error: {error}",
                           on_error=self.on_error, error=error)
            return _ERROR_NOTE if self.on_error == "block" else None
        decision = self.on_ask if verdict["decision"] == "ask" else verdict["decision"]
        if decision != "block":
            return None
        # Without a policy hit the command model decided: name it.
        reasons = [p["id"] for p in verdict["policies"]] or [verdict["model"]["id"]]
        return _BLOCK_NOTE.format(policies=", ".join(reasons))

    def run(self, state: State) -> None:
        """
        Check the shell commands among the pending tool calls and take blocked calls out.

        :param state: The Agent's live `State`; the last message holds the pending tool calls.
        """
        messages: list[ChatMessage] = state.data.get("messages") or []
        if not messages or not messages[-1].tool_calls:
            return
        last = messages[-1]
        keep: list[ToolCall] = []
        rejected: list[tuple[ToolCall, str]] = []
        for call in last.tool_calls:
            command = self._command(call)
            note = None if command is None else self._blocked(command)
            if note is None:
                keep.append(call)
            else:
                rejected.append((call, note))
        span = tracing.tracer.current_span()
        if span is not None:
            span.set_tags({f"haystack.agent.hook.{_NAME}.checked_calls": len(last.tool_calls),
                           f"haystack.agent.hook.{_NAME}.blocked_calls": len(rejected),
                           f"haystack.agent.hook.{_NAME}.action": self.action})
        if not rejected:
            return
        if self.action == "monitor":
            logger.warning("Patronus Shell would block {count} tool call(s): {notes}", count=len(rejected),
                           notes=dict(Counter(note for _, note in rejected)))
            return
        if self.action == "stop":
            state.set("stop_run", _NAME)
        # As in Haystack's confirmation hook: each rejected call becomes a call with an error result, and the calls
        # that may run stay last, so the Agent runs only those.
        text = last.text
        new: list[ChatMessage] = []
        for call, note in rejected:
            new += [ChatMessage.from_assistant(text=text, meta=last.meta, name=last.name, tool_calls=[call],
                                               reasoning=last.reasoning),
                    ChatMessage.from_tool(tool_result=note, origin=call, error=True)]
            text = None
        if keep:
            new.append(ChatMessage.from_assistant(text=text, meta=last.meta, name=last.name, tool_calls=keep,
                                                  reasoning=last.reasoning))
        state.set("messages", messages[:-1] + new, handler_override=replace_values)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the hook to a dictionary."""
        return default_to_dict(self, arguments=self.arguments, tools=self.tools, action=self.action,
                               on_ask=self.on_ask, on_error=self.on_error, cwd=self.cwd, home=self.home,
                               repo_root=self.repo_root, model_dir=self.model_dir,
                               download=self.download, scanner_config=self.scanner_config)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PatronusShellHook":
        """Deserialize the hook from a dictionary."""
        return default_from_dict(cls, data)
