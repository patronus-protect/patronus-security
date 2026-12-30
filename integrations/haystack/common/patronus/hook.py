# SPDX-License-Identifier: MIT
"""The run loop all Patronus Agent hooks share: check each message once, then redact, block, stop or only report."""
from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass, field
from itertools import repeat
from typing import Any, ClassVar, Literal, get_args

from haystack import logging, tracing
from haystack.components.agents.state import State
from haystack.components.agents.state.state_utils import replace_values
from haystack.core.serialization import default_from_dict, default_to_dict
from haystack.dataclasses import ChatMessage, ChatRole
from patronus_ark_core.presets import USER_ONLY_CLASSES

from .messages import texts_of, with_meta, with_texts
from .scanning import Configured

logger = logging.getLogger(__name__)

ErrorAction = Literal["pass", "block", "stop"]
# Haystack's own hooks mark the reminders they add with this key; they are not user content.
_SYSTEM_REMINDER_META_KEY = "system_reminder"
_SEVERITY = {"none": 0, "pass": 0, "monitor": 0, "redact": 1, "block": 2, "stop": 3}
_ERROR_NOTE = "The check failed. Continue without this message and do not ask for it again."


@dataclass
class Verdict:
    """What a hook decided for one message."""

    action: str = "none"
    # The kinds of findings and how often each was found: labels or classes.
    found: Counter[str] = field(default_factory=Counter)
    # The message's texts after redaction, for `"redact"` and `"stop"`.
    texts: list[str] | None = None


def check_choice(name: str, value: str, valid: Collection[str]) -> None:
    """Raise if `value` is not one of `valid`."""
    if value not in valid:
        raise ValueError(f"Unknown {name} '{value}'. Valid values are: {', '.join(valid)}.")


class MessageHook:
    """
    Base of the Patronus Agent hooks. Each run checks the messages of `checked_roles` it has not checked yet and
    applies the strictest action among their findings:

    - `"redact"`: the texts become the ones `_check` returned.
    - `"block"`: the texts become `block_message` and, except in the final answer, `note` for the model, in which
      `{found}` lists what was found.
    - `"stop"`: like `"redact"`, and the run stops before the next model call with `exit_reason` `name`.
    - `"monitor"`: nothing changes; the finding is logged and traced.
    """

    name: ClassVar[str]
    checked_roles: ClassVar[frozenset[ChatRole]]
    note: ClassVar[str] = ""

    def __init__(self, *, on_error: str, block_message: str) -> None:
        check_choice("on_error value", on_error, get_args(ErrorAction))
        self.on_error = on_error
        self.block_message = block_message

    def _check(self, message: ChatMessage, texts: list[str]) -> Verdict:
        raise NotImplementedError

    def _block_text(self, found: Collection[str], final_answer: bool, note: str) -> str:
        if final_answer or not note:
            return self.block_message
        return f"{self.block_message} {note.format(found=', '.join(sorted(found)))}"

    def run(self, state: State) -> None:
        """
        Check the messages not checked yet and act as configured.

        :param state: The Agent's live `State`. Its `messages` are rewritten in place; `stop_run` is set when a message
            triggers `"stop"`.
        """
        checked_key = f"{self.name}_checked"
        messages: list[ChatMessage] = state.data.get("messages") or []
        to_check = [
            index for index, message in enumerate(messages)
            if message.role in self.checked_roles
            and checked_key not in message.meta
            and _SYSTEM_REMINDER_META_KEY not in message.meta
        ]
        if not to_check:
            return
        rewritten = list(messages)
        found: Counter[str] = Counter()
        run_action, errored = "none", False
        for index in to_check:
            message = messages[index]
            # The final answer goes to the user, so a block there gets no note for the model.
            final_answer = index == len(messages) - 1 and message.role == ChatRole.ASSISTANT
            texts = texts_of(message)
            new_texts = None
            try:
                verdict = self._check(message, texts)
            except Exception as error:
                logger.warning("{hook} could not check a message; applying on_error='{on_error}'. Error: {error}",
                               hook=self.name, on_error=self.on_error, error=error)
                errored, action = True, self.on_error
                if action != "pass":
                    new_texts = repeat(self._block_text((), final_answer, _ERROR_NOTE))
            else:
                action = verdict.action
                found.update(verdict.found)
                if action == "block":
                    new_texts = repeat(self._block_text(verdict.found, final_answer, self.note))
                elif action in ("redact", "stop"):
                    new_texts = verdict.texts
                elif action == "monitor":
                    logger.warning("{hook} found {found} in a {role} message.", hook=self.name,
                                   found=", ".join(sorted(verdict.found)), role=message.role.value)
            if action == "stop":
                state.set("stop_run", self.name)
            run_action = max(run_action, action, key=_SEVERITY.__getitem__)
            mark = {checked_key: True}
            rewritten[index] = with_meta(message, mark) if new_texts is None else with_texts(message, new_texts, mark)
        state.set("messages", rewritten, handler_override=replace_values)
        span = tracing.tracer.current_span()
        if span is not None:
            prefix = f"haystack.agent.hook.{self.name}"
            span.set_tags({
                f"{prefix}.checked_messages": len(to_check),
                f"{prefix}.action": run_action,
                f"{prefix}.found": dict(found),
                f"{prefix}.error": errored,
            })

    def _init_parameters(self) -> dict[str, Any]:
        return {"on_error": self.on_error, "block_message": self.block_message}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Any:
        """Deserialize the hook from a dictionary."""
        return default_from_dict(cls, data)


class DetectorHook(MessageHook):
    """A hook that takes `action` on every message in which its settings' detector finds a class."""

    def __init__(self, *, settings: Configured, action: str, actions: Collection[str], on_error: str,
                 block_message: str) -> None:
        check_choice("action", action, actions)
        super().__init__(on_error=on_error, block_message=block_message)
        self.action = action
        self._settings = settings

    def warm_up(self) -> None:
        """Build the scanner and download missing models. The Agent calls this from its own `warm_up`."""
        self._settings.warm_up()

    def _check(self, message: ChatMessage, texts: list[str]) -> Verdict:
        ignored = () if message.role == ChatRole.USER else USER_ONLY_CLASSES
        found = Counter(c for text in texts for c in self._settings.detector.detect(text, ignored))
        return Verdict(self.action if found else "none", found)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the hook to a dictionary."""
        return default_to_dict(self, **self._settings.settings, action=self.action, **self._init_parameters())
