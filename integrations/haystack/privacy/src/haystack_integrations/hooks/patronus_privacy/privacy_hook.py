# SPDX-License-Identifier: MIT
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from itertools import repeat
from typing import Any, ClassVar, Literal, get_args

from haystack import logging, tracing
from haystack.components.agents.state import State
from haystack.components.agents.state.state_utils import replace_values
from haystack.core.serialization import default_from_dict, default_to_dict
from haystack.dataclasses import ChatMessage, ChatRole, TextContent, ToolCallResult

from haystack_integrations.common.patronus_privacy import DEFAULT_CATEGORIES, DEFAULT_REPLACEMENT, Finder

logger = logging.getLogger(__name__)

PrivacyAction = Literal["redact", "block", "stop"]
ErrorAction = Literal["pass", "block", "stop"]

# Marks a message the hook has checked, so a hook registered at several points checks each message once.
_CHECKED_META_KEY = "patronus_privacy_checked"
# Haystack's own hooks mark the reminders they add with this key; they are not user content.
_SYSTEM_REMINDER_META_KEY = "system_reminder"
_STOP_REASON = "patronus_privacy"
_SEVERITY = {"none": 0, "pass": 0, "redact": 1, "block": 2, "stop": 3}
_DEFAULT_BLOCK_MESSAGE = "[This message was removed because it contained personal data or secrets.]"
_FOUND_NOTE = "Found: {labels}. Do not ask for, repeat or guess these values."
_ERROR_NOTE = "The privacy check failed. Continue without this message and do not ask for it again."


def _map_texts(message: ChatMessage, fn: Callable[[str], str]) -> list[Any]:
    """The content of `message` with `fn` applied to every text part and tool result; other parts unchanged."""
    content: list[Any] = []
    # ChatMessage exposes its parts only grouped by type; `_content` keeps their order.
    for part in message._content:
        if isinstance(part, TextContent):
            content.append(TextContent(text=fn(part.text)))
        elif isinstance(part, ToolCallResult):
            if isinstance(part.result, str):
                result: Any = fn(part.result)
            else:
                result = [TextContent(text=fn(p.text)) if isinstance(p, TextContent) else p for p in part.result]
            content.append(replace(part, result=result))
        else:
            content.append(part)
    return content


def _texts(message: ChatMessage) -> list[str]:
    """The texts `_map_texts` would rewrite, in the same order."""
    texts: list[str] = []
    _map_texts(message, lambda text: texts.append(text) or text)
    return texts


def _rebuilt(message: ChatMessage, replacements: Iterable[str]) -> ChatMessage:
    """A copy of `message`, marked as checked, with its texts replaced in order by `replacements`."""
    it = iter(replacements)
    return replace(
        message,
        _content=_map_texts(message, lambda _: next(it)),
        _meta={**message.meta, _CHECKED_META_KEY: True},
    )


class PatronusPrivacyHook:
    """
    Masks personal data and secrets in an Agent's messages with Patronus Ark Core, locally on the CPU, before the model
    reads them.

    Register the same instance at `before_llm`, so nothing reaches the model unmasked, and at `after_run`, so the
    final answer is checked too. To mask tool results before any other `after_tool` hook stores or forwards them,
    also register it first at `after_tool`:

    ```python
    from haystack.components.agents import Agent
    from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook

    privacy = PatronusPrivacyHook(label_actions={"CREDENTIAL": "block", "PAYMENT_KEY": "stop"})
    agent = Agent(
        chat_generator=chat_generator,
        tools=tools,
        hooks={"before_llm": [privacy], "after_tool": [privacy], "after_run": [privacy]},
    )
    # The model reads "I am [EMAIL]" instead of the address.
    ```

    Each run checks the messages it has not checked yet: user and assistant text and tool results. System messages,
    reminders that Haystack hooks add, tool-call arguments, reasoning, images and files are not checked. Each finding
    has a label (for example `EMAIL`, `PHONE`, `IBAN`, `CREDENTIAL`, `PAYMENT_KEY`) that maps to an action; a
    message takes the strictest action among its findings:

    - `"redact"` (default): each finding becomes `replacement`, by default `[EMAIL]` and so on.
    - `"block"`: the message's text becomes `block_message`, followed by a note telling the model what was found and
      not to ask for it. The final answer gets `block_message` alone, since it goes to the user.
    - `"stop"`: the message is masked and the run stops before the next model call, with `exit_reason`
      `"patronus_privacy"`.

    Limitations:
    - With a `streaming_callback` the answer streams to the user before any hook runs; `after_run` then only masks
      the stored answer.
    - The model only sees placeholders, so tool-call arguments it writes contain placeholders too.

    Each run records on its tracing span how many messages it checked, the action and the count of each label; never
    the texts.
    """

    allowed_hook_points: ClassVar[tuple[str, ...]] = ("before_run", "before_llm", "after_tool", "after_run")

    def __init__(
        self,
        *,
        categories: Sequence[str] = DEFAULT_CATEGORIES,
        label_actions: dict[str, PrivacyAction] | None = None,
        replacement: str = DEFAULT_REPLACEMENT,
        on_error: ErrorAction = "block",
        block_message: str = _DEFAULT_BLOCK_MESSAGE,
    ) -> None:
        """
        :param categories: What to find: `"pii"` (personal data) and `"dlp"` (secrets). Both by default.
        :param label_actions: Action per label, one of `"redact"`, `"block"` or `"stop"`, for example
            `{"CREDENTIAL": "block"}`. Labels not listed are redacted.
        :param replacement: What a finding becomes when redacted; `{label}` is the kind of finding.
        :param on_error: What to do with a message the check fails on: `"block"` (default) replaces it with
            `block_message`, `"stop"` also stops the run, `"pass"` leaves it unchanged, which can let data through.
        :param block_message: The text that replaces a blocked message. Except in the final answer, a note for the
            model follows it.
        :raises ValueError: If `categories` is empty or unknown, or an action or `on_error` value is unknown.
        """
        for label, action in (label_actions or {}).items():
            if action not in get_args(PrivacyAction):
                raise ValueError(f"Unknown action '{action}' for label '{label}'. Valid actions are: redact, block, stop.")
        if on_error not in get_args(ErrorAction):
            raise ValueError(f"Unknown `on_error` value '{on_error}'. Valid values are: pass, block, stop.")
        self._finder = Finder(categories, replacement)
        self.label_actions = dict(label_actions or {})
        self.on_error = on_error
        self.block_message = block_message

    def warm_up(self) -> None:
        """Build the scanner. The Agent calls this from its own `warm_up`; calling it again does nothing."""
        self._finder.warm_up()

    def run(self, state: State) -> None:
        """
        Check the messages not checked yet and redact, block or stop as configured.

        :param state: The Agent's live `State`. Its `messages` are rewritten in place; `stop_run` is set when a message
            triggers `"stop"`.
        """
        messages: list[ChatMessage] = state.data.get("messages") or []
        to_check = [
            index for index, message in enumerate(messages)
            if message.role != ChatRole.SYSTEM
            and _CHECKED_META_KEY not in message.meta
            and _SYSTEM_REMINDER_META_KEY not in message.meta
        ]
        if not to_check:
            return
        rewritten = list(messages)
        label_counts: Counter[str] = Counter()
        run_action, errored = "none", False
        for index in to_check:
            message = messages[index]
            # The final answer goes to the user, so a block there gets no note for the model.
            final_answer = index == len(messages) - 1 and message.role == ChatRole.ASSISTANT
            texts = _texts(message)
            try:
                masked = [self._finder.mask(text) for text in texts]
            except Exception as error:
                logger.warning("Patronus Privacy could not check a message; applying on_error='{on_error}'. "
                               "Error: {error}", on_error=self.on_error, error=error)
                errored, action = True, self.on_error
                if action != "pass":
                    text = self.block_message if final_answer else f"{self.block_message} {_ERROR_NOTE}"
                    rewritten[index] = _rebuilt(message, repeat(text))
            else:
                found = Counter(label for _, labels in masked for label in labels)
                label_counts.update(found)
                action = max((self.label_actions.get(label, "redact") for label in found),
                             key=_SEVERITY.__getitem__, default="none")
                if action == "block":
                    note = _FOUND_NOTE.format(labels=", ".join(sorted(found)))
                    text = self.block_message if final_answer else f"{self.block_message} {note}"
                    rewritten[index] = _rebuilt(message, repeat(text))
                elif action in ("redact", "stop"):
                    rewritten[index] = _rebuilt(message, (text for text, _ in masked))
            if action == "stop":
                state.set("stop_run", _STOP_REASON)
            run_action = max(run_action, action, key=_SEVERITY.__getitem__)
            if rewritten[index] is message:
                rewritten[index] = replace(message, _meta={**message.meta, _CHECKED_META_KEY: True})
        state.set("messages", rewritten, handler_override=replace_values)
        span = tracing.tracer.current_span()
        if span is not None:
            span.set_tags({
                "haystack.agent.hook.patronus_privacy.checked_messages": len(to_check),
                "haystack.agent.hook.patronus_privacy.action": run_action,
                "haystack.agent.hook.patronus_privacy.labels": dict(label_counts),
                "haystack.agent.hook.patronus_privacy.error": errored,
            })

    def to_dict(self) -> dict[str, Any]:
        """Serialize the hook to a dictionary."""
        return default_to_dict(
            self,
            categories=self._finder.categories,
            label_actions=self.label_actions,
            replacement=self._finder.replacement,
            on_error=self.on_error,
            block_message=self.block_message,
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PatronusPrivacyHook":
        """Deserialize the hook from a dictionary."""
        return default_from_dict(cls, data)
