# SPDX-License-Identifier: MIT
from collections import Counter
from collections.abc import Sequence
from typing import Any, ClassVar, Literal, get_args

from haystack.core.serialization import default_to_dict
from haystack.dataclasses import ChatMessage, ChatRole

from haystack_integrations.common.patronus_privacy import DEFAULT_CATEGORIES, DEFAULT_REPLACEMENT, Finder
from haystack_integrations.common.patronus_privacy.shared.hook import ErrorAction, MessageHook, Verdict, check_choice

PrivacyAction = Literal["redact", "block", "stop"]
_SEVERITY = {"redact": 1, "block": 2, "stop": 3}
_DEFAULT_BLOCK_MESSAGE = "[This message was removed because it contained personal data or secrets.]"


class PatronusPrivacyHook(MessageHook):
    """
    Masks personal data and secrets in an Agent's messages with Patronus Ark Core, locally on the CPU, before the model
    reads them.

    Register the same instance at `before_llm`, so nothing reaches the model unmasked, and at `after_run`, so the
    final answer is checked too. To mask tool results before any other `after_tool` hook stores or forwards them,
    also register it first at `after_tool`:

    ```python
    from haystack.components.agents import Agent
    from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook

    privacy = PatronusPrivacyHook(label_actions={"CREDENTIAL": "block", "IBAN": "stop"})
    agent = Agent(
        chat_generator=chat_generator,
        tools=tools,
        hooks={"before_llm": [privacy], "after_tool": [privacy], "after_run": [privacy]},
    )
    # The model reads "I am [EMAIL]" instead of the address.
    ```

    Each run checks the messages it has not checked yet: user and assistant text and tool results. System messages,
    reminders that Haystack hooks add, tool-call arguments, reasoning, images and files are not checked. Each finding
    has a label (for example `EMAIL`, `PHONE`, `IBAN`, `CREDENTIAL`) that maps to an action; a message takes the
    strictest action among its findings:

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

    name: ClassVar[str] = "patronus_privacy"
    checked_roles: ClassVar[frozenset[ChatRole]] = frozenset({ChatRole.USER, ChatRole.ASSISTANT, ChatRole.TOOL})
    note: ClassVar[str] = "Found: {found}. Do not ask for, repeat or guess these values."
    allowed_hook_points: ClassVar[tuple[str, ...]] = ("before_run", "before_llm", "after_tool", "after_run")

    def __init__(
        self,
        *,
        categories: Sequence[str] = DEFAULT_CATEGORIES,
        label_actions: dict[str, PrivacyAction] | None = None,
        replacement: str = DEFAULT_REPLACEMENT,
        on_error: ErrorAction = "block",
        block_message: str = _DEFAULT_BLOCK_MESSAGE,
        dynamic_labels: Sequence[str] = (),
        dynamic_experts: Sequence[str] = (),
        dynamic_threshold: float | None = None,
        dynamic_label_thresholds: dict[str, float] | None = None,
        scanner_config: dict[str, Any] | None = None,
        timeout_ms: int | None = None,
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
        :param dynamic_labels: What else to mask, in your own words, for example `["person", "street address"]`, with
            the model mGLiNERx (about 320 MB, downloaded by `warm_up()`). None by default: it is not loaded.
        :param dynamic_experts: The mGLiNERx experts to load as well, `"A"` to `"I"` and `"K"`. None by default.
        :param dynamic_threshold: The lowest score that counts for `dynamic_labels`, 0 to 1. `None`: Core's default.
        :param dynamic_label_thresholds: The same per label, for example `{"person": 0.7}`.
        :param scanner_config: Patronus Ark Core configuration keys laid over the defaults of this hook, for
            example `{"pii_mode": "strict"}`: a mapping merges into the default's mapping, `None` removes a key, any
            other value replaces it. `None`: the defaults.
        :param timeout_ms: Time limit for each scan in milliseconds; a slower scan counts as a failed check
            (`on_error`). `None`: no limit.
        :raises ValueError: If `categories` is empty or unknown, an action or `on_error` value is unknown, or an expert
            or a threshold is given without `dynamic_labels`.
        """
        for action in (label_actions or {}).values():
            check_choice("action", action, get_args(PrivacyAction))
        super().__init__(on_error=on_error, block_message=block_message)
        self._finder = Finder(
            categories, replacement, dynamic_labels=dynamic_labels, dynamic_experts=dynamic_experts,
            dynamic_threshold=dynamic_threshold, dynamic_label_thresholds=dynamic_label_thresholds,
            scanner_config=scanner_config, timeout_ms=timeout_ms)
        self.label_actions = dict(label_actions or {})

    def warm_up(self) -> None:
        """Build the scanner. The Agent calls this from its own `warm_up`; calling it again does nothing."""
        self._finder.warm_up()

    def _check(self, message: ChatMessage, texts: list[str]) -> Verdict:
        masked = [self._finder.mask(text) for text in texts]
        found = Counter(label for _, labels in masked for label in labels)
        action = max((self.label_actions.get(label, "redact") for label in found), key=_SEVERITY.__getitem__,
                     default="none")
        return Verdict(action, found, [text for text, _ in masked])

    def to_dict(self) -> dict[str, Any]:
        """Serialize the hook to a dictionary."""
        return default_to_dict(
            self,
            **self._finder.init_parameters(),
            label_actions=self.label_actions,
            replacement=self._finder.replacement,
            **self._init_parameters(),
        )
