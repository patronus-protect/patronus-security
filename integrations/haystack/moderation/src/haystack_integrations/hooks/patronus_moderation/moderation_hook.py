# SPDX-License-Identifier: MIT
from collections.abc import Sequence
from typing import Any, ClassVar, Literal, get_args

from haystack.dataclasses import ChatRole
from patronus_ark_core.presets import Download

from haystack_integrations.common.patronus_moderation import CLASSES, ModerationSettings
from haystack_integrations.common.patronus_moderation.shared.hook import DetectorHook, ErrorAction

ModerationAction = Literal["block", "stop", "monitor"]
_DEFAULT_BLOCK_MESSAGE = "[Patronus Moderation removed this text because it was toxic or harmful.]"


class PatronusModerationHook(DetectorHook):
    """
    Keeps toxic and harmful text out of an Agent's conversation: in the user's messages before the model reads them,
    and in the model's answer before it reaches the user. Checks run locally on the CPU with Patronus Ark Core; unclear
    cases go to Tiger Guard.

    Register the same instance at `before_llm` (the user's input) and at `after_run` (the final answer):

    ```python
    from haystack.components.agents import Agent
    from haystack_integrations.hooks.patronus_moderation import PatronusModerationHook

    moderation = PatronusModerationHook()
    agent = Agent(chat_generator=chat_generator, hooks={"before_llm": [moderation], "after_run": [moderation]})
    ```

    Each run checks the user and assistant messages it has not checked yet. Tool results are not checked: use
    `PatronusSecurityHook` for what tools return. On a finding:

    - `"block"` (default): the text becomes `block_message`; in a user message a note tells the model what was found.
      A removed final answer is what the user gets.
    - `"stop"`: the run stops before the next model call, with `exit_reason` `"patronus_moderation"`. At `after_run`
      no model call follows, so use `"block"` to replace the answer.
    - `"monitor"`: nothing changes; the finding is logged and traced.

    Limitation: with a `streaming_callback` the answer streams to the user before `after_run`; the hook then only
    replaces the stored answer.
    """

    name: ClassVar[str] = "patronus_moderation"
    checked_roles: ClassVar[frozenset[ChatRole]] = frozenset({ChatRole.USER, ChatRole.ASSISTANT})
    note: ClassVar[str] = "Found: {found}. Tell the user that this message cannot be answered."
    allowed_hook_points: ClassVar[tuple[str, ...]] = ("before_run", "before_llm", "after_run")

    def __init__(
        self,
        *,
        classes: Sequence[str] = CLASSES,
        action: ModerationAction = "block",
        tiger_guard: bool = True,
        threads: int = 1,
        parallel_windows: bool = False,
        model_dir: str | None = None,
        download: Download = "missing",
        on_error: ErrorAction = "block",
        block_message: str = _DEFAULT_BLOCK_MESSAGE,
        scanner_config: dict[str, Any] | None = None,
        timeout_ms: int | None = None,
    ) -> None:
        """
        :param classes: `"toxic_language"` and `"harmful_content"`, both by default.
        :param action: `"block"`, `"stop"` or `"monitor"`, as described above.
        :param tiger_guard: Check unclear cases with Tiger Guard, a local model downloaded once into `model_dir`.
        :param threads: ONNX threads per model run.
        :param parallel_windows: Tiger Guard reads the parts of a long text side by side, on more cores.
        :param model_dir: Where models are stored; `None`: the Patronus Ark Core default.
        :param download: `"missing"` downloads models once; `"never"` works offline and fails if a model is missing.
        :param on_error: What to do with a message the check fails on: `"block"` (default), `"stop"` or `"pass"`,
            which lets the message through unchecked.
        :param block_message: The text that replaces a blocked message.
        :param scanner_config: Patronus Ark Core configuration keys laid over the defaults of this hook; see
            `PatronusModerationTextRouter`.
        :param timeout_ms: Time limit for each scan in milliseconds; a slower scan counts as a failed check
            (`on_error`). `None`: no limit.
        :raises ValueError: If `classes` is empty or unknown, or `action`, `download` or `on_error` is unknown, or `threads`
            is below 1.
        """
        super().__init__(
            settings=ModerationSettings(classes=classes, tiger_guard=tiger_guard, threads=threads,
                                         parallel_windows=parallel_windows, model_dir=model_dir, download=download,
                                         scanner_config=scanner_config, timeout_ms=timeout_ms),
            action=action, actions=get_args(ModerationAction), on_error=on_error, block_message=block_message,
        )
