# SPDX-License-Identifier: MIT
"""Read and rewrite the texts of Haystack ChatMessages."""
from collections.abc import Callable, Iterable
from dataclasses import replace
from typing import Any

from haystack.dataclasses import ChatMessage, TextContent, ToolCallResult


def map_texts(message: ChatMessage, fn: Callable[[str], str]) -> list[Any]:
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


def texts_of(message: ChatMessage) -> list[str]:
    """The texts `map_texts` would rewrite, in the same order: text parts and tool results."""
    texts: list[str] = []
    map_texts(message, lambda text: texts.append(text) or text)
    return texts


def with_texts(message: ChatMessage, replacements: Iterable[str], meta: dict[str, Any]) -> ChatMessage:
    """A copy of `message` with its texts replaced in order by `replacements` and `meta` added."""
    it = iter(replacements)
    return replace(message, _content=map_texts(message, lambda _: next(it)), _meta={**message.meta, **meta})


def with_meta(message: ChatMessage, meta: dict[str, Any]) -> ChatMessage:
    """A copy of `message` with `meta` added."""
    return replace(message, _meta={**message.meta, **meta})
