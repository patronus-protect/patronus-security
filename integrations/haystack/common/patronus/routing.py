# SPDX-License-Identifier: MIT
"""Routing the security and moderation routers share: one output for clean input, one for flagged input."""
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from haystack import Document

Detect = Callable[[str], list[str]]


def route_text(detect: Detect, text: str, clean: str, flagged: str) -> dict[str, Any]:
    """`{clean: text}`, or `{flagged: text, "found": classes}` when `detect` finds something."""
    found = detect(text)
    return {flagged: text, "found": found} if found else {clean: text}


def route_documents(detect: Detect, documents: list[Document], clean: str, flagged: str,
                    meta_key: str) -> dict[str, list[Document]]:
    """Split `documents` by what `detect` finds in their content. Flagged Documents are new ones with the same id and
    the found classes in `meta[meta_key]`; Documents without text content count as clean."""
    out: dict[str, list[Document]] = {clean: [], flagged: []}
    for document in documents:
        found = detect(document.content) if document.content else []
        if found:
            out[flagged].append(replace(document, meta={**document.meta, meta_key: found}))
        else:
            out[clean].append(document)
    return out
