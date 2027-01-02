# SPDX-License-Identifier: MIT
from collections.abc import Sequence
from dataclasses import replace
from typing import Any, Unpack

from haystack import Document, component, default_from_dict, default_to_dict

from haystack_integrations.common.patronus_privacy import (
    DEFAULT_CATEGORIES,
    DEFAULT_REPLACEMENT,
    ModelSettings,
    Finder,
)


class _Cleaner:
    """Shared setup of the two cleaners: what to find, what a finding becomes, serialization."""

    def __init__(
        self, *, categories: Sequence[str] = DEFAULT_CATEGORIES, replacement: str = DEFAULT_REPLACEMENT,
        scanner_config: dict[str, Any] | None = None, timeout_ms: int | None = None,
        **model: Unpack[ModelSettings],
    ) -> None:
        """
        :param categories: What to mask: `"pii"` (personal data such as e-mail addresses, phone numbers, IBANs) and
            `"dlp"` (secrets such as API keys, tokens, passwords). Both by default.
        :param replacement: What a finding becomes; `{label}` is the kind of finding, for example `EMAIL`.
        :param scanner_config: Patronus Ark Core configuration keys laid over the defaults of this component, for
            example `{"pii_mode": "strict"}`: a mapping merges into the default's mapping, `None` removes a key, any
            other value replaces it. `None`: the defaults.
        :param timeout_ms: Time limit for each scan in milliseconds; a slower scan fails with `TimeoutError`.
            `None`: no limit.
        :param model: `dynamic_labels` and the other settings of `ModelSettings`: what else to find, with the model
            mGLiNERx (none by default), and how that model runs.
        :raises ValueError: If `categories` is empty and there are no `dynamic_labels`, if it names an unknown category,
            or if an expert or a threshold is given without `dynamic_labels`.
        """
        self._finder = Finder(categories, replacement, scanner_config=scanner_config, timeout_ms=timeout_ms, **model)

    def warm_up(self) -> None:
        """Build the scanner. A pipeline calls this before the first run; `run()` does it too if needed."""
        self._finder.warm_up()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the component to a dictionary."""
        return default_to_dict(self, **self._finder.init_parameters(), replacement=self._finder.replacement)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Any:
        """Deserialize the component from a dictionary."""
        return default_from_dict(cls, data)


@component
class PatronusTextCleaner(_Cleaner):
    """
    Masks personal data and secrets in plain strings with Patronus Ark Core, locally on the CPU.

    ```python
    from haystack_integrations.components.preprocessors.patronus_privacy import PatronusTextCleaner

    cleaner = PatronusTextCleaner()
    print(cleaner.run(texts=["Mail me at jane.doe@example.com"])["texts"][0])
    # Mail me at [EMAIL]
    ```
    """

    @component.output_types(texts=list[str])
    def run(self, texts: list[str]) -> dict[str, list[str]]:
        """
        Mask the findings in `texts`.

        :param texts: The strings to clean.
        :returns: `texts`: the cleaned strings, in the same order.
        """
        return {"texts": [self._finder.mask(text)[0] for text in texts]}


@component
class PatronusDocumentCleaner(_Cleaner):
    """
    Masks personal data and secrets in the content of Documents with Patronus Ark Core, locally on the CPU.

    Returns new Documents with the same id and metadata; the input Documents are not changed. Documents without text
    content pass through unchanged.

    ```python
    from haystack import Document
    from haystack_integrations.components.preprocessors.patronus_privacy import PatronusDocumentCleaner

    cleaner = PatronusDocumentCleaner()
    result = cleaner.run(documents=[Document(content="Contact: jane.doe@example.com")])
    print(result["documents"][0].content)
    # Contact: [EMAIL]
    ```
    """

    @component.output_types(documents=list[Document])
    def run(self, documents: list[Document]) -> dict[str, list[Document]]:
        """
        Mask the findings in the content of `documents`.

        :param documents: The Documents to clean.
        :returns: `documents`: the cleaned Documents, in the same order.
        """
        cleaned = []
        for document in documents:
            if document.content is None:
                cleaned.append(document)
                continue
            content, _ = self._finder.mask(document.content)
            cleaned.append(replace(document, content=content, meta=dict(document.meta)))
        return {"documents": cleaned}
