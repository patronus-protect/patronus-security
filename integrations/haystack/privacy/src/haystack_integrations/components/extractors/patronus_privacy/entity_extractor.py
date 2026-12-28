# SPDX-License-Identifier: MIT
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from haystack import Document, component, default_from_dict, default_to_dict

from haystack_integrations.common.patronus_privacy import DEFAULT_CATEGORIES, Finder


@component
class PatronusEntityExtractor:
    """
    Finds personal data and secrets in Documents with Patronus Ark Core, locally on the CPU, and lists them in
    `meta["entities"]`.

    Each entry has `category` (`pii`, `dlp` or, for `dynamic_labels`, `dynamic-pii`), `label` (for example `EMAIL`),
    `start` and `end` (character offsets into the content) and `score`. The found text itself is not copied into the
    metadata. Returns new Documents with the same id; the input Documents are not changed, and Documents without text
    content pass through unchanged.

    ```python
    from haystack import Document
    from haystack_integrations.components.extractors.patronus_privacy import PatronusEntityExtractor

    extractor = PatronusEntityExtractor()
    result = extractor.run(documents=[Document(content="Contact: jane.doe@example.com")])
    print(result["documents"][0].meta["entities"])
    # [{'category': 'pii', 'label': 'EMAIL', 'start': 9, 'end': 29, 'score': 1.0}]
    ```
    """

    def __init__(
        self, *, categories: Sequence[str] = DEFAULT_CATEGORIES,
        dynamic_labels: Sequence[str] = (), dynamic_experts: Sequence[str] = (), dynamic_threshold: float | None = None,
        dynamic_label_thresholds: dict[str, float] | None = None,
        scanner_config: dict[str, Any] | None = None, timeout_ms: int | None = None,
    ) -> None:
        """
        :param categories: What to find: `"pii"` (personal data) and `"dlp"` (secrets). Both by default.
        :param dynamic_labels: What else to find, in your own words, for example `["person", "street address"]`, with
            the model mGLiNERx (about 320 MB, downloaded by `warm_up()`). None by default: it is not loaded.
        :param dynamic_experts: The mGLiNERx experts to load as well, `"A"` to `"I"` and `"K"`. None by default.
        :param dynamic_threshold: The lowest score that counts for `dynamic_labels`, 0 to 1. `None`: Core's default.
        :param dynamic_label_thresholds: The same per label, for example `{"person": 0.7}`.
        :param scanner_config: Patronus Ark Core configuration keys laid over the defaults of this component, for
            example `{"pii_mode": "strict"}`: a mapping merges into the default's mapping, `None` removes a key, any
            other value replaces it. `None`: the defaults.
        :param timeout_ms: Time limit for each scan in milliseconds; a slower scan fails with `TimeoutError`.
            `None`: no limit.
        :raises ValueError: If `categories` is empty and there are no `dynamic_labels`, if it names an unknown category,
            or if an expert or a threshold is given without `dynamic_labels`.
        """
        self._finder = Finder(
            categories, dynamic_labels=dynamic_labels, dynamic_experts=dynamic_experts,
            dynamic_threshold=dynamic_threshold, dynamic_label_thresholds=dynamic_label_thresholds,
            scanner_config=scanner_config, timeout_ms=timeout_ms)

    def warm_up(self) -> None:
        """Build the scanner. A pipeline calls this before the first run; `run()` does it too if needed."""
        self._finder.warm_up()

    @component.output_types(documents=list[Document])
    def run(self, documents: list[Document]) -> dict[str, list[Document]]:
        """
        Find personal data and secrets in the content of `documents`.

        :param documents: The Documents to check.
        :returns: `documents`: the Documents with `meta["entities"]`, in the same order.
        """
        result = []
        for document in documents:
            if document.content is None:
                result.append(document)
                continue
            entities = [
                {"category": category, "label": span["label"], "start": span["start_char"],
                 "end": span["end_char"], "score": span["score"]}
                for category, span in self._finder.find(document.content)
            ]
            result.append(replace(document, meta={**document.meta, "entities": entities}))
        return {"documents": result}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the component to a dictionary."""
        return default_to_dict(self, **self._finder.init_parameters())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PatronusEntityExtractor":
        """Deserialize the component from a dictionary."""
        return default_from_dict(cls, data)
