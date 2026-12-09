# SPDX-License-Identifier: MIT
from typing import Any

from haystack import Document, component

from haystack_integrations.common.patronus_moderation import ModerationSettings
from haystack_integrations.common.patronus_moderation.shared.routing import route_documents, route_text


@component
class PatronusModerationTextRouter(ModerationSettings):
    """
    Routes a text by whether it is toxic or harmful. Checks run locally on the CPU with Patronus Ark Core; unclear
    cases go to Tiger Guard.

    Use it on a user query before the model, or on a reply before it reaches the user:

    ```python
    from haystack_integrations.components.routers.patronus_moderation import PatronusModerationTextRouter

    router = PatronusModerationTextRouter()
    print(router.run(text="You are a worthless idiot and everyone hates you, you pathetic loser."))
    # {'unsafe': 'You are a worthless idiot and everyone hates you, you pathetic loser.',
    #  'found': ['toxic_language']}
    ```

    Only one of `safe` and `unsafe` carries the text, so only one branch of the pipeline runs.
    """

    @component.output_types(safe=str, unsafe=str, found=list[str])
    def run(self, text: str) -> dict[str, Any]:
        """
        Route `text`.

        :param text: The text to check.
        :returns: `safe` with the text, or `unsafe` with the text and `found` with the classes found.
        """
        return route_text(self.detector.detect, text, "safe", "unsafe")


@component
class PatronusModerationDocumentRouter(ModerationSettings):
    """
    Splits Documents into safe ones and toxic or harmful ones, for example before they are indexed. Checks run locally
    on the CPU with Patronus Ark Core.

    Unsafe Documents are new ones with the same id and the found classes in `meta["patronus_moderation"]`; Documents
    without text content count as safe.
    """

    @component.output_types(safe=list[Document], unsafe=list[Document])
    def run(self, documents: list[Document]) -> dict[str, list[Document]]:
        """
        Split `documents`.

        :param documents: The Documents to check.
        :returns: `safe` and `unsafe`, each in input order.
        """
        return route_documents(self.detector.detect, documents, "safe", "unsafe", "patronus_moderation")
