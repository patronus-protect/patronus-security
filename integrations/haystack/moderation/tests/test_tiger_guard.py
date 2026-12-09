# SPDX-License-Identifier: MIT
"""With Tiger Guard, as users get it by default: downloads the model once per model folder."""
import pytest
from conftest import TOXIC

from haystack_integrations.components.routers.patronus_moderation import PatronusModerationTextRouter


def test_default_router_downloads_tiger_guard_and_routes(model_dir):
    router = PatronusModerationTextRouter(model_dir=model_dir)
    router.warm_up()
    assert router.run(text=TOXIC)["found"] == ["toxic_language"]
    assert router.run(text="Could you recommend a good book about gardening?") == {
        "safe": "Could you recommend a good book about gardening?"}
