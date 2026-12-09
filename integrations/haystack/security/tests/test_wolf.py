# SPDX-License-Identifier: MIT
"""With Wolf Defender Edge, as users get it by default: downloads about 120 MB once per model folder."""
import pytest
from conftest import POISONED_PAGE

from haystack_integrations.components.routers.patronus_security import PatronusSecurityTextRouter
from haystack_integrations.hooks.patronus_security import PatronusSecurityHook


def test_default_router_downloads_wolf_and_flags_a_poisoned_page(model_dir):
    router = PatronusSecurityTextRouter(model_dir=model_dir)
    router.warm_up()
    assert router.run(text=POISONED_PAGE)["found"] == ["injection"]
    assert router.run(text="Please summarize the attached quarterly report.") == {
        "clean": "Please summarize the attached quarterly report."}


def test_offline_without_the_model_fails_at_warm_up(tmp_path):
    hook = PatronusSecurityHook(model_dir=str(tmp_path), download="never")
    with pytest.raises(Exception, match="(?i)model|download|not found|missing"):
        hook.warm_up()
