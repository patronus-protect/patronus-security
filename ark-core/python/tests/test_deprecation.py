"""`warn_deprecated` is the shared deprecation warning of Ark Core and Ark."""
import pytest
from patronus_ark_core._deprecation import warn_deprecated


def _old_name():
    warn_deprecated("old_name", "new_name")


def test_warns_with_a_deprecation_warning_at_the_callers_line():
    with pytest.warns(DeprecationWarning, match=r"`old_name` is deprecated .* use `new_name` instead") as record:
        _old_name()

    assert record[0].filename == __file__
