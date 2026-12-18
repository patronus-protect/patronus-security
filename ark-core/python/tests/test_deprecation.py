"""`warn_deprecated` is the shared deprecation warning of Ark Core and Ark."""
import pytest
from patronus_ark_core._deprecation import warn_deprecated


def _old_name():
    warn_deprecated("old_name", "new_name")


def test_warns_with_a_deprecation_warning_at_the_callers_line():
    with pytest.warns(DeprecationWarning, match=r"`old_name` is deprecated .* use `new_name` instead") as record:
        _old_name()

    assert record[0].filename == __file__


def test_a_renamed_type_keeps_its_old_name_with_a_warning():
    import patronus_ark_core
    from patronus_ark_core import types

    for module in (patronus_ark_core, types):
        with pytest.warns(DeprecationWarning, match=r"`WolfExecutionOptions` is deprecated .* use `L3WindowOptions`") as record:
            assert module.WolfExecutionOptions is types.L3WindowOptions
        assert record[0].filename == __file__
    with pytest.raises(AttributeError, match="no attribute 'NoSuchName'"):
        types.NoSuchName


def test_star_import_keeps_the_renamed_type_with_a_warning():
    namespace = {}
    with pytest.warns(DeprecationWarning, match=r"`WolfExecutionOptions` is deprecated"):
        exec("from patronus_ark_core import *", namespace)
    from patronus_ark_core import types

    assert namespace["WolfExecutionOptions"] is types.L3WindowOptions
