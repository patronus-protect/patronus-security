# SPDX-License-Identifier: MIT OR Apache-2.0
"""The one way Ark Core and Ark deprecate a public Python name: the old name keeps working through
the 0.2.x releases and raises a `DeprecationWarning`; it is removed in 0.3.0 at the earliest. Rust
logs once per process instead (`patronus_ark_core::deprecation`)."""
import warnings


def warn_deprecated(old, replacement, *, stacklevel=3):
    """Warns that `old` is deprecated and `replacement` replaces it. The default `stacklevel` points
    the warning at the caller of the deprecated function that calls this."""
    warnings.warn(
        f"`{old}` is deprecated and will be removed in 0.3.0 at the earliest; use `{replacement}` instead",
        DeprecationWarning,
        stacklevel=stacklevel,
    )


def renamed_names(namespace, renamed):
    """A module `__getattr__` for the module whose globals are `namespace`: each old name of
    `renamed` (old name to new name) returns the new name's value and warns like
    `warn_deprecated`."""
    def __getattr__(name):
        if name not in renamed:
            raise AttributeError(f"module {namespace['__name__']!r} has no attribute {name!r}")
        warn_deprecated(name, renamed[name])
        return namespace[renamed[name]]
    return __getattr__
