//! The one way Ark Core and Ark deprecate a public name: the old name keeps working through the
//! 0.2.x releases and warns once per process; it is removed in 0.3.0 at the earliest. Python raises
//! a `DeprecationWarning` instead (`patronus_ark_core._deprecation`).

use std::{
    collections::HashSet,
    sync::{LazyLock, Mutex, PoisonError},
};

/// Logs once per process and per `old` name that `old` is deprecated and `replacement` replaces
/// it. Returns whether this call logged the warning.
pub fn warn_deprecated(old: &'static str, replacement: &'static str) -> bool {
    static WARNED: LazyLock<Mutex<HashSet<&'static str>>> = LazyLock::new(Default::default);
    let first = WARNED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(old);
    if first {
        log::warn!(
            "`{old}` is deprecated and will be removed in 0.3.0 at the earliest; use `{replacement}` instead"
        );
    }
    first
}

#[cfg(test)]
mod tests {
    use super::warn_deprecated;

    #[test]
    fn warns_once_per_process_and_name() {
        assert!(warn_deprecated("test_old_name", "test_new_name"));
        assert!(!warn_deprecated("test_old_name", "test_new_name"));
        assert!(warn_deprecated("test_other_old_name", "test_new_name"));
    }
}
