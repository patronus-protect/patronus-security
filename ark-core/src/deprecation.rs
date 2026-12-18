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

/// Looks `name` up among the deprecated `aliases` (old name, canonical name, value): a hit
/// warns once like [`warn_deprecated`] and returns the value the alias stands for.
pub fn deprecated_alias<T: Copy>(
    name: &str,
    aliases: &[(&'static str, &'static str, T)],
) -> Option<T> {
    aliases
        .iter()
        .find(|(old, ..)| *old == name)
        .map(|&(old, canonical, value)| {
            warn_deprecated(old, canonical);
            value
        })
}

/// `Deserialize` through the type's `FromStr`, so a config file accepts exactly the names
/// (canonical and deprecated aliases) that parsing a string does.
#[doc(hidden)]
#[macro_export]
macro_rules! deserialize_from_str {
    ($($type:ty),*) => {$(
        impl<'de> ::serde::Deserialize<'de> for $type {
            fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                <::std::string::String as ::serde::Deserialize>::deserialize(deserializer)?
                    .parse()
                    .map_err(::serde::de::Error::custom)
            }
        }
    )*};
}

#[cfg(test)]
mod tests {
    use super::{deprecated_alias, warn_deprecated};

    #[test]
    fn warns_once_per_process_and_name() {
        assert!(warn_deprecated("test_old_name", "test_new_name"));
        assert!(!warn_deprecated("test_old_name", "test_new_name"));
        assert!(warn_deprecated("test_other_old_name", "test_new_name"));
    }

    #[test]
    fn an_alias_resolves_to_its_value_and_other_names_do_not() {
        const ALIASES: [(&str, &str, u8); 2] =
            [("test_alias_one", "one", 1), ("test_alias_two", "two", 2)];
        assert_eq!(deprecated_alias("test_alias_two", &ALIASES), Some(2));
        assert_eq!(deprecated_alias("two", &ALIASES), None);
    }
}
