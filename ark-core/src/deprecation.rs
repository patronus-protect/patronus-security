//! The one way Ark Core and Ark deprecate a public name: the old name keeps working through the
//! 0.2.x releases and warns once per process; it is removed in 0.3.0 at the earliest. Python raises
//! a `DeprecationWarning` instead (`patronus_ark_core._deprecation`).
//!
//! A removed config key is refused with its migration by [`map_without_removed_keys`] before the
//! typed config reads the rest; from 0.3.0 on it may become an unknown key.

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

/// `Serialize` as the type's canonical `as_str` name, the name its `FromStr` reads back.
#[doc(hidden)]
#[macro_export]
macro_rules! serialize_as_str {
    ($($type:ty),*) => {$(
        impl ::serde::Serialize for $type {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
    )*};
}

/// Deserializes a config object and refuses the first `(key, migration)` of `removed` that it
/// sets, with any value (`null` too), with that migration as the error. The caller reads the
/// typed config from the returned keys. The one check for removed keys: a removed key stays
/// refused with its migration through the 0.2.x releases (0.3.0 drops the migration at the
/// earliest).
pub fn map_without_removed_keys<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    removed: &[(&str, &str)],
) -> Result<serde_json::Map<String, serde_json::Value>, D::Error> {
    let keys = <serde_json::Map<String, serde_json::Value> as serde::Deserialize>::deserialize(
        deserializer,
    )?;
    match removed.iter().find(|(key, _)| keys.contains_key(*key)) {
        Some((_, migration)) => Err(serde::de::Error::custom(migration)),
        None => Ok(keys),
    }
}

#[cfg(test)]
mod tests {
    use super::{deprecated_alias, map_without_removed_keys, warn_deprecated};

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

    #[test]
    fn a_removed_key_is_refused_with_its_migration_whatever_its_value() {
        const REMOVED: [(&str, &str); 2] = [("old", "old was removed"), ("older", "older too")];
        for value in [serde_json::json!(1), serde_json::Value::Null] {
            let error =
                map_without_removed_keys(serde_json::json!({"old": value}), &REMOVED).unwrap_err();
            assert_eq!(error.to_string(), "old was removed");
        }
        let keys = map_without_removed_keys(serde_json::json!({"new": 1}), &REMOVED).unwrap();
        assert_eq!(keys.get("new"), Some(&serde_json::json!(1)));
    }
}
