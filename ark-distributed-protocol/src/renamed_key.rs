//! A config key of the worker or the coordinator that was renamed: read under its new name or
//! its deprecated old one, which warns once ([`warn_deprecated`]).

use patronus_ark_core::deprecation::warn_deprecated;

/// The value of a config key set as `new` (its name `new_name`) or as `old`, the deprecated name
/// `old_name`, which warns once per process; a config that sets both is refused.
pub fn renamed_key<T>(
    new: Option<T>,
    old: Option<T>,
    new_name: &'static str,
    old_name: &'static str,
) -> Result<Option<T>, String> {
    match (new, old) {
        (Some(_), Some(_)) => Err(format!(
            "set {new_name} or its deprecated alias {old_name}, not both"
        )),
        (None, Some(value)) => {
            warn_deprecated(old_name, new_name);
            Ok(Some(value))
        }
        (new, None) => Ok(new),
    }
}

#[cfg(test)]
mod tests {
    use super::renamed_key;

    #[test]
    fn either_name_gives_the_value_and_both_are_refused() {
        assert_eq!(
            renamed_key(Some(1), None, "test_new", "test_old"),
            Ok(Some(1))
        );
        assert_eq!(
            renamed_key(None, Some(2), "test_new", "test_old"),
            Ok(Some(2))
        );
        assert_eq!(
            renamed_key::<u8>(None, None, "test_new", "test_old"),
            Ok(None)
        );
        assert_eq!(
            renamed_key(Some(1), Some(2), "test_new", "test_old"),
            Err("set test_new or its deprecated alias test_old, not both".into())
        );
    }
}
