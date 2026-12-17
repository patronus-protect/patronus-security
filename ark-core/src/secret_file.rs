//! Secrets a config names by file: the `…_file` keys of the decision cache, the Ark API gateway
//! and the coordinator.
use std::path::Path;

/// The secret in the file `path` that the config key `key` names, without surrounding
/// whitespace. An unreadable or empty file is an error that names the key and the path, never
/// the secret.
pub fn read_secret_file(key: &str, path: &Path) -> Result<String, String> {
    let secret = std::fs::read_to_string(path)
        .map_err(|error| format!("{key}: cannot read {}: {error}", path.display()))?;
    let secret = secret.trim();
    if secret.is_empty() {
        return Err(format!("{key}: {} is empty", path.display()));
    }
    Ok(secret.to_string())
}

/// A secret set inline (`inline`, the key `inline_key`) or by file (`file`, the key
/// `file_key`, read with [`read_secret_file`]); a config that sets both is refused.
pub fn inline_or_file_secret(
    inline: Option<String>,
    file: Option<&Path>,
    inline_key: &str,
    file_key: &str,
) -> Result<Option<String>, String> {
    match (inline, file) {
        (Some(_), Some(_)) => Err(format!("set {inline_key} or {file_key}, not both")),
        (Some(secret), None) => Ok(Some(secret)),
        (None, Some(path)) => read_secret_file(file_key, path).map(Some),
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, contents: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("ark-secret-file-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn a_secret_file_reads_trimmed_and_refuses_empty_or_missing_files() {
        let secret = file("secret", "  token\n");
        assert_eq!(read_secret_file("a.b_file", &secret).unwrap(), "token");
        let empty = file("empty", " \n");
        let error = read_secret_file("a.b_file", &empty).unwrap_err();
        assert!(
            error.starts_with("a.b_file:") && error.contains("empty"),
            "{error}"
        );
        let missing = secret.with_extension("missing");
        let error = read_secret_file("a.b_file", &missing).unwrap_err();
        assert!(error.starts_with("a.b_file: cannot read"), "{error}");
        std::fs::remove_file(secret).unwrap();
        std::fs::remove_file(empty).unwrap();
    }

    #[test]
    fn a_secret_is_set_inline_or_by_file_not_both() {
        let secret = file("either", "from-file\n");
        let read = |inline: Option<&str>, file: Option<&Path>| {
            inline_or_file_secret(inline.map(str::to_string), file, "a.b", "a.b_file")
        };
        assert_eq!(
            read(Some("inline"), None).unwrap().as_deref(),
            Some("inline")
        );
        assert_eq!(
            read(None, Some(&secret)).unwrap().as_deref(),
            Some("from-file")
        );
        assert_eq!(read(None, None).unwrap(), None);
        assert_eq!(
            read(Some("inline"), Some(&secret)).unwrap_err(),
            "set a.b or a.b_file, not both"
        );
        std::fs::remove_file(secret).unwrap();
    }
}
