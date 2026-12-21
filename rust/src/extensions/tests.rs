// SPDX-License-Identifier: AGPL-3.0-only
//! The interface checks against the example extension, called in process through its table;
//! `rust/tests/extensions.rs` loads the same extension as a shared library.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ring::digest;

use super::package::{ExtensionManifest, VerifiedPackage};
use super::*;

pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("ark-extensions-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A package in `dir` whose digest list holds `files` (written there).
fn package(dir: &Path, files: &[(&str, &[u8])]) -> VerifiedPackage {
    let mut sums = BTreeMap::new();
    for (relative, bytes) in files {
        fs::write(dir.join(relative), bytes).unwrap();
        let digest: [u8; 32] = digest::digest(&digest::SHA256, bytes)
            .as_ref()
            .try_into()
            .unwrap();
        sums.insert(relative.to_string(), digest);
    }
    fs::write(dir.join("lib.bin"), b"library").unwrap();
    VerifiedPackage {
        dir: dir.to_path_buf(),
        manifest: ExtensionManifest {
            abi: 1,
            libraries: BTreeMap::new(),
            l2_packages: BTreeMap::new(),
            files: Vec::new(),
        },
        library: Some(dir.join("lib.bin")),
        sums,
    }
}

/// The example extension, called in process, with a package in `dir`.
pub(crate) fn example(dir: &Path, options: serde_json::Value) -> Result<LoadedExtension, String> {
    // SAFETY: the example's entry returns its static table.
    let table = unsafe { patronus_ark_example_extension::ark_extension_v1().as_ref() }.unwrap();
    LoadedExtension::from_table(table, package(dir, &[("ep.bin", b"provider")]), &options)
}

#[test]
fn the_example_describes_itself_and_serves_both_hooks() {
    let dir = TempDir::new("describe");
    let extension = example(&dir.0, serde_json::json!({})).unwrap();
    assert_eq!(extension.description().name, "example");
    assert!(extension.serves(HOOK_TEXT_SELECTION));
    assert!(extension.serves(HOOK_SESSION_EXECUTION));
}

#[test]
fn the_text_selection_returns_the_extension_s_ranges() {
    let dir = TempDir::new("select");
    let extension = example(&dir.0, serde_json::json!({"marker": "MARK", "context": 1})).unwrap();
    let text = "aaaa MARK bbbb";
    assert_eq!(
        extension.select_text("injection", text).unwrap(),
        vec![4..10]
    );
    let whole = example(&dir.0, serde_json::json!({})).unwrap();
    assert_eq!(
        whole.select_text("injection", text).unwrap(),
        vec![0..text.len()]
    );
}

#[test]
fn failures_of_the_extension_come_back_as_errors() {
    let dir = TempDir::new("failures");
    let error = example(&dir.0, serde_json::json!({"fail": "create"})).unwrap_err();
    assert!(error.contains("create failed as configured"), "{error}");
    let failing = example(&dir.0, serde_json::json!({"fail": "select"})).unwrap();
    let error = failing.select_text("injection", "text").unwrap_err();
    assert!(error.contains("select failed as configured"), "{error}");
    let invalid = example(&dir.0, serde_json::json!({"invalid_ranges": true})).unwrap();
    let error = invalid.select_text("injection", "text").unwrap_err();
    assert!(error.contains("invalid range"), "{error}");
}

#[test]
fn the_session_execution_names_only_a_verified_file_of_the_package() {
    let dir = TempDir::new("execution");
    let named = |library: &str| {
        example(
            &dir.0,
            serde_json::json!({"execution": {"library": library, "provider": "TestEP"}}),
        )
        .unwrap()
        .session_execution()
    };
    assert_eq!(
        named("ep.bin").unwrap(),
        Some(SessionExecution {
            library: dir.0.join("ep.bin"),
            provider: "TestEP".into(),
        })
    );
    let error = named("other.bin").unwrap_err();
    assert!(error.contains("not listed"), "{error}");
    let error = named("../ep.bin").unwrap_err();
    assert!(error.contains("not listed"), "{error}");
    let silent = example(&dir.0, serde_json::json!({})).unwrap();
    assert_eq!(silent.session_execution().unwrap(), None);
}

#[test]
fn two_extensions_serving_one_hook_are_refused() {
    let dir = TempDir::new("conflict");
    let first = example(&dir.0, serde_json::json!({})).unwrap();
    let second = example(&dir.0, serde_json::json!({})).unwrap();
    let error = Extensions::from_loaded(vec![first, second]).unwrap_err();
    assert!(error.contains("example, example all serve"), "{error}");
    let one =
        Extensions::from_loaded(vec![example(&dir.0, serde_json::json!({})).unwrap()]).unwrap();
    assert_eq!(
        one.serving(HOOK_TEXT_SELECTION)
            .map(|extension| &extension.description().name),
        Some(&"example".to_string())
    );
}

#[test]
fn a_config_names_a_repository_and_a_revision_that_are_safe_path_segments() {
    let config = |repo: &str, revision: &str| ExtensionConfig {
        repo: repo.into(),
        revision: revision.into(),
        options: serde_json::Value::Null,
    };
    assert!(config("patronus-studio/ext", "0123abcd").validate().is_ok());
    assert!(config("patronus-studio/ext", "v1.2").validate().is_ok());
    for (repo, revision) in [
        ("no-owner", "abc"),
        ("a/b/c", "abc"),
        ("../x", "abc"),
        ("o/n", ".."),
        ("o/n", "a/b"),
        ("o/n", ""),
    ] {
        assert!(
            config(repo, revision).validate().is_err(),
            "{repo} {revision}"
        );
    }
    let twice = [config("o/n", "a"), config("o/n", "b")];
    assert!(validate(&twice).unwrap_err().contains("configured twice"));
}

#[test]
fn extensions_need_a_licence_and_none_is_needed_without_them() {
    let root = TempDir::new("unlicensed");
    let configs = [ExtensionConfig {
        repo: "o/n".into(),
        revision: "abc".into(),
        options: serde_json::Value::Null,
    }];
    let error = load(&configs, None, &root.0).unwrap_err();
    assert!(error.contains("need a licence_file"), "{error}");
    let none = load(&[], None, &root.0).unwrap();
    assert!(none.licence().is_none());
    assert_eq!(none.descriptions().count(), 0);
}

#[test]
fn a_download_after_the_deadline_is_refused_without_a_request() {
    let config: ExtensionConfig = serde_json::from_value(serde_json::json!({
        "repo": "patronus-test/extension",
        "revision": "main",
    }))
    .unwrap();
    let root = TempDir::new("deadline");
    let error = hub_fetch(
        &config,
        "extension.json",
        &root.0.join("extension.json"),
        std::time::Instant::now(),
    )
    .unwrap_err();
    assert!(error.contains("download deadline passed"), "{error}");
    assert!(!root.0.join("extension.json").exists());
}

/// `configs` validated, prepared under `licence` below `root` without downloads, and loaded: what
/// the gateway's config and warmup do one after the other.
fn load(
    configs: &[ExtensionConfig],
    licence: Option<&Path>,
    root: &Path,
) -> Result<Extensions, String> {
    validate(configs)?;
    let prepared = prepare(configs, licence, root, &WarmupOptions::default())?;
    Extensions::load_prepared(configs, prepared)
}

#[test]
fn a_revision_answer_names_its_full_commit_or_none() {
    let sha = "1fddb2f22aac09b53e9f722c51a43ca009e74a92";
    assert_eq!(
        commit_of(&serde_json::json!({"id": "o/a", "sha": sha})),
        Some(sha.into())
    );
    assert_eq!(commit_of(&serde_json::json!({"sha": "1fddb2f"})), None);
    assert_eq!(commit_of(&serde_json::json!({"error": "not found"})), None);
    assert_eq!(commit_of(&serde_json::json!({"sha": "z".repeat(40)})), None);
}
