// SPDX-License-Identifier: AGPL-3.0-only
//! An extension package: the files of one pinned Hugging Face repository that Ark verifies
//! before it loads anything from them.
//!
//! - `SHA256SUMS`: one line per file, `<sha256 hex>  <path>`, the paths relative to the
//!   repository root.
//! - `SHA256SUMS.sig`: the Ed25519 signature of `SHA256SUMS`, hex. It must verify against one
//!   of Ark's trusted keys ([`trusted_keys`]).
//! - `extension.json` ([`ExtensionManifest`]): the interface version, the library of each
//!   platform and the data files the extension reads.
//!
//! Every file Ark fetches or loads must be listed in `SHA256SUMS` and match its digest.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use patronus_ark_core::warmup::DownloadPolicy;
use ring::{digest, signature};
use serde::Deserialize;

use super::ExtensionConfig;

/// The signed list of file digests.
pub const SUMS_FILE: &str = "SHA256SUMS";
/// The signature of [`SUMS_FILE`].
pub const SIGNATURE_FILE: &str = "SHA256SUMS.sig";
/// The extension's manifest.
pub const MANIFEST_FILE: &str = "extension.json";

/// Patronus' public Ed25519 keys for extension packages.
const TRUSTED_KEYS: &[[u8; 32]] = &[hex32(
    "806f4d424b54c3676746d1dc90a2ea2e1da5b32b01cbdda9b37223aa83040cdc",
)];

const fn hex32(value: &str) -> [u8; 32] {
    const fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("not a lowercase hex digit"),
        }
    }
    let bytes = value.as_bytes();
    assert!(bytes.len() == 64, "an Ed25519 key is 32 bytes");
    let mut key = [0; 32];
    let mut index = 0;
    while index < 32 {
        key[index] = (nibble(bytes[2 * index]) << 4) | nibble(bytes[2 * index + 1]);
        index += 1;
    }
    key
}

/// The keys a package signature must verify against: Patronus' keys, and in test builds the
/// keys a test registered ([`trust_test_key`]).
pub fn trusted_keys() -> Vec<[u8; 32]> {
    #[allow(unused_mut)]
    let mut keys = TRUSTED_KEYS.to_vec();
    #[cfg(feature = "test-util")]
    keys.extend(
        test_keys()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .iter(),
    );
    keys
}

#[cfg(feature = "test-util")]
fn test_keys() -> &'static std::sync::Mutex<Vec<[u8; 32]>> {
    static KEYS: std::sync::Mutex<Vec<[u8; 32]>> = std::sync::Mutex::new(Vec::new());
    &KEYS
}

/// Trust `key` for package signatures in this process. Only in test builds.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn trust_test_key(key: [u8; 32]) {
    let mut keys = test_keys()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if !keys.contains(&key) {
        keys.push(key);
    }
}

/// `extension.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    /// The interface version the library implements.
    pub abi: u32,
    /// The library of each platform ([`platform`]), relative to the repository root; none for
    /// a package of data only.
    #[serde(default)]
    pub libraries: BTreeMap<String, String>,
    /// L2 packages the package provides, by category: a directory relative to the repository
    /// root whose every file `SHA256SUMS` lists.
    #[serde(default)]
    pub l2_packages: BTreeMap<String, String>,
    /// Data files the extension reads, relative to the repository root.
    #[serde(default)]
    pub files: Vec<String>,
}

/// This build's platform as packages name it: `linux-x86_64`, `linux-aarch64`, `macos-arm64`,
/// `macos-x86_64` or `windows-x86_64`.
pub fn platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("macos", "aarch64") => "macos-arm64",
        ("macos", "x86_64") => "macos-x86_64",
        ("windows", "x86_64") => "windows-x86_64",
        _ => "unsupported",
    }
}

/// A verified package in its cache directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPackage {
    pub dir: PathBuf,
    pub manifest: ExtensionManifest,
    /// This platform's library, below `dir`; none for a package of data only.
    pub library: Option<PathBuf>,
    /// Every file `SHA256SUMS` lists, with its digest.
    pub(super) sums: BTreeMap<String, [u8; 32]>,
}

impl VerifiedPackage {
    /// The directory of the L2 package the package provides for `category`, verified when the
    /// package was.
    pub fn l2_package(&self, category: &str) -> Option<PathBuf> {
        self.manifest
            .l2_packages
            .get(category)
            .map(|relative| self.dir.join(relative))
    }

    /// The file `relative` below the package, when `SHA256SUMS` lists it and it is in place
    /// with that digest; the check runs again on every call, right before a file is used.
    pub fn verified_file(&self, relative: &str) -> Result<PathBuf, String> {
        let expected = self
            .sums
            .get(relative)
            .ok_or_else(|| format!("{relative} is not listed in {SUMS_FILE}"))?;
        let path = self.dir.join(safe_relative(relative)?);
        check_digest(&path, expected)?;
        Ok(path)
    }
}

/// The cache directory of `config` below the model cache `root`.
pub fn cache_dir(config: &ExtensionConfig, root: &Path) -> PathBuf {
    root.join("extensions")
        .join(config.repo.replace('/', "--"))
        .join(&config.revision)
}

/// Fetch the files of `config` that are missing or differ from their signed digest into its
/// cache directory below `root` (with `fetch(relative, destination)`, unless `download` is
/// [`DownloadPolicy::Never`]) and verify the package against `keys`.
pub fn prepare(
    config: &ExtensionConfig,
    root: &Path,
    download: DownloadPolicy,
    keys: &[[u8; 32]],
    fetch: &dyn Fn(&str, &Path) -> Result<(), String>,
) -> Result<VerifiedPackage, String> {
    let dir = cache_dir(config, root);
    let context = |error: String| format!("extension {}@{}: {error}", config.repo, config.revision);
    let get = |relative: &str, refetch: bool| -> Result<PathBuf, String> {
        let path = dir.join(safe_relative(relative)?);
        if path.is_file() && !refetch {
            return Ok(path);
        }
        if download == DownloadPolicy::Never {
            let state = if refetch {
                "does not match its signed digest"
            } else {
                "is missing"
            };
            return Err(format!(
                "{relative} at {} {state}; downloads disabled",
                dir.display()
            ));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        fetch(relative, &path)?;
        Ok(path)
    };
    (|| {
        // The signature decides whether the cached list still holds: a cached list that does not
        // verify, from an older pin or broken, is fetched again once.
        let sums =
            match read_signed_sums(&get(SUMS_FILE, false)?, &get(SIGNATURE_FILE, false)?, keys) {
                Ok(sums) => sums,
                Err(_) if download != DownloadPolicy::Never => {
                    read_signed_sums(&get(SUMS_FILE, true)?, &get(SIGNATURE_FILE, true)?, keys)?
                }
                Err(error) => return Err(error),
            };
        let checked = |relative: &str| -> Result<PathBuf, String> {
            let expected = sums
                .get(relative)
                .ok_or_else(|| format!("{relative} is not listed in {SUMS_FILE}"))?;
            let path = get(relative, false)?;
            if check_digest(&path, expected).is_ok() {
                return Ok(path);
            }
            let path = get(relative, true)?;
            check_digest(&path, expected)?;
            Ok(path)
        };
        let manifest_path = checked(MANIFEST_FILE)?;
        let manifest: ExtensionManifest =
            serde_json::from_slice(&fs::read(&manifest_path).map_err(|error| error.to_string())?)
                .map_err(|error| format!("invalid {MANIFEST_FILE}: {error}"))?;
        if manifest.abi != patronus_ark_extension_abi::ABI_VERSION {
            return Err(format!(
                "interface version {} is not supported (Ark supports {})",
                manifest.abi,
                patronus_ark_extension_abi::ABI_VERSION
            ));
        }
        if manifest.libraries.is_empty() && manifest.l2_packages.is_empty() {
            return Err(format!(
                "{MANIFEST_FILE} names neither a library nor an L2 package"
            ));
        }
        let library = if manifest.libraries.is_empty() {
            None
        } else {
            let library = manifest
                .libraries
                .get(platform())
                .ok_or_else(|| format!("no library for {}", platform()))?;
            Some(checked(library)?)
        };
        for file in &manifest.files {
            checked(file)?;
        }
        for (category, relative) in &manifest.l2_packages {
            let prefix = format!("{}/", safe_relative(relative)?.to_string_lossy());
            let listed: Vec<&String> = sums
                .keys()
                .filter(|file| file.starts_with(&prefix))
                .collect();
            if listed.is_empty() {
                return Err(format!(
                    "the {category} L2 package {relative} lists no file"
                ));
            }
            for file in listed {
                checked(file)?;
            }
            // A file in the directory that the signed list does not name would be read unchecked.
            for file in files_below(&dir.join(relative))? {
                let file = format!("{prefix}{}", file.replace('\\', "/"));
                if !sums.contains_key(&file) {
                    return Err(format!("{file} is not listed in {SUMS_FILE}"));
                }
            }
        }
        Ok(VerifiedPackage {
            dir: dir.clone(),
            manifest,
            library,
            sums,
        })
    })()
    .map_err(context)
}

/// Whether `signature_hex` (from `source`) is an Ed25519 signature of `message` by one of
/// `keys`; an error when it is no hex signature at all.
fn signed_by(
    message: &[u8],
    signature_hex: &str,
    keys: &[[u8; 32]],
    source: &str,
) -> Result<bool, String> {
    let signature_bytes = decode_hex(signature_hex.trim())
        .filter(|bytes| bytes.len() == 64)
        .ok_or_else(|| format!("{source} is not a hex Ed25519 signature"))?;
    Ok(keys.iter().any(|key| {
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(message, &signature_bytes)
            .is_ok()
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedDocument {
    payload: String,
    signature: String,
}

/// The JSON document at `path` (`{"payload": "<JSON>", "signature": "<hex>"}`, as the licence
/// and the update channel are), refused unless one of `keys` signed its payload.
pub(super) fn read_signed_document<T: serde::de::DeserializeOwned>(
    path: &Path,
    keys: &[[u8; 32]],
) -> Result<T, String> {
    let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let signed: SignedDocument = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    if !signed_by(
        signed.payload.as_bytes(),
        &signed.signature,
        keys,
        "signature",
    )? {
        return Err("not signed by a trusted key".into());
    }
    serde_json::from_str(&signed.payload).map_err(|error| error.to_string())
}

/// Write `files` (relative path and bytes) as the cached package of `config` below `root`, with
/// its digest list signed by `pair`; the package directory is returned. Only in test builds.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn write_test_package(
    config: &ExtensionConfig,
    root: &Path,
    pair: &ring::signature::Ed25519KeyPair,
    files: &[(&str, &[u8])],
) -> PathBuf {
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    let dir = cache_dir(config, root);
    let mut sums = String::new();
    for (relative, bytes) in files {
        let path = dir.join(relative);
        fs::create_dir_all(path.parent().expect("a file has a directory"))
            .expect("the test package directory is created");
        fs::write(&path, bytes).expect("the test package file is written");
        sums += &format!(
            "{}  {relative}\n",
            hex(digest::digest(&digest::SHA256, bytes).as_ref())
        );
    }
    fs::write(
        dir.join(SIGNATURE_FILE),
        hex(pair.sign(sums.as_bytes()).as_ref()),
    )
    .expect("the test signature is written");
    fs::write(dir.join(SUMS_FILE), sums).expect("the test digest list is written");
    dir
}

/// Write `payload` signed by `pair` to `path` in the form [`read_signed_document`] reads. Only in
/// test builds.
#[cfg(feature = "test-util")]
pub(super) fn write_signed_test_document(
    path: &Path,
    pair: &ring::signature::Ed25519KeyPair,
    payload: &serde_json::Value,
) {
    let payload = payload.to_string();
    let signature: String = pair
        .sign(payload.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let file = serde_json::json!({"payload": payload, "signature": signature});
    fs::write(path, file.to_string()).expect("the signed test document is written");
}

/// `SHA256SUMS` at `sums` as a map, after its signature at `signature` verified against one
/// of `keys`.
fn read_signed_sums(
    sums: &Path,
    signature: &Path,
    keys: &[[u8; 32]],
) -> Result<BTreeMap<String, [u8; 32]>, String> {
    let message = fs::read(sums).map_err(|error| error.to_string())?;
    let signature_hex = fs::read_to_string(signature).map_err(|error| error.to_string())?;
    if !signed_by(&message, &signature_hex, keys, SIGNATURE_FILE)? {
        return Err(format!("{SUMS_FILE} is not signed by a trusted key"));
    }
    parse_sums(&String::from_utf8(message).map_err(|error| error.to_string())?)
}

/// The lines `<sha256 hex>  <path>` of `SHA256SUMS`.
pub(super) fn parse_sums(text: &str) -> Result<BTreeMap<String, [u8; 32]>, String> {
    let mut sums = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (digest, path) = line
            .split_once("  ")
            .ok_or_else(|| format!("{SUMS_FILE}: malformed line {line:?}"))?;
        let digest: [u8; 32] = decode_hex(digest)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!("{SUMS_FILE}: malformed digest in {line:?}"))?;
        safe_relative(path)?;
        if sums.insert(path.to_owned(), digest).is_some() {
            return Err(format!("{SUMS_FILE} lists {path} twice"));
        }
    }
    Ok(sums)
}

/// `relative` as a path inside the package: relative, without `..` or a root.
fn safe_relative(relative: &str) -> Result<&Path, String> {
    let path = Path::new(relative);
    if relative.is_empty()
        || !path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(format!("{relative:?} is not a path inside the package"));
    }
    Ok(path)
}

/// Every file below `dir`, relative to it.
fn files_below(dir: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in fs::read_dir(&current).map_err(|error| error.to_string())? {
            let path = entry.map_err(|error| error.to_string())?.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let relative = path.strip_prefix(dir).map_err(|error| error.to_string())?;
                found.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    Ok(found)
}

fn check_digest(path: &Path, expected: &[u8; 32]) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if digest::digest(&digest::SHA256, &bytes).as_ref() != expected {
        return Err(format!(
            "{} does not match its signed digest",
            path.display()
        ));
    }
    Ok(())
}

/// The bytes of the hex string `text`; `None` for an odd length or a non-hex character.
pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::cell::RefCell;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "ark-extension-package-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn key_pair(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn public(pair: &Ed25519KeyPair) -> [u8; 32] {
        pair.public_key().as_ref().try_into().unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// A signed package as the repository holds it: path -> bytes.
    fn repository(pair: &Ed25519KeyPair, files: &[(&str, &[u8])]) -> BTreeMap<String, Vec<u8>> {
        let sums: String = files
            .iter()
            .map(|(path, bytes)| {
                format!(
                    "{}  {path}\n",
                    hex(digest::digest(&digest::SHA256, bytes).as_ref())
                )
            })
            .collect();
        let mut repo: BTreeMap<String, Vec<u8>> = files
            .iter()
            .map(|(path, bytes)| (path.to_string(), bytes.to_vec()))
            .collect();
        repo.insert(
            SIGNATURE_FILE.into(),
            hex(pair.sign(sums.as_bytes()).as_ref()).into_bytes(),
        );
        repo.insert(SUMS_FILE.into(), sums.into_bytes());
        repo
    }

    fn manifest() -> Vec<u8> {
        serde_json::json!({
            "abi": 1,
            "libraries": {platform(): "lib/ext.bin"},
            "files": ["data/model.bin"],
        })
        .to_string()
        .into_bytes()
    }

    fn config() -> ExtensionConfig {
        ExtensionConfig {
            repo: "org/ext".into(),
            revision: "abc".into(),
            options: serde_json::Value::Null,
        }
    }

    struct Hub {
        repo: RefCell<BTreeMap<String, Vec<u8>>>,
        fetched: RefCell<Vec<String>>,
    }

    impl Hub {
        fn new(repo: BTreeMap<String, Vec<u8>>) -> Self {
            Self {
                repo: RefCell::new(repo),
                fetched: RefCell::new(Vec::new()),
            }
        }

        fn prepare(
            &self,
            root: &Path,
            download: DownloadPolicy,
            keys: &[[u8; 32]],
        ) -> Result<VerifiedPackage, String> {
            prepare(&config(), root, download, keys, &|relative, dest| {
                self.fetched.borrow_mut().push(relative.to_owned());
                let bytes = self
                    .repo
                    .borrow()
                    .get(relative)
                    .cloned()
                    .ok_or_else(|| format!("404 {relative}"))?;
                fs::write(dest, bytes).map_err(|error| error.to_string())
            })
        }
    }

    fn signed_hub(pair: &Ed25519KeyPair) -> Hub {
        Hub::new(repository(
            pair,
            &[
                (MANIFEST_FILE, &manifest()),
                ("lib/ext.bin", b"library"),
                ("data/model.bin", b"weights"),
            ],
        ))
    }

    #[test]
    fn a_signed_package_is_fetched_once_and_verified_from_the_cache_after() {
        let root = TempDir::new("fetched-once");
        let pair = key_pair(1);
        let hub = signed_hub(&pair);
        let package = hub
            .prepare(root.path(), DownloadPolicy::Missing, &[public(&pair)])
            .unwrap();
        assert_eq!(
            package.library,
            Some(cache_dir(&config(), root.path()).join("lib/ext.bin"))
        );
        assert_eq!(hub.fetched.borrow().len(), 5);
        hub.fetched.borrow_mut().clear();
        let again = hub
            .prepare(root.path(), DownloadPolicy::Never, &[public(&pair)])
            .unwrap();
        assert_eq!(again, package);
        assert!(hub.fetched.borrow().is_empty());
        assert!(package.verified_file("data/model.bin").is_ok());
    }

    #[test]
    fn a_package_signed_by_an_untrusted_key_is_refused() {
        let root = TempDir::new("untrusted");
        let hub = signed_hub(&key_pair(1));
        let error = hub
            .prepare(
                root.path(),
                DownloadPolicy::Missing,
                &[public(&key_pair(2))],
            )
            .unwrap_err();
        assert!(error.contains("not signed by a trusted key"), "{error}");
        assert!(!hub.fetched.borrow().contains(&MANIFEST_FILE.to_string()));
    }

    #[test]
    fn a_changed_file_is_fetched_again_and_a_tampered_repository_is_refused() {
        let root = TempDir::new("changed");
        let pair = key_pair(1);
        let hub = signed_hub(&pair);
        let keys = [public(&pair)];
        let package = hub
            .prepare(root.path(), DownloadPolicy::Missing, &keys)
            .unwrap();
        // A file changed in the cache is fetched again and then verifies.
        let library = package.library.clone().unwrap();
        fs::write(&library, b"patched").unwrap();
        hub.fetched.borrow_mut().clear();
        hub.prepare(root.path(), DownloadPolicy::Missing, &keys)
            .unwrap();
        assert_eq!(*hub.fetched.borrow(), vec!["lib/ext.bin".to_string()]);
        // Without downloads a changed file fails.
        fs::write(&library, b"patched").unwrap();
        let error = hub
            .prepare(root.path(), DownloadPolicy::Never, &keys)
            .unwrap_err();
        assert!(
            error.contains("does not match its signed digest; downloads disabled"),
            "{error}"
        );
        // A repository whose file differs from its signed digest is refused.
        hub.repo
            .borrow_mut()
            .insert("lib/ext.bin".into(), b"tampered".to_vec());
        let error = hub
            .prepare(root.path(), DownloadPolicy::Missing, &keys)
            .unwrap_err();
        assert!(
            error.contains("does not match its signed digest"),
            "{error}"
        );
        // A file used after verification is checked again.
        assert!(package.verified_file("lib/ext.bin").is_err());
    }

    #[test]
    fn a_file_outside_the_signed_list_is_refused() {
        let root = TempDir::new("unlisted");
        let pair = key_pair(1);
        let hub = Hub::new(repository(&pair, &[(MANIFEST_FILE, &manifest())]));
        let error = hub
            .prepare(root.path(), DownloadPolicy::Missing, &[public(&pair)])
            .unwrap_err();
        assert!(error.contains("lib/ext.bin is not listed"), "{error}");
    }

    #[test]
    fn paths_must_stay_inside_the_package() {
        for path in ["../x", "/etc/passwd", "", "a/../../b"] {
            assert!(safe_relative(path).is_err(), "{path}");
        }
        assert!(safe_relative("a/b.bin").is_ok());
        let digest = "0".repeat(64);
        assert!(parse_sums(&format!("{digest}  ../escape\n")).is_err());
        assert!(parse_sums(&format!("{digest}  a\n{digest}  a\n")).is_err());
    }

    #[test]
    fn another_interface_version_is_refused() {
        let root = TempDir::new("abi");
        let pair = key_pair(1);
        let manifest = serde_json::json!({"abi": 2, "libraries": {}}).to_string();
        let hub = Hub::new(repository(&pair, &[(MANIFEST_FILE, manifest.as_bytes())]));
        let error = hub
            .prepare(root.path(), DownloadPolicy::Missing, &[public(&pair)])
            .unwrap_err();
        assert!(error.contains("interface version 2"), "{error}");
    }

    fn data_hub(pair: &Ed25519KeyPair, manifest: serde_json::Value) -> Hub {
        Hub::new(repository(
            pair,
            &[
                (MANIFEST_FILE, manifest.to_string().as_bytes()),
                ("l2/manifest.json", b"{}"),
                ("l2/exits/0.onnx", b"weights"),
            ],
        ))
    }

    #[test]
    fn a_data_package_provides_its_verified_l2_package_without_a_library() {
        let root = TempDir::new("data");
        let pair = key_pair(1);
        let keys = [public(&pair)];
        let hub = data_hub(
            &pair,
            serde_json::json!({"abi": 1, "l2_packages": {"injection": "l2"}}),
        );
        let package = hub
            .prepare(root.path(), DownloadPolicy::Missing, &keys)
            .unwrap();
        assert_eq!(package.library, None);
        let dir = package.l2_package("injection").unwrap();
        assert_eq!(dir, cache_dir(&config(), root.path()).join("l2"));
        assert!(dir.join("exits/0.onnx").is_file());
        assert_eq!(package.l2_package("pii"), None);

        // A file added to the directory outside the signed list is refused.
        fs::write(dir.join("extra.onnx"), b"unsigned").unwrap();
        let error = hub
            .prepare(root.path(), DownloadPolicy::Never, &keys)
            .unwrap_err();
        assert!(error.contains("l2/extra.onnx is not listed"), "{error}");
    }

    #[test]
    fn a_package_needs_a_library_or_an_l2_package_with_files() {
        let root = TempDir::new("empty");
        let pair = key_pair(1);
        let keys = [public(&pair)];
        let error = data_hub(&pair, serde_json::json!({"abi": 1}))
            .prepare(root.path(), DownloadPolicy::Missing, &keys)
            .unwrap_err();
        assert!(
            error.contains("neither a library nor an L2 package"),
            "{error}"
        );
        let root = TempDir::new("empty-dir");
        let error = data_hub(
            &pair,
            serde_json::json!({"abi": 1, "l2_packages": {"injection": "other"}}),
        )
        .prepare(root.path(), DownloadPolicy::Missing, &keys)
        .unwrap_err();
        assert!(error.contains("lists no file"), "{error}");
    }

    #[test]
    fn the_compiled_in_key_is_a_valid_ed25519_key() {
        assert_eq!(TRUSTED_KEYS.len(), 1);
        assert_eq!(
            hex(&TRUSTED_KEYS[0]),
            "806f4d424b54c3676746d1dc90a2ea2e1da5b32b01cbdda9b37223aa83040cdc"
        );
    }
}
