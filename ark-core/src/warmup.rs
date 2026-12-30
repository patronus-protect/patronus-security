//! Explicit asset preparation and one-time runtime warmup. Scanning stays offline.
use crate::{ScanError, Scanner, ScannerConfig, SecurityCategory};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Cat, the K26 shell-risk release: one `cat-shell` block file.
pub const SHELL_MODEL: &str = "cat-shell-risk-commander";
pub const SHELL_REPOSITORY: &str = "patronus-studio/cat-shell-risk-commander";
pub const SHELL_REVISION: &str = "36b4ce88fe3822a11f4d01f6aef7842dfc69c692";
/// sha256 of [`SHELL_REVISION`]'s `block.safetensors`, the one file Cat
/// loads: any changed byte is a refused block.
pub const SHELL_BLOCK_SHA256: &str =
    "062227b43c0d43a0fc73b493c629c755dfa3e05aafd229cdd381ec7fe6361c47";

/// Husky, the tool-call release: one `tool-call` block file.
pub const TOOL_MODEL: &str = "husky-tool-call-commander";
pub const TOOL_REPOSITORY: &str = "patronus-studio/husky-tool-call-commander";
pub const TOOL_REVISION: &str = "d8385890ce470da9f33cc1d17a4a4340f3b204b7";
/// sha256 of [`TOOL_REVISION`]'s `block.safetensors`, the one file Husky
/// loads: any changed byte is a refused block.
pub const TOOL_BLOCK_SHA256: &str =
    "0131ed5930a7f1113cbf3be23e7180a347856a4d7f048455ee27676d909f1c46";

/// Orca Sonar Commander, the routing L1 model: one `orca-sonar` block file.
pub const ORCA_MODEL: &str = "orca-sonar-commander";
pub const ORCA_REPOSITORY: &str = "patronus-studio/orca-sonar-commander";
pub const ORCA_REVISION: &str = "b2b711437a70ef9fef41954a5d81d4b227e0f6b3";
/// sha256 of [`ORCA_REVISION`]'s `block.safetensors`, the one file Orca
/// loads: any changed byte is a refused block.
pub const ORCA_BLOCK_SHA256: &str =
    "e85285403bd6bcfc45441059a3ea8dd1c6a66981e331e2857247ae633f5f0b4a";

/// The file name of a block in its release repository.
pub const BLOCK_FILE: &str = "block.safetensors";
/// The release's `config.json` next to the block: it names the block and
/// lists the sha256 of its files. Fetched with every block download (the Hub
/// counts downloads by it) and checked against the compiled-in pin, which
/// stays the trust anchor.
pub const BLOCK_CONFIG_FILE: &str = "config.json";

/// A pinned block release on the Hugging Face Hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRelease {
    /// Name in logs and errors (`Cat`, `Husky`).
    pub label: &'static str,
    /// The block type in its metadata and `config.json` (`cat-shell`, `tool-call`).
    pub kind: &'static str,
    pub repository: &'static str,
    pub revision: &'static str,
    /// sha256 of the release's `block.safetensors`.
    pub sha256: &'static str,
    /// The category whose `download_categories` entry gates the download;
    /// `None` for a model of no category (Orca), which `download` alone gates.
    pub category: Option<SecurityCategory>,
}

/// Cat's pinned block.
pub const SHELL_BLOCK: BlockRelease = BlockRelease {
    label: "Cat",
    kind: "cat-shell",
    repository: SHELL_REPOSITORY,
    revision: SHELL_REVISION,
    sha256: SHELL_BLOCK_SHA256,
    category: Some(SecurityCategory::ShellCommand),
};

/// Husky's pinned block.
pub const TOOL_BLOCK: BlockRelease = BlockRelease {
    label: "Husky",
    kind: "tool-call",
    repository: TOOL_REPOSITORY,
    revision: TOOL_REVISION,
    sha256: TOOL_BLOCK_SHA256,
    category: Some(SecurityCategory::ToolCall),
};

/// Orca's pinned block.
pub const ORCA_BLOCK: BlockRelease = BlockRelease {
    label: "Orca",
    kind: "orca-sonar",
    repository: ORCA_REPOSITORY,
    revision: ORCA_REVISION,
    sha256: ORCA_BLOCK_SHA256,
    category: None,
};

/// An explicit bundle directory or block file, else `layout` below the model
/// cache root: `root` when given, else [`default_cache_root`]. Every bundle
/// or block a config does not place explicitly lives below this one root.
pub fn bundle_dir_or_default(
    explicit: Option<&Path>,
    root: Option<&Path>,
    layout: impl FnOnce(&Path) -> PathBuf,
) -> Result<PathBuf, ScanError> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Some(root) = root {
        return Ok(layout(root));
    }
    #[cfg(feature = "download")]
    if let Some(root) = default_cache_root() {
        return Ok(layout(&root));
    }
    Err(ScanError::Config(
        "no bundle_dir or block_path and no model cache root: set one of them or cache_root".into(),
    ))
}

/// The model cache root: `root` when given, else [`default_cache_root`].
pub fn model_cache_root(root: Option<&Path>) -> Result<PathBuf, ScanError> {
    bundle_dir_or_default(None, root, Path::to_path_buf)
}

/// The model cache root when the caller names none: `<user cache>/patronus_ark`.
/// Core and ARK keep every model they share once below this root.
#[cfg(feature = "download")]
pub fn default_cache_root() -> Option<PathBuf> {
    user_cache_dir(|key| std::env::var_os(key), home::home_dir())
        .map(|dir| dir.join("patronus_ark"))
}

/// The platform's user cache directory: `%LOCALAPPDATA%` on Windows,
/// `~/Library/Caches` on macOS, else an absolute `$XDG_CACHE_HOME` or
/// `~/.cache`.
#[cfg(feature = "download")]
fn user_cache_dir(
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    if cfg!(windows) {
        env("LOCALAPPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        home.map(|home| join_relative(&home, "Library/Caches"))
    } else {
        env("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .or_else(|| home.map(|home| home.join(".cache")))
    }
}

/// Cat's block file below a model cache root. Core's prepare functions and ARK use
/// this one layout, so a root holds each shared model once.
pub fn shell_block_path(root: &Path) -> PathBuf {
    join_relative(root, "shell_command/cat_shell_risk_commander").join(BLOCK_FILE)
}

/// Husky's block file below a model cache root.
pub fn tool_block_path(root: &Path) -> PathBuf {
    join_relative(root, "tool_call/husky_tool_call_commander").join(BLOCK_FILE)
}

/// Orca's block file below a model cache root.
pub fn orca_block_path(root: &Path) -> PathBuf {
    join_relative(root, "routing/orca_sonar_commander").join(BLOCK_FILE)
}

/// `relative`, a `/`-separated cache layout path, below `root`. Joined one segment at
/// a time, so the result uses the platform's separator (`\` on Windows) throughout.
pub(crate) fn join_relative(root: &Path, relative: &str) -> PathBuf {
    relative
        .split('/')
        .filter(|segment| !segment.is_empty())
        .fold(root.to_path_buf(), |path, segment| path.join(segment))
}

/// The bundle directory of a Wolf model below a model cache root, one per model.
#[cfg(feature = "wolf")]
pub fn wolf_bundle_dir(root: &Path, model: crate::wolf::WolfModel) -> PathBuf {
    root.join("wolf").join(model.spec().id)
}

/// The bundle directory of Tiger Guard small below a model cache root.
#[cfg(feature = "wolf")]
pub fn tiger_guard_bundle_dir(root: &Path) -> PathBuf {
    root.join("tiger_guard")
        .join(crate::wolf::TIGER_GUARD_SMALL.id)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadPolicy {
    #[default]
    Never,
    Missing,
}
/// How warmup fetches missing model files: [`ScannerConfig`]'s `download`,
/// `download_categories` and `download_timeout_ms` keys
/// ([`ScannerConfig::warmup_options`]). The default is offline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmupOptions {
    pub download: DownloadPolicy,
    /// The categories whose model files may download; unset: every category.
    pub download_categories: Option<Vec<SecurityCategory>>,
    /// Budget for asset lock waiting, downloads and retries; not model construction.
    pub download_timeout_ms: u64,
}
impl Default for WarmupOptions {
    fn default() -> Self {
        ScannerConfig::default().warmup_options()
    }
}
impl WarmupOptions {
    /// The download policy for the model files of `category`.
    pub fn download_for(&self, category: SecurityCategory) -> DownloadPolicy {
        match &self.download_categories {
            Some(categories) if !categories.contains(&category) => DownloadPolicy::Never,
            _ => self.download,
        }
    }

    /// The download policy for `release`'s block: its category's, or
    /// `download` alone for a block of no category.
    pub fn download_for_release(&self, release: &BlockRelease) -> DownloadPolicy {
        release
            .category
            .map_or(self.download, |category| self.download_for(category))
    }

    /// Refuse a zero download time budget.
    pub fn validate(&self) -> Result<(), ScanError> {
        if self.download_timeout_ms == 0 {
            return Err(ScanError::Config(
                "positive download timeout required".into(),
            ));
        }
        Ok(())
    }
}
impl Scanner {
    /// Prepare configured assets under the config's download keys, then
    /// construct one warm scanner used by subsequent scans.
    pub fn warmup(config: ScannerConfig) -> Result<Self, ScanError> {
        prepare_assets(&config)?;
        Self::new(config)
    }
}
/// Prepare model files under the config's download keys without creating a
/// tokenizer, ONNX session or scanner.
pub fn prepare_assets(config: &ScannerConfig) -> Result<(), ScanError> {
    config.validate()?;
    let config = &config.resolved()?;
    let options = &config.warmup_options();
    #[cfg(feature = "wolf")]
    if let Some(wolf) = &config.wolf {
        prepare_wolf_assets(wolf, options)?;
    }
    #[cfg(feature = "wolf")]
    if let Some(tiger) = config.active_tiger_guard() {
        prepare_tiger_guard_assets(tiger, options)?;
    }
    #[cfg(feature = "wolf")]
    if let Some(dynamic_pii) = config.active_dynamic_pii() {
        prepare_mglinerx_assets(
            config.cache_root.as_deref(),
            &dynamic_pii.loaded_experts(),
            options,
        )?;
    }
    // Cat and Husky only while the gates let them run, as the scanner loads them.
    let execution =
        crate::cascade::LayerExecution::with_gates(config.max_level, config.gates.clone());
    let runs = |model| crate::scanner::verdict_gates_open(&execution, model).is_ok();
    if let Some(shell) = config.shell.as_ref().filter(|_| runs(SHELL_MODEL)) {
        prepare_shell_assets(shell, options)?;
    }
    if let Some(tool) = config.tool.as_ref().filter(|_| runs(TOOL_MODEL)) {
        prepare_tool_assets(tool, options)?;
    }
    // Orca only while routing is on and the gates let it run.
    if config.routing.enabled && runs(ORCA_MODEL) {
        prepare_orca_assets(&config.routing, options)?;
    }
    Ok(())
}

/// Whether `config`'s block file is in place and matches its pin.
pub fn shell_assets_present(config: &crate::detectors::shell::ShellConfig) -> bool {
    config
        .path(None)
        .is_ok_and(|path| block_problem(&path, &config.block_sha256, &SHELL_BLOCK).is_none())
}

/// Whether `config`'s block file is in place and matches its pin.
pub fn tool_assets_present(config: &crate::detectors::tool::ToolConfig) -> bool {
    config
        .path(None)
        .is_ok_and(|path| block_problem(&path, &config.block_sha256, &TOOL_BLOCK).is_none())
}

/// Why `path` is not the block `sha256` pins, if it is not.
fn block_problem(path: &Path, sha256: &str, release: &BlockRelease) -> Option<String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => {
            return Some(format!(
                "{} holds no {} block",
                path.display(),
                release.label
            ))
        }
    };
    let actual = crate::detectors::facts_common::bundle::sha256_hex(&bytes);
    (!actual.eq_ignore_ascii_case(sha256)).then(|| {
        format!(
            "{} sha256 {actual} is not the pinned block {sha256}",
            path.display()
        )
    })
}

/// Refuse a release `config.json` that does not name `release`'s block or
/// lists another sha256 for it than the compiled-in pin.
#[cfg(any(feature = "download", test))]
fn check_block_config(bytes: &[u8], release: &BlockRelease) -> Result<(), String> {
    let config: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("{} {BLOCK_CONFIG_FILE}: {error}", release.label))?;
    let field = |key: &str| config.get(key).and_then(serde_json::Value::as_str);
    if field("format") != Some(crate::detectors::facts_common::block::BLOCK_FORMAT)
        || field("block") != Some(release.kind)
    {
        return Err(format!(
            "{} {BLOCK_CONFIG_FILE} does not describe a {} block",
            release.label, release.kind
        ));
    }
    let listed = config
        .pointer(&format!("/files/{BLOCK_FILE}"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if !listed.eq_ignore_ascii_case(release.sha256) {
        return Err(format!(
            "{} {BLOCK_CONFIG_FILE} lists {BLOCK_FILE} sha256 {listed:?}, not the pinned {}",
            release.label, release.sha256
        ));
    }
    Ok(())
}

/// Fetch Cat's pinned block to `config`'s block path unless it already holds
/// the block its pin names; an outdated block is replaced.
pub fn prepare_shell_assets(
    config: &crate::detectors::shell::ShellConfig,
    options: &WarmupOptions,
) -> Result<(), ScanError> {
    prepare_shell_assets_with_progress(config, options, None)
}

/// [`prepare_shell_assets`] reporting `(completed, total)` files.
pub fn prepare_shell_assets_with_progress(
    config: &crate::detectors::shell::ShellConfig,
    options: &WarmupOptions,
    progress: Option<&(dyn Fn(usize, usize) + Send + Sync)>,
) -> Result<(), ScanError> {
    let path = config.path(None).map_err(ScanError::Config)?;
    prepare_block(&path, &config.block_sha256, &SHELL_BLOCK, options, progress)
}

/// Fetch Husky's pinned block to `config`'s block path unless it already
/// holds the block its pin names; an outdated block is replaced.
pub fn prepare_tool_assets(
    config: &crate::detectors::tool::ToolConfig,
    options: &WarmupOptions,
) -> Result<(), ScanError> {
    prepare_tool_assets_with_progress(config, options, None)
}

/// [`prepare_tool_assets`] reporting `(completed, total)` files.
pub fn prepare_tool_assets_with_progress(
    config: &crate::detectors::tool::ToolConfig,
    options: &WarmupOptions,
    progress: Option<&(dyn Fn(usize, usize) + Send + Sync)>,
) -> Result<(), ScanError> {
    let path = config.path(None).map_err(ScanError::Config)?;
    prepare_block(&path, &config.block_sha256, &TOOL_BLOCK, options, progress)
}

/// Fetch Orca's pinned block to `config`'s block path unless it already
/// holds the block its pin names; an outdated block is replaced. `download`
/// alone gates it: Orca belongs to no category.
pub fn prepare_orca_assets(
    config: &crate::detectors::orca::RoutingConfig,
    options: &WarmupOptions,
) -> Result<(), ScanError> {
    let path = config.path(None).map_err(ScanError::Config)?;
    prepare_block(&path, &config.block_sha256, &ORCA_BLOCK, options, None)
}

/// Make `path` the block `sha256` pins: kept when it already is, else
/// `release`'s `config.json` and `block.safetensors` are fetched (the
/// config next to the block) and the block is checked against `sha256`.
/// Progress counts these two files.
fn prepare_block(
    path: &Path,
    sha256: &str,
    release: &BlockRelease,
    options: &WarmupOptions,
    progress: Option<&(dyn Fn(usize, usize) + Send + Sync)>,
) -> Result<(), ScanError> {
    const FILES: usize = 2;
    options.validate()?;
    let Some(problem) = block_problem(path, sha256, release) else {
        if let Some(callback) = progress {
            callback(FILES, FILES);
        }
        return Ok(());
    };
    if options.download_for_release(release) == DownloadPolicy::Never {
        return Err(ScanError::Asset(format!(
            "{problem}; prepare it or enable download=missing"
        )));
    }
    #[cfg(not(feature = "download"))]
    {
        Err(ScanError::Config(
            "asset download requires the Core download feature".into(),
        ))
    }
    #[cfg(feature = "download")]
    {
        use crate::assets::download::{
            download_hf_file_with_options, get_hf_token, DownloadOptions,
        };
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(options.download_timeout_ms);
        let token = get_hf_token();
        let config_path = path.with_file_name(BLOCK_CONFIG_FILE);
        for (done, (file, dest)) in [
            (BLOCK_CONFIG_FILE, &config_path),
            (BLOCK_FILE, &path.to_path_buf()),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(callback) = progress {
                callback(done, FILES);
            }
            let timeout = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| {
                    ScanError::Asset(format!("{} download deadline exceeded", release.label))
                })?;
            download_hf_file_with_options(
                token.as_deref(),
                release.repository,
                release.revision,
                file,
                dest,
                true,
                release.label,
                &DownloadOptions { timeout },
            )
            .map_err(|error| ScanError::Asset(error.to_string()))?;
            if file == BLOCK_CONFIG_FILE {
                let bytes = std::fs::read(dest).map_err(|error| {
                    ScanError::Asset(format!("failed to read {}: {error}", dest.display()))
                })?;
                check_block_config(&bytes, release).map_err(ScanError::Asset)?;
            }
        }
        if let Some(problem) = block_problem(path, sha256, release) {
            return Err(ScanError::Asset(problem));
        }
        if let Some(callback) = progress {
            callback(FILES, FILES);
        }
        Ok(())
    }
}

#[cfg(feature = "wolf")]
mod cache;
#[cfg(feature = "wolf")]
pub use cache::{prepare_wolf_cache, wolf_assets_present};

#[cfg(feature = "wolf")]
pub fn prepare_wolf_assets(
    config: &crate::wolf::WolfConfig,
    options: &WarmupOptions,
) -> Result<(), ScanError> {
    prepare_wolf_assets_with_progress(config, options, None)
}
#[cfg(feature = "wolf")]
pub fn prepare_wolf_assets_with_progress(
    config: &crate::wolf::WolfConfig,
    options: &WarmupOptions,
    progress: Option<&(dyn Fn(usize, usize) + Send + Sync)>,
) -> Result<(), ScanError> {
    config.validate()?;
    prepare_wolf_cache(
        &config.dir(None)?,
        config.model.spec(),
        config.precision,
        options.download_for(SecurityCategory::Injection),
        options,
        progress,
    )?;
    if let Some(root) = config.shared_tokenizer_root()? {
        crate::model_assets::MMBERT_TOKENIZER.prepare(
            &root,
            &crate::model_assets::MMBERT_TOKENIZER_SOURCE,
            &crate::model_assets::PrepareOptions {
                download: options.download_for(SecurityCategory::Injection),
                generate: true,
                progress: None,
            },
        )?;
    }
    Ok(())
}

/// Prepare Tiger Guard's bundle. Its files download under the policy of
/// `toxic_language` or `harmful_content`, whichever allows more.
#[cfg(feature = "wolf")]
pub fn prepare_tiger_guard_assets(
    config: &crate::tiger_guard::TigerGuardConfig,
    options: &WarmupOptions,
) -> Result<(), ScanError> {
    config.validate()?;
    let policy = crate::tiger_guard::CATEGORIES
        .into_iter()
        .map(|category| options.download_for(category))
        .find(|&policy| policy == DownloadPolicy::Missing)
        .unwrap_or(DownloadPolicy::Never);
    prepare_wolf_cache(
        &config.dir(None)?,
        &crate::wolf::TIGER_GUARD_SMALL,
        crate::tiger_guard::TigerGuardConfig::precision(),
        policy,
        options,
        None,
    )
}

/// Prepare mGLiNERx (dynamic PII) with `experts` below the model cache root `root`: its
/// configs, tokenizer and shared graph and the graphs of `experts`, no other expert's
/// ([`crate::mglinerx::files_for`]), downloaded under the policy of `dynamic_pii`.
#[cfg(feature = "wolf")]
pub fn prepare_mglinerx_assets(
    root: Option<&Path>,
    experts: &[String],
    options: &WarmupOptions,
) -> Result<PathBuf, ScanError> {
    crate::mglinerx::MGLINERX.prepare(
        &model_cache_root(root)?,
        &crate::mglinerx::files_for(experts),
        &crate::model_assets::PrepareOptions {
            download: options.download_for(SecurityCategory::DynamicPii),
            generate: true,
            progress: None,
        },
    )
}

#[cfg(test)]
mod tests {
    /// mGLiNERx's prepared files are its shared part and the configured experts' graphs: a
    /// cache that holds those is complete, and one more expert needs its own graphs.
    #[cfg(feature = "download")]
    #[test]
    fn mglinerx_needs_only_the_files_of_the_configured_experts() {
        use crate::mglinerx::{files_for, MGLINERX};
        let root =
            std::env::temp_dir().join(format!("ark-core-mglinerx-files-{}", std::process::id()));
        let dir = MGLINERX.cache_dir(&root);
        for file in files_for(&["A".to_string()]) {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        }
        MGLINERX.mark_current(&dir).unwrap();
        let config = |experts: serde_json::Value| -> super::ScannerConfig {
            serde_json::from_value(serde_json::json!({
                "categories": ["dynamic_pii"],
                "cache_root": root,
                "dynamic_pii": {"labels": ["person"], "experts": experts},
            }))
            .unwrap()
        };
        super::prepare_assets(&config(serde_json::json!(["A"]))).unwrap();
        // A gated-off expert needs no files either.
        let mut gated = config(serde_json::json!(["A", "K"]));
        gated.gates = gated
            .gates
            .with_model(crate::mglinerx::expert_gate("K"), false);
        super::prepare_assets(&gated).unwrap();
        let error = super::prepare_assets(&config(serde_json::json!(["A", "K"]))).unwrap_err();
        assert!(matches!(error, crate::ScanError::Asset(_)), "{error}");
        std::fs::remove_dir_all(root).ok();
    }

    #[cfg(all(feature = "download", unix, not(target_os = "macos")))]
    #[test]
    fn the_cache_root_follows_xdg_and_falls_back_to_home() {
        let home = Some(PathBuf::from("/home/u"));
        let xdg =
            |dir: &'static str| move |key: &str| (key == "XDG_CACHE_HOME").then(|| dir.into());
        assert_eq!(
            super::user_cache_dir(xdg("/x/cache"), home.clone()),
            Some("/x/cache".into())
        );
        assert_eq!(
            super::user_cache_dir(xdg("relative"), home.clone()),
            Some("/home/u/.cache".into())
        );
        assert_eq!(super::user_cache_dir(|_| None, None), None);
    }

    #[cfg(all(feature = "download", target_os = "macos"))]
    #[test]
    fn the_cache_root_is_library_caches_on_macos() {
        let home = Some(PathBuf::from("/Users/u"));
        assert_eq!(
            super::user_cache_dir(|_| None, home),
            Some("/Users/u/Library/Caches".into())
        );
    }
    use super::*;
    // `Path` equality compares components, and Windows parses `/` as a separator, so
    // these compare the raw strings: a `/` left inside a joined path shows up only there.
    #[test]
    fn layout_paths_use_the_platform_separator() {
        let root = Path::new("models");
        assert_eq!(
            shell_block_path(root).as_os_str(),
            root.join("shell_command")
                .join("cat_shell_risk_commander")
                .join(BLOCK_FILE)
                .as_os_str()
        );
        assert_eq!(
            tool_block_path(root).as_os_str(),
            root.join("tool_call")
                .join("husky_tool_call_commander")
                .join(BLOCK_FILE)
                .as_os_str()
        );
        assert_eq!(
            orca_block_path(root).as_os_str(),
            root.join("routing")
                .join("orca_sonar_commander")
                .join(BLOCK_FILE)
                .as_os_str()
        );
        assert_eq!(
            join_relative(root, "a//b/").as_os_str(),
            root.join("a").join("b").as_os_str()
        );
    }
    #[test]
    fn offline_is_default_and_invalid_budget_is_rejected() {
        assert_eq!(WarmupOptions::default().download, DownloadPolicy::Never);
        assert!(prepare_assets(&ScannerConfig {
            download_timeout_ms: 0,
            ..ScannerConfig::default()
        })
        .is_err());
    }
    #[test]
    fn shell_block_is_ready_only_at_its_pin() {
        let root = std::env::temp_dir().join(format!("core-shell-pin-{}", std::process::id()));
        let path = shell_block_path(&root);
        let mut config = crate::detectors::shell::ShellConfig::new(&path);
        assert!(!shell_assets_present(&config));
        let never = WarmupOptions::default();
        let error = prepare_shell_assets(&config, &never)
            .unwrap_err()
            .to_string();
        assert!(error.contains("holds no Cat block"), "{error}");
        config.block_sha256 =
            crate::detectors::shell::testing::write_synthetic_block(&path).unwrap();
        assert!(shell_assets_present(&config));
        prepare_shell_assets(&config, &never).unwrap();
        // A block of another release is outdated, not ready.
        config.block_sha256 = SHELL_BLOCK_SHA256.into();
        assert!(!shell_assets_present(&config));
        let error = prepare_shell_assets(&config, &never)
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not the pinned block"), "{error}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn orca_block_downloads_by_download_alone() {
        let root = std::env::temp_dir().join(format!("core-orca-pin-{}", std::process::id()));
        let config = crate::detectors::orca::RoutingConfig {
            enabled: true,
            block_path: Some(orca_block_path(&root)),
            ..Default::default()
        };
        let error = prepare_orca_assets(&config, &WarmupOptions::default())
            .unwrap_err()
            .to_string();
        assert!(error.contains("holds no Orca block"), "{error}");
        // `download_categories` names categories; Orca has none, so `download` alone gates it.
        let only_shell = WarmupOptions {
            download: DownloadPolicy::Missing,
            download_categories: Some(vec![SecurityCategory::ShellCommand]),
            ..WarmupOptions::default()
        };
        assert_eq!(
            only_shell.download_for_release(&ORCA_BLOCK),
            DownloadPolicy::Missing
        );
        assert_eq!(
            only_shell.download_for_release(&SHELL_BLOCK),
            DownloadPolicy::Missing
        );
        assert_eq!(
            only_shell.download_for_release(&TOOL_BLOCK),
            DownloadPolicy::Never
        );
        assert_eq!(
            WarmupOptions::default().download_for_release(&ORCA_BLOCK),
            DownloadPolicy::Never
        );
        // Routing off: warmup neither needs nor fetches the block.
        prepare_assets(&ScannerConfig {
            cache_root: Some(root.clone()),
            ..ScannerConfig::default()
        })
        .unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn block_config_must_name_the_pinned_block() {
        let config = |block: &str, sha: &str| {
            serde_json::json!({
                "format": "patronus.block/1",
                "block": block,
                "name": SHELL_MODEL,
                "files": {"block.safetensors": sha, "block.py": "00"},
            })
            .to_string()
        };
        check_block_config(
            config("cat-shell", SHELL_BLOCK_SHA256).as_bytes(),
            &SHELL_BLOCK,
        )
        .unwrap();
        let upper = SHELL_BLOCK_SHA256.to_uppercase();
        check_block_config(config("cat-shell", &upper).as_bytes(), &SHELL_BLOCK).unwrap();
        for (bytes, problem) in [
            (config("tool-call", SHELL_BLOCK_SHA256), "does not describe"),
            (config("cat-shell", &"0".repeat(64)), "not the pinned"),
            ("{}".to_string(), "does not describe"),
            ("not json".to_string(), "config.json"),
        ] {
            let error = check_block_config(bytes.as_bytes(), &SHELL_BLOCK).unwrap_err();
            assert!(error.contains(problem), "{error}");
        }
    }

    #[test]
    fn released_pins_are_hex_digests() {
        let hex = |s: &str, len: usize| {
            s.len() == len
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        assert!(hex(SHELL_REVISION, 40) && hex(SHELL_BLOCK_SHA256, 64));
        assert!(hex(TOOL_REVISION, 40) && hex(TOOL_BLOCK_SHA256, 64));
        assert!(hex(ORCA_REVISION, 40) && hex(ORCA_BLOCK_SHA256, 64));
    }

    #[cfg(feature = "wolf")]
    #[test]
    fn each_wolf_model_has_its_own_bundle_dir() {
        let root = Path::new("/models");
        let dirs: std::collections::HashSet<_> = crate::wolf::WolfModel::ALL
            .into_iter()
            .map(|model| wolf_bundle_dir(root, model))
            .collect();
        assert_eq!(dirs.len(), 3);
        assert_eq!(
            wolf_bundle_dir(root, crate::wolf::WolfModel::Small),
            root.join("wolf/wolf-defender-small")
        );
    }
    #[test]
    fn native_warmup_needs_no_assets_or_downloads() {
        let mut scanner = Scanner::warmup(ScannerConfig {
            download: DownloadPolicy::Missing,
            ..ScannerConfig::default()
        })
        .unwrap();
        assert!(scanner.scan("Meeting agenda.").is_ok());
    }
    #[test]
    fn download_keys_are_config_keys_applied_per_category() {
        let config: ScannerConfig = serde_json::from_value(serde_json::json!({
            "download": "missing",
            "download_categories": ["shell_command"],
            "download_timeout_ms": 1000,
        }))
        .unwrap();
        let options = config.warmup_options();
        assert_eq!(options.download_timeout_ms, 1000);
        assert_eq!(
            options.download_for(SecurityCategory::ShellCommand),
            DownloadPolicy::Missing
        );
        assert_eq!(
            options.download_for(SecurityCategory::Injection),
            DownloadPolicy::Never
        );
        assert_eq!(
            ScannerConfig::default()
                .warmup_options()
                .download_for(SecurityCategory::ShellCommand),
            DownloadPolicy::Never
        );
    }
}
