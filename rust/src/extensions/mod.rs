// SPDX-License-Identifier: AGPL-3.0-only
//! Extensions: signed shared libraries Ark fetches from pinned Hugging Face repositories and
//! loads through one fixed C interface (`patronus_ark_extension_abi`, version 1). Ark reads
//! nothing of an extension but its interface: the config's `options` pass through unread, and
//! an extension serves one or more hooks:
//!
//! - `text_selection`: which parts of a text the model-backed levels (L2 and L3) read.
//! - `session_execution`: an ONNX Runtime plugin execution provider for Ark's L3 sessions.
//!
//! Before anything loads, a signed licence that has not expired must cover each repository
//! ([`licence`]), the package's signed digest list must verify against a trusted key and every
//! file must match its digest ([`package`]). Under an expired licence no extension loads and Ark
//! runs on without them. Each hook is served by at most one configured extension. Updates come
//! to the revision tagged `stable` in their repository, pinned in a lock file next to the licence
//! ([`lock`]).
mod library;
pub mod licence;
pub mod lock;
pub mod package;

use std::path::Path;
use std::time::{Duration, Instant};

use patronus_ark_core::warmup::WarmupOptions;
use serde::{Deserialize, Serialize};

pub use library::{ExtensionDescription, LoadedExtension, SessionExecution};
pub use licence::Licence;
pub use patronus_ark_extension_abi::{HOOK_SESSION_EXECUTION, HOOK_TEXT_SELECTION};

/// One configured extension (`extensions` in the gateway config).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionConfig {
    /// The Hugging Face repository, `owner/name`.
    pub repo: String,
    /// The pinned revision: a commit, tag or branch name.
    pub revision: String,
    /// Passed to the extension unread.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub options: serde_json::Value,
}

impl ExtensionConfig {
    /// Refuse a repository that is not `owner/name` and a revision that is not one path
    /// segment: both name the cache directory.
    pub fn validate(&self) -> Result<(), String> {
        let segment = |value: &str| {
            !value.is_empty()
                && value != "."
                && value != ".."
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        let repo_ok = self
            .repo
            .split_once('/')
            .is_some_and(|(owner, name)| segment(owner) && segment(name));
        if !repo_ok {
            return Err(format!(
                "extensions: repo {:?} is not owner/name",
                self.repo
            ));
        }
        if !segment(&self.revision) {
            return Err(format!(
                "extensions: revision {:?} of {} is not a commit, tag or branch name",
                self.revision, self.repo
            ));
        }
        Ok(())
    }
}

/// Validate `configs`: each valid, no repository twice.
pub fn validate(configs: &[ExtensionConfig]) -> Result<(), String> {
    for (index, config) in configs.iter().enumerate() {
        config.validate()?;
        if configs[..index]
            .iter()
            .any(|earlier| earlier.repo == config.repo)
        {
            return Err(format!("extensions: {} is configured twice", config.repo));
        }
    }
    Ok(())
}

/// The verified licence and packages of the configured extensions ([`prepare`]).
#[derive(Debug, Default)]
pub struct Prepared {
    licence: Option<Licence>,
    packages: Vec<package::VerifiedPackage>,
}

/// Verify the licence at `licence_file`, then fetch (as `download` allows, within its
/// `download_timeout_ms` for all of them) and verify the packages of `configs` below the model
/// cache `root`, without loading them. Extensions need a licence that covers each repository;
/// nothing is fetched for one it does not cover.
pub fn prepare(
    configs: &[ExtensionConfig],
    licence_file: Option<&Path>,
    root: &Path,
    download: &WarmupOptions,
) -> Result<Prepared, String> {
    let keys = package::trusted_keys();
    let licence = licence_file
        .map(|path| licence::read(path, &keys))
        .transpose()?;
    if !configs.is_empty() {
        let Some(licence) = &licence else {
            return Err("extensions need a licence_file".into());
        };
        if let Some(config) = configs.iter().find(|config| !licence.covers(&config.repo)) {
            return Err(format!(
                "extension {}: the licence of {} does not cover it",
                config.repo, licence.customer
            ));
        }
    }
    let today = licence::today();
    if let Some(expired) = licence
        .as_ref()
        .filter(|held| held.state(today) == licence::LicenceState::Expired)
    {
        if !configs.is_empty() {
            log::warn!(
                "the licence of {} ended after {}: its extensions do not load, Ark's own modules run",
                expired.customer,
                expired.expires.as_deref().unwrap_or_default()
            );
        }
        return Ok(Prepared {
            licence,
            packages: Vec::new(),
        });
    }
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(download.download_timeout_ms))
        .ok_or("extensions: the download timeout overflows the clock")?;
    let packages = configs
        .iter()
        .map(|config| {
            package::prepare(config, root, download.download, &keys, &|relative, dest| {
                hub_fetch(config, relative, dest, deadline)
            })
        })
        .collect::<Result<_, _>>()?;
    let prepared = Prepared { licence, packages };
    for package in &prepared.packages {
        for category in package.manifest.l2_packages.keys() {
            let providers = prepared
                .packages
                .iter()
                .filter(|other| other.manifest.l2_packages.contains_key(category))
                .count();
            if providers > 1 {
                return Err(format!(
                    "extensions: {providers} packages provide the {category} L2 package; configure one"
                ));
            }
        }
    }
    Ok(prepared)
}

impl Prepared {
    /// The directory of the verified L2 package a configured package provides for `category`.
    pub fn l2_package(&self, category: &str) -> Option<std::path::PathBuf> {
        self.packages
            .iter()
            .find_map(|package| package.l2_package(category))
    }
}

/// Fetch `relative` of `config`'s repository at its revision before `deadline`, with the
/// Hugging Face token of the environment (`HF_TOKEN` and the usual alternatives).
fn hub_fetch(
    config: &ExtensionConfig,
    relative: &str,
    dest: &Path,
    deadline: Instant,
) -> Result<(), String> {
    use patronus_ark_core::assets::download::{
        download_hf_file_with_options, get_hf_token, DownloadOptions,
    };
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| format!("{relative} did not download: the download deadline passed"))?;
    let token = get_hf_token();
    download_hf_file_with_options(
        token.as_deref().map(str::trim),
        &config.repo,
        &config.revision,
        relative,
        dest,
        true,
        "extension",
        &DownloadOptions { timeout },
    )
    .map(|_| ())
    .map_err(|error| {
        let access = if token.is_none() {
            " (no Hugging Face token is set: HF_TOKEN)"
        } else {
            ""
        };
        format!("{relative} did not download{access}: {error}")
    })
}

/// The commit `revision` (a tag or branch, e.g. [`lock::STABLE_TAG`]) names in `repo`, asked of
/// the Hugging Face API with the token of the environment (`HF_TOKEN`) within `timeout`.
pub fn hub_commit(repo: &str, revision: &str, timeout: Duration) -> Result<String, String> {
    let url = format!("https://huggingface.co/api/models/{repo}/revision/{revision}");
    let mut request = ureq::get(&url).timeout(timeout);
    if let Some(token) = patronus_ark_core::assets::download::get_hf_token() {
        request = request.set("authorization", &format!("Bearer {}", token.trim()));
    }
    let answer: serde_json::Value = request
        .call()
        .map_err(|error| format!("{repo}@{revision}: {error}"))?
        .into_json()
        .map_err(|error| format!("{repo}@{revision}: {error}"))?;
    commit_of(&answer).ok_or_else(|| format!("{repo}@{revision}: the answer names no commit"))
}

/// The full commit hash in a Hugging Face revision answer (`sha`).
fn commit_of(answer: &serde_json::Value) -> Option<String> {
    answer["sha"]
        .as_str()
        .filter(|sha| sha.len() == 40 && sha.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(str::to_string)
}

/// The loaded extensions of a gateway.
#[derive(Debug, Default)]
pub struct Extensions {
    licence: Option<Licence>,
    /// The repositories of every verified package in use, data-only packages included.
    active: Vec<String>,
    loaded: Vec<LoadedExtension>,
}

impl Extensions {
    /// Load `configs` from what [`prepare`] verified for them.
    pub fn load_prepared(configs: &[ExtensionConfig], prepared: Prepared) -> Result<Self, String> {
        let active = configs
            .iter()
            .take(prepared.packages.len())
            .map(|config| config.repo.clone())
            .collect();
        // A package of data only has no library to load.
        let loaded = configs
            .iter()
            .zip(prepared.packages)
            .filter(|(_, package)| package.library.is_some())
            .map(|(config, package)| {
                LoadedExtension::load(package, &config.options)
                    .map_err(|error| format!("extension {}: {error}", config.repo))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            licence: prepared.licence,
            active,
            ..Self::from_loaded(loaded)?
        })
    }

    /// `loaded`, refused when two of them serve the same hook.
    pub(crate) fn from_loaded(loaded: Vec<LoadedExtension>) -> Result<Self, String> {
        for hook in [HOOK_TEXT_SELECTION, HOOK_SESSION_EXECUTION] {
            let serving = loaded
                .iter()
                .filter(|extension| extension.serves(hook))
                .map(|extension| extension.description().name.as_str())
                .collect::<Vec<_>>();
            if serving.len() > 1 {
                return Err(format!(
                    "extensions: {} all serve {hook}; configure one",
                    serving.join(", ")
                ));
            }
        }
        Ok(Self {
            licence: None,
            active: Vec::new(),
            loaded,
        })
    }

    /// The verified licence, if the config names one.
    pub fn licence(&self) -> Option<&Licence> {
        self.licence.as_ref()
    }

    /// The repositories whose packages are in use, in config order: none under an expired
    /// licence.
    pub fn active_repos(&self) -> &[String] {
        &self.active
    }

    /// The loaded extensions' descriptions, in config order.
    pub fn descriptions(&self) -> impl Iterator<Item = &ExtensionDescription> {
        self.loaded.iter().map(LoadedExtension::description)
    }

    /// Make the plugin execution provider the `session_execution` extension names, if one does,
    /// the process's provider for Ark's L3 sessions (Wolf, alone or cut into segments), before
    /// the first of them builds. `PATRONUS_ORT_EP_LIBRARY` still wins over it.
    pub fn configure_session_execution(&self) -> Result<(), String> {
        let Some(extension) = self.serving(HOOK_SESSION_EXECUTION) else {
            return Ok(());
        };
        let name = &extension.description().name;
        let Some(execution) = extension
            .session_execution()
            .map_err(|error| format!("extension {name}: {error}"))?
        else {
            return Ok(());
        };
        log::info!(
            "extension {name}: L3 sessions run on the plugin execution provider {}",
            execution.provider
        );
        patronus_ark_core::onnx::configure_plugin_ep(patronus_ark_core::onnx::PluginEp {
            library: execution.library,
            name: execution.provider,
        })
        .map_err(|error| format!("extension {name}: {error}"))
    }

    /// The extension that serves `hook`, if one does.
    pub fn serving(&self, hook: &str) -> Option<&LoadedExtension> {
        self.loaded.iter().find(|extension| extension.serves(hook))
    }
}

#[cfg(test)]
pub(crate) mod tests;
