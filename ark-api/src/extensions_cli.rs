//! `ark-api extensions status|update|rollback`: show the licensed extensions a worker runs, move
//! them to the revisions tagged `stable`, those of an offline bundle or given ones, and back. An
//! update verifies every package before it pins it in the lock next to the licence, then
//! restarts the worker; the config is never changed.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Subcommand;
use patronus_ark::extensions::licence::{self, LicenceState};
use patronus_ark::extensions::lock::{self, Lock};
use patronus_ark::extensions::{self, package, ExtensionConfig};
use patronus_ark_core::warmup::{model_cache_root, DownloadPolicy, WarmupOptions};
use serde_json::json;

use crate::shutdown::RestartArgs;
use ark_api::config::Config;

#[derive(Subcommand)]
pub enum ExtensionsCommand {
    /// Print each configured extension: the revision it runs, the configured one, the one
    /// before the last update, and whether its files are here and verify.
    Status,
    /// Move the extensions to the revisions tagged `stable` in their repositories (online, with
    /// HF_TOKEN), of an offline bundle (--from) or to given ones (--to), verify them, pin them
    /// and restart.
    Update {
        /// A revision for one repository, `owner/name=revision`; repeatable.
        #[arg(long, value_name = "REPO=REVISION", conflicts_with = "from")]
        to: Vec<String>,
        /// An unpacked offline bundle: its `extensions/` directory holds one revision of each
        /// repository it updates.
        #[arg(long, value_name = "DIR")]
        from: Option<PathBuf>,
        #[command(flatten)]
        restart: RestartArgs,
    },
    /// Return to the revisions that ran before the last update; their files are still here.
    Rollback {
        #[command(flatten)]
        restart: RestartArgs,
    },
}

/// Where the command works: the config's extensions as the file names them and as they run.
struct Deployment {
    file: Vec<ExtensionConfig>,
    running: Vec<ExtensionConfig>,
    lock: Option<Lock>,
    licence_file: PathBuf,
    root: PathBuf,
    download_timeout_ms: u64,
}

pub fn run(config: &Path, command: ExtensionsCommand) -> Result<(), String> {
    let mut config = Config::load(config).map_err(|error| error.to_string())?;
    let file = config.gateway.extensions.clone();
    let lock = config
        .apply_extension_lock()
        .map_err(|error| error.to_string())?;
    let deployment = Deployment {
        file,
        running: config.gateway.extensions.clone(),
        lock,
        licence_file: config
            .gateway
            .licence_file
            .clone()
            .ok_or("the config names no licence_file")?,
        root: model_cache_root(config.gateway.core.cache_root.as_deref())
            .map_err(|error| error.to_string())?,
        download_timeout_ms: config.gateway.core.warmup_options().download_timeout_ms,
    };
    let report = match command {
        ExtensionsCommand::Status => deployment.status(),
        ExtensionsCommand::Update { to, from, restart } => {
            let (targets, download) = match from {
                Some(bundle) => (
                    unpack(&bundle, &deployment.running, &deployment.root)?,
                    DownloadPolicy::Never,
                ),
                None if !to.is_empty() => (parse_targets(&to)?, DownloadPolicy::Missing),
                None => {
                    let timeout = Duration::from_millis(deployment.download_timeout_ms);
                    let stable = deployment
                        .running
                        .iter()
                        .map(|config| {
                            let commit =
                                extensions::hub_commit(&config.repo, lock::STABLE_TAG, timeout)?;
                            Ok((config.repo.clone(), commit))
                        })
                        .collect::<Result<_, String>>()?;
                    (stable, DownloadPolicy::Missing)
                }
            };
            deployment.move_to(&targets, download, &restart)?
        }
        ExtensionsCommand::Rollback { restart } => {
            let previous = deployment
                .lock
                .as_ref()
                .map(|lock| lock.previous.clone())
                .filter(|previous| !previous.is_empty())
                .ok_or("there is no update to roll back")?;
            deployment.move_to(&previous, DownloadPolicy::Never, &restart)?
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("a JSON value prints")
    );
    Ok(())
}

impl Deployment {
    fn status(&self) -> serde_json::Value {
        let keys = package::trusted_keys();
        let extensions: Vec<_> = self
            .running
            .iter()
            .zip(&self.file)
            .map(|(running, configured)| {
                let verified = package::prepare(
                    running,
                    &self.root,
                    DownloadPolicy::Never,
                    &keys,
                    &|_, _| Err("not fetched".into()),
                );
                json!({
                    "repo": running.repo,
                    "revision": running.revision,
                    "configured": configured.revision,
                    "previous": self.lock.as_ref().and_then(|lock| lock.previous.get(&running.repo)),
                    "ready": verified.is_ok(),
                    "error": verified.err(),
                })
            })
            .collect();
        json!({"extensions": extensions})
    }

    /// Move the running extensions to `targets`: fetch them as `download` allows, verify them
    /// under the licence, pin them and restart the worker. Nothing changes when one fails.
    fn move_to(
        &self,
        targets: &BTreeMap<String, String>,
        download: DownloadPolicy,
        restart: &RestartArgs,
    ) -> Result<serde_json::Value, String> {
        let Some(lock) = Lock::moved(&self.file, &self.running, targets) else {
            return Ok(json!({"updated": false, "revisions": revisions(&self.running)}));
        };
        let held = licence::read(&self.licence_file, &package::trusted_keys())?;
        if held.state(licence::today()) == LicenceState::Expired {
            return Err(format!(
                "the licence of {} ended on {}: install a new one first (ark-api licence install)",
                held.customer,
                held.expires.as_deref().unwrap_or_default()
            ));
        }
        let mut next = self.file.clone();
        lock.apply(&mut next);
        extensions::prepare(
            &next,
            Some(&self.licence_file),
            &self.root,
            &WarmupOptions {
                download,
                download_timeout_ms: self.download_timeout_ms,
                ..WarmupOptions::default()
            },
        )?;
        lock.write(&lock::lock_path(&self.licence_file))?;
        Ok(json!({
            "updated": true,
            "from": lock.previous,
            "to": lock.pins,
            "restarted": restart.restart()?,
        }))
    }
}

fn revisions(configs: &[ExtensionConfig]) -> BTreeMap<&str, &str> {
    configs
        .iter()
        .map(|config| (config.repo.as_str(), config.revision.as_str()))
        .collect()
}

/// `owner/name=revision` arguments as repository to revision.
fn parse_targets(arguments: &[String]) -> Result<BTreeMap<String, String>, String> {
    arguments
        .iter()
        .map(|argument| {
            argument
                .split_once('=')
                .filter(|(repo, revision)| !repo.is_empty() && !revision.is_empty())
                .map(|(repo, revision)| (repo.to_string(), revision.to_string()))
                .ok_or_else(|| format!("--to {argument:?}: expected owner/name=revision"))
        })
        .collect()
}

/// The revision of each of `configs` that the offline bundle in `bundle` brings (the one
/// directory below its repository in `extensions/`), after copying its packages into the cache
/// below `root`; files already there are kept, and every package verifies before it is pinned.
fn unpack(
    bundle: &Path,
    configs: &[ExtensionConfig],
    root: &Path,
) -> Result<BTreeMap<String, String>, String> {
    let fail = |error: String| format!("bundle {}: {error}", bundle.display());
    let mut targets = BTreeMap::new();
    for config in configs {
        let repo_dir = package::cache_dir(config, bundle)
            .parent()
            .expect("a package directory is below its repository's")
            .to_path_buf();
        let Ok(entries) = std::fs::read_dir(&repo_dir) else {
            continue;
        };
        let revisions: Vec<String> = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        match revisions.as_slice() {
            [revision] => {
                targets.insert(config.repo.clone(), revision.clone());
            }
            [] => {}
            _ => {
                return Err(fail(format!(
                    "{} revisions of {}; a bundle brings one",
                    revisions.len(),
                    config.repo
                )))
            }
        }
    }
    if targets.is_empty() {
        return Err(fail("it brings no configured extension".into()));
    }
    copy_missing(&bundle.join("extensions"), &root.join("extensions"))
        .map_err(|error| fail(error.to_string()))?;
    Ok(targets)
}

fn copy_missing(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_missing(&entry.path(), &target)?;
        } else if kind.is_file() && !target.exists() {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_ark::extensions::licence::write_test_licence;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const REPO: &str = "patronus-test/data-only";

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn dir(name: &str) -> Dir {
        let path = std::env::temp_dir().join(format!(
            "ark_api_extensions_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    fn signer() -> Ed25519KeyPair {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[61; 32]).unwrap();
        package::trust_test_key(pair.public_key().as_ref().try_into().unwrap());
        pair
    }

    fn config(revision: &str) -> ExtensionConfig {
        ExtensionConfig {
            repo: REPO.into(),
            revision: revision.into(),
            options: serde_json::Value::Null,
        }
    }

    /// A data-only package of `REPO` at `revision`, cached below `root`.
    fn package(root: &Path, pair: &Ed25519KeyPair, revision: &str) {
        let manifest = json!({"abi": 1, "l2_packages": {"injection": "l2"}}).to_string();
        package::write_test_package(
            &config(revision),
            root,
            pair,
            &[
                ("extension.json", manifest.as_bytes()),
                ("l2/manifest.json", b"{}"),
                ("l2/exits/0.onnx", revision.as_bytes()),
            ],
        );
    }

    fn deployment(root: &Path, pair: &Ed25519KeyPair, expires: Option<&str>) -> Deployment {
        let licence_dir = root.join("licence");
        std::fs::create_dir_all(&licence_dir).unwrap();
        Deployment {
            file: vec![config("r1")],
            running: vec![config("r1")],
            lock: None,
            licence_file: write_test_licence(&licence_dir, pair, &[REPO], expires),
            root: root.join("cache"),
            download_timeout_ms: 1_000,
        }
    }

    fn no_restart() -> RestartArgs {
        RestartArgs {
            no_restart: true,
            pid: 1,
        }
    }

    #[test]
    fn an_update_pins_a_verified_revision_and_a_rollback_returns() {
        let root = dir("update");
        let pair = signer();
        let mut deployment = deployment(&root.0, &pair, None);
        package(&deployment.root, &pair, "r1");
        package(&deployment.root, &pair, "r2");

        let targets = parse_targets(&[format!("{REPO}=r2")]).unwrap();
        let report = deployment
            .move_to(&targets, DownloadPolicy::Never, &no_restart())
            .unwrap();
        assert_eq!(report["updated"], true);
        assert_eq!(report["to"][REPO], "r2");
        let lock = Lock::read(&lock::lock_path(&deployment.licence_file))
            .unwrap()
            .unwrap();
        assert_eq!(lock.pins[REPO], "r2");
        assert_eq!(lock.previous[REPO], "r1");

        // The worker would now run r2; the same target again changes nothing.
        lock.apply(&mut deployment.running);
        deployment.lock = Some(lock.clone());
        let report = deployment
            .move_to(&targets, DownloadPolicy::Never, &no_restart())
            .unwrap();
        assert_eq!(report["updated"], false);
        let status = deployment.status();
        assert_eq!(status["extensions"][0]["revision"], "r2");
        assert_eq!(status["extensions"][0]["configured"], "r1");
        assert_eq!(status["extensions"][0]["ready"], true);

        // A second update verifies its own revision, not the one running.
        let absent = parse_targets(&[format!("{REPO}=r3")]).unwrap();
        assert!(deployment
            .move_to(&absent, DownloadPolicy::Never, &no_restart())
            .is_err());
        package(&deployment.root, &pair, "r3");
        let report = deployment
            .move_to(&absent, DownloadPolicy::Never, &no_restart())
            .unwrap();
        assert_eq!(report["from"][REPO], "r2");
        assert_eq!(report["to"][REPO], "r3");

        let report = deployment
            .move_to(&lock.previous, DownloadPolicy::Never, &no_restart())
            .unwrap();
        assert_eq!(report["to"][REPO], "r1");
    }

    #[test]
    fn a_missing_or_unverified_revision_and_an_ended_licence_change_nothing() {
        let root = dir("refuse");
        let pair = signer();
        let deployment = deployment(&root.0, &pair, None);
        package(&deployment.root, &pair, "r1");
        let lock_file = lock::lock_path(&deployment.licence_file);

        let missing = parse_targets(&[format!("{REPO}=r9")]).unwrap();
        assert!(deployment
            .move_to(&missing, DownloadPolicy::Never, &no_restart())
            .is_err());

        let foreign = Ed25519KeyPair::from_seed_unchecked(&[62; 32]).unwrap();
        package(&deployment.root, &foreign, "r3");
        let unsigned = parse_targets(&[format!("{REPO}=r3")]).unwrap();
        let error = deployment
            .move_to(&unsigned, DownloadPolicy::Never, &no_restart())
            .unwrap_err();
        assert!(error.contains("not signed by a trusted key"), "{error}");
        assert!(!lock_file.exists());

        let ended = self::deployment(&root.0, &pair, Some("2020-01-31"));
        let error = ended
            .move_to(&missing, DownloadPolicy::Never, &no_restart())
            .unwrap_err();
        assert!(error.contains("ended on 2020-01-31"), "{error}");
    }

    #[test]
    fn a_bundle_brings_its_revision_and_keeps_files_already_here() {
        let root = dir("bundle");
        let pair = signer();
        let bundle = root.0.join("bundle");
        package(&bundle, &pair, "r2");
        let cache = root.0.join("cache");
        package(&cache, &pair, "r1");
        let kept = package::cache_dir(&config("r1"), &cache).join("l2/exits/0.onnx");

        let targets = unpack(&bundle, &[config("r1")], &cache).unwrap();
        assert_eq!(targets[REPO], "r2");
        assert!(package::cache_dir(&config("r2"), &cache)
            .join("extension.json")
            .exists());

        // A second revision in the bundle is refused; the bundle's copy of r1 never replaces
        // the cached one.
        let stale = package::cache_dir(&config("r1"), &bundle).join("l2/exits/0.onnx");
        std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
        std::fs::write(&stale, b"changed").unwrap();
        let error = unpack(&bundle, &[config("r1")], &cache).unwrap_err();
        assert!(error.contains("2 revisions"), "{error}");
        copy_missing(&bundle.join("extensions"), &cache.join("extensions")).unwrap();
        assert_eq!(std::fs::read(kept).unwrap(), b"r1");

        let other = ExtensionConfig {
            repo: "patronus-test/other".into(),
            ..config("r1")
        };
        assert!(unpack(&bundle, &[other], &cache).is_err());

        assert!(parse_targets(&["no-revision".into()]).is_err());
        assert!(parse_targets(&[format!("{REPO}=")]).is_err());
    }
}
