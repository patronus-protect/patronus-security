//! Updates of licensed extensions without a new config: Patronus publishes the revision of each
//! extension repository it recommends in a signed channel document (`channel.json` in
//! `patronus-studio/patronus-channel`, or in an offline bundle), and a lock file next to the licence pins the
//! revisions a deployment runs, in place of the config's, with the ones it ran before for a
//! rollback.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{package, ExtensionConfig};

/// The Hugging Face repository of the update channel.
const CHANNEL_REPO: &str = "patronus-studio/patronus-channel";
/// The channel document, in `patronus-studio/patronus-channel` and at the top of an offline bundle.
pub const CHANNEL_FILE: &str = "channel.json";
/// The lock file, in the directory of the licence file.
const LOCK_FILE: &str = "extensions.lock.json";

/// The revisions Patronus recommends, per extension repository.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    /// When it was published, `YYYY-MM-DD`.
    pub published: String,
    /// Repository (`owner/name`) to revision.
    pub pins: BTreeMap<String, String>,
}

/// Read the channel document at `path`, refused unless one of `keys` signed it.
pub fn read_channel(path: &Path, keys: &[[u8; 32]]) -> Result<Channel, String> {
    package::read_signed_document(path, keys)
        .map_err(|error| format!("update channel {}: {error}", path.display()))
}

/// Fetch the channel document of `patronus-studio/patronus-channel` into `root` within `timeout` and read it
/// against Patronus' keys.
pub fn fetch_channel(root: &Path, timeout: Duration) -> Result<Channel, String> {
    let config = ExtensionConfig {
        repo: CHANNEL_REPO.into(),
        revision: "main".into(),
        options: serde_json::Value::Null,
    };
    let dest = root.join("extensions").join(CHANNEL_FILE);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or("the update channel: the timeout overflows the clock")?;
    super::hub_fetch(&config, CHANNEL_FILE, &dest, deadline)
        .map_err(|error| format!("update channel {CHANNEL_REPO}: {error}"))?;
    read_channel(&dest, &package::trusted_keys())
}

/// The revisions a deployment runs in place of its config's, and those it ran before. The pins
/// hold only while the config still names the revisions it named when they were written: a new
/// config (a new image) wins over an older update.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    /// Repository to the revision the config named when the lock was written.
    pub config: BTreeMap<String, String>,
    /// Repository to the revision in use.
    pub pins: BTreeMap<String, String>,
    /// Repository to the revision in use before the last update; a rollback returns to them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub previous: BTreeMap<String, String>,
}

/// The lock file of the licence at `licence_file`.
pub fn lock_path(licence_file: &Path) -> PathBuf {
    licence_file.with_file_name(LOCK_FILE)
}

/// Repository to revision of `configs`.
fn revisions(configs: &[ExtensionConfig]) -> BTreeMap<String, String> {
    configs
        .iter()
        .map(|config| (config.repo.clone(), config.revision.clone()))
        .collect()
}

impl Lock {
    /// The lock at `path`; none when there is no file.
    pub fn read(path: &Path) -> Result<Option<Self>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Write the lock to `path` in one rename.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        let staged = path.with_extension("json.new");
        let text = serde_json::to_string_pretty(self).expect("a lock serializes");
        std::fs::write(&staged, text)
            .and_then(|()| std::fs::rename(&staged, path))
            .map_err(|error| format!("cannot write {}: {error}", path.display()))
    }

    /// Run the pinned revision of each of `configs` (as the config names them) that the lock
    /// pins, unless the config has moved since the lock was written; the repositories whose pin
    /// was set aside that way are returned.
    pub fn apply(&self, configs: &mut [ExtensionConfig]) -> Vec<String> {
        let mut set_aside = Vec::new();
        for config in configs {
            let Some(pin) = self.pins.get(&config.repo) else {
                continue;
            };
            if self.config.get(&config.repo) == Some(&config.revision) {
                config.revision.clone_from(pin);
            } else {
                set_aside.push(config.repo.clone());
            }
        }
        set_aside
    }

    /// The lock that moves `running` (the configs as they run now) to `targets` (repository to
    /// revision; repositories that are not configured are left out), for the config that names
    /// `file`; the running revisions become `previous`. None when no revision changes.
    pub fn moved(
        file: &[ExtensionConfig],
        running: &[ExtensionConfig],
        targets: &BTreeMap<String, String>,
    ) -> Option<Self> {
        let current = revisions(running);
        let pins: BTreeMap<String, String> = current
            .iter()
            .map(|(repo, revision)| {
                let target = targets.get(repo).unwrap_or(revision);
                (repo.clone(), target.clone())
            })
            .collect();
        (pins != current).then(|| Self {
            config: revisions(file),
            pins,
            previous: current,
        })
    }
}

/// Write `pins` as a channel document published on `published`, signed by `pair`, to `dir`.
/// Only in test builds; [`package::trust_test_key`] makes `pair` trusted.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn write_test_channel(
    dir: &Path,
    pair: &ring::signature::Ed25519KeyPair,
    published: &str,
    pins: &[(&str, &str)],
) -> PathBuf {
    let pins: BTreeMap<&str, &str> = pins.iter().copied().collect();
    let path = dir.join(CHANNEL_FILE);
    package::write_signed_test_document(
        &path,
        pair,
        &serde_json::json!({"published": published, "pins": pins}),
    );
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn config(repo: &str, revision: &str) -> ExtensionConfig {
        ExtensionConfig {
            repo: repo.into(),
            revision: revision.into(),
            options: serde_json::Value::Null,
        }
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ark_channel_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_channel_reads_only_with_a_trusted_signature() {
        let dir = temp("read");
        let pair = Ed25519KeyPair::from_seed_unchecked(&[51; 32]).unwrap();
        let trusted: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        let path = write_test_channel(&dir, &pair, "2026-12-21", &[("o/a", "r2")]);
        let channel = read_channel(&path, &[trusted]).unwrap();
        assert_eq!(channel.published, "2026-12-21");
        assert_eq!(channel.pins["o/a"], "r2");
        let error = read_channel(&path, &[[9; 32]]).unwrap_err();
        assert!(error.contains("not signed by a trusted key"), "{error}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_move_pins_the_targets_keeps_the_rest_and_remembers_what_ran() {
        let file = [config("o/a", "r1"), config("o/b", "s1")];
        let targets = BTreeMap::from([
            ("o/a".to_string(), "r2".to_string()),
            ("o/unconfigured".to_string(), "x".to_string()),
        ]);
        let lock = Lock::moved(&file, &file, &targets).unwrap();
        assert_eq!(
            lock.pins,
            BTreeMap::from([("o/a".into(), "r2".into()), ("o/b".into(), "s1".into())])
        );
        assert_eq!(lock.previous["o/a"], "r1");
        let same = BTreeMap::from([("o/a".to_string(), "r1".to_string())]);
        assert_eq!(Lock::moved(&file, &file, &same), None);

        let mut running = file.to_vec();
        assert!(lock.apply(&mut running).is_empty());
        assert_eq!(running[0].revision, "r2");
        assert_eq!(running[1].revision, "s1");

        // A rollback moves back to what ran before, for the same config.
        let back = Lock::moved(&file, &running, &lock.previous).unwrap();
        assert_eq!(back.pins["o/a"], "r1");
        assert_eq!(back.previous["o/a"], "r2");
    }

    #[test]
    fn a_config_that_moved_since_the_update_wins_over_its_pin() {
        let file = [config("o/a", "r1")];
        let targets = BTreeMap::from([("o/a".to_string(), "r2".to_string())]);
        let lock = Lock::moved(&file, &file, &targets).unwrap();
        let mut newer_image = [config("o/a", "r3")];
        assert_eq!(lock.apply(&mut newer_image), ["o/a"]);
        assert_eq!(newer_image[0].revision, "r3");
    }

    #[test]
    fn a_lock_round_trips_through_its_file_and_is_none_without_one() {
        let dir = temp("lock");
        let path = lock_path(&dir.join("licence.json"));
        assert_eq!(path, dir.join(LOCK_FILE));
        assert_eq!(Lock::read(&path).unwrap(), None);
        let lock = Lock {
            config: BTreeMap::from([("o/a".into(), "r1".into())]),
            pins: BTreeMap::from([("o/a".into(), "r2".into())]),
            previous: BTreeMap::from([("o/a".into(), "r1".into())]),
        };
        lock.write(&path).unwrap();
        assert_eq!(Lock::read(&path).unwrap(), Some(lock));
        assert!(!path.with_extension("json.new").exists());
        std::fs::write(&path, "{\"config\": {}, \"pins\": {}, \"extra\": 1}").unwrap();
        assert!(Lock::read(&path).is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
