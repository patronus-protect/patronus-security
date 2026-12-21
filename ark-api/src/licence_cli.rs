//! `ark-api licence show` and `ark-api licence install <file>`: read the licence the config
//! names (`licence_file`), and replace it with a new one after checking it the way the worker
//! will, then restart the running worker so that it loads under the new one.
use std::path::{Path, PathBuf};

use clap::Subcommand;
use patronus_ark::extensions::licence::{self, Licence};
use patronus_ark::extensions::package;
use serde_json::json;

use crate::shutdown::EXIT_RESTART;
use ark_api::config::Config;

#[derive(Subcommand)]
pub enum LicenceCommand {
    /// Print the installed licence: customer, repositories, end date and state.
    Show,
    /// Check a new licence and install it in place of the one the config names, then restart
    /// the running worker.
    Install {
        /// The signed licence file to install.
        file: PathBuf,
        /// Only install it; the worker loads it at its next start.
        #[arg(long)]
        no_restart: bool,
        /// The process id of the running worker (1 inside the ark-api container).
        #[arg(long, default_value_t = 1)]
        pid: i32,
    },
}

pub fn run(config: &Path, command: LicenceCommand) -> Result<(), String> {
    let config = Config::load(config).map_err(|error| error.to_string())?;
    let target = config
        .gateway
        .licence_file
        .clone()
        .ok_or("the config names no licence_file")?;
    let report = match command {
        LicenceCommand::Show => describe(&target, &read(&target)?),
        LicenceCommand::Install {
            file,
            no_restart,
            pid,
        } => {
            let repos: Vec<&str> = config
                .gateway
                .extensions
                .iter()
                .map(|extension| extension.repo.as_str())
                .collect();
            let licence = install(&file, &target, &repos, licence::today())?;
            let mut report = describe(&target, &licence);
            report["restarted"] = json!(!no_restart && restart(pid)?);
            report
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("a JSON value prints")
    );
    Ok(())
}

fn read(path: &Path) -> Result<Licence, String> {
    licence::read(path, &package::trusted_keys())
}

fn describe(path: &Path, licence: &Licence) -> serde_json::Value {
    let today = licence::today();
    json!({
        "path": path,
        "customer": licence.customer,
        "repos": licence.repos,
        "issued": licence.issued,
        "expires": licence.expires,
        "days_left": licence.days_left(today),
        "state": licence.state(today),
    })
}

/// Check `file` as the worker would on `today` (signed by a trusted key, not ended, covering
/// every configured repository in `repos`), then put it in place of `target` in one rename.
fn install(file: &Path, target: &Path, repos: &[&str], today: i64) -> Result<Licence, String> {
    let licence = read(file)?;
    if licence.state(today) == licence::LicenceState::Expired {
        return Err(format!(
            "licence {}: it ended on {}",
            file.display(),
            licence.expires.as_deref().unwrap_or_default()
        ));
    }
    let uncovered: Vec<&str> = repos
        .iter()
        .copied()
        .filter(|repo| !licence.covers(repo))
        .collect();
    if !uncovered.is_empty() {
        return Err(format!(
            "licence {}: it does not cover the configured extensions {}",
            file.display(),
            uncovered.join(", ")
        ));
    }
    let staged = target.with_extension("json.new");
    let place = |error: std::io::Error| {
        format!(
            "cannot write {}: {error} (mount its directory writable, e.g. /data/licence)",
            target.display()
        )
    };
    std::fs::copy(file, &staged).map_err(place)?;
    std::fs::rename(&staged, target).map_err(place)?;
    Ok(licence)
}

/// Ask the worker `pid` to restart (`SIGUSR1`): whether it was signalled.
fn restart(pid: i32) -> Result<bool, String> {
    // SAFETY: kill(2) with a plain pid and signal number touches no memory of this process.
    if unsafe { libc::kill(pid, libc::SIGUSR1) } == 0 {
        return Ok(true);
    }
    Err(format!(
        "the licence is installed, but no worker with pid {pid} could be asked to restart ({}): \
         restart it yourself, or pass --pid; it exits with {EXIT_RESTART} for its restart policy",
        std::io::Error::last_os_error()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_ark::extensions::licence::write_test_licence;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn dir(name: &str) -> Dir {
        let path = std::env::temp_dir().join(format!(
            "ark_api_licence_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    fn signer(seed: u8) -> Ed25519KeyPair {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        package::trust_test_key(pair.public_key().as_ref().try_into().unwrap());
        pair
    }

    /// A licence written by `pair` into its own directory below `root`.
    fn write_licence(
        root: &Path,
        name: &str,
        pair: &Ed25519KeyPair,
        expires: Option<&str>,
    ) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        write_test_licence(&dir, pair, &["o/a"], expires)
    }

    #[test]
    fn a_valid_licence_replaces_the_installed_one() {
        let root = dir("install");
        let pair = signer(41);
        let target = write_licence(&root.0, "installed", &pair, Some("2027-01-31"));
        let new = write_licence(&root.0, "new", &pair, Some("2028-01-31"));
        let today = licence::today();
        let installed = install(&new, &target, &["o/a"], today).unwrap();
        assert_eq!(installed.expires.as_deref(), Some("2028-01-31"));
        assert_eq!(
            read(&target).unwrap().expires.as_deref(),
            Some("2028-01-31")
        );
        assert!(!target.with_extension("json.new").exists());
        let report = describe(&target, &installed);
        assert_eq!(report["customer"], "test-customer");
        assert_eq!(report["state"], "valid");
    }

    #[test]
    fn an_ended_foreign_or_too_narrow_licence_leaves_the_installed_one() {
        let root = dir("refuse");
        let pair = signer(42);
        let target = write_licence(&root.0, "installed", &pair, None);
        let before = std::fs::read(&target).unwrap();
        let today = licence::today();

        let ended = write_licence(&root.0, "ended", &pair, Some("2020-01-31"));
        let error = install(&ended, &target, &[], today).unwrap_err();
        assert!(error.contains("ended on 2020-01-31"), "{error}");

        let foreign_pair = Ed25519KeyPair::from_seed_unchecked(&[43; 32]).unwrap();
        let foreign = write_licence(&root.0, "foreign", &foreign_pair, None);
        let error = install(&foreign, &target, &[], today).unwrap_err();
        assert!(error.contains("not signed by a trusted key"), "{error}");

        let narrow = write_licence(&root.0, "narrow", &pair, None);
        let error = install(&narrow, &target, &["o/a", "o/b"], today).unwrap_err();
        assert!(
            error.contains("does not cover the configured extensions o/b"),
            "{error}"
        );

        assert_eq!(std::fs::read(&target).unwrap(), before);
    }

    #[test]
    fn an_unwritable_place_names_the_directory_to_mount() {
        let root = dir("unwritable");
        let pair = signer(44);
        let new = write_licence(&root.0, "new", &pair, None);
        let target = root.0.join("missing-dir/licence.json");
        let error = install(&new, &target, &[], licence::today()).unwrap_err();
        assert!(error.contains("mount its directory writable"), "{error}");
    }

    #[test]
    fn a_missing_worker_is_reported_with_what_to_do() {
        // No process has this pid (pid_max is far below it).
        let error = restart(i32::MAX - 1).unwrap_err();
        assert!(error.contains("restart it yourself"), "{error}");
    }
}
