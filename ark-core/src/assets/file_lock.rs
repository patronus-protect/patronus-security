// SPDX-License-Identifier: MIT OR Apache-2.0
//! The one cross-process file lock of the asset caches: `fs2` locks waited on until a deadline.
//! The OS drops a lock when its holder exits, so a lock file left behind by a crash is free.

use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Whether a `try_lock_*` failed only because another holder has the lock.
pub(crate) fn contended(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        || error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
}

/// Locks `file` (exclusive or shared), retrying every few milliseconds until `deadline`.
pub(crate) fn wait(file: &File, exclusive: bool, deadline: Instant) -> io::Result<()> {
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "file lock deadline exceeded")
            })?;
        let result = if exclusive {
            fs2::FileExt::try_lock_exclusive(file)
        } else {
            fs2::FileExt::try_lock_shared(file)
        };
        match result {
            Ok(()) => return Ok(()),
            Err(e) if contended(&e) => std::thread::sleep(left.min(Duration::from_millis(10))),
            Err(e) => return Err(e),
        }
    }
}

/// The exclusive lock of one path. On Unix its holder removes the lock file before it unlocks,
/// so no lock file stays behind; a waiter that locked a file removed meanwhile ([`is_current`])
/// retries on the file now at the path, so two processes never hold one path at once.
/// Elsewhere the lock file stays.
pub(crate) struct PathLock {
    #[cfg(unix)]
    path: PathBuf,
    // Closing it releases the lock.
    _file: File,
}

impl PathLock {
    pub(crate) fn acquire(path: PathBuf, deadline: Instant) -> io::Result<Self> {
        loop {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)?;
            wait(&file, true, deadline)?;
            if is_current(&file, &path)? {
                return Ok(Self {
                    #[cfg(unix)]
                    path,
                    _file: file,
                });
            }
        }
    }
}

#[cfg(unix)]
impl Drop for PathLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether `file` is still the file at `path`: the previous holder may have removed it
/// while this process waited for its lock.
#[cfg(unix)]
fn is_current(file: &File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let held = file.metadata()?;
    match std::fs::metadata(path) {
        Ok(current) => Ok((held.dev(), held.ino()) == (current.dev(), current.ino())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
#[cfg(not(unix))]
fn is_current(_file: &File, _path: &Path) -> io::Result<bool> {
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn lock_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("patronus-file-lock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn a_held_lock_times_out_at_the_deadline() {
        let path = lock_path("held.lock");
        let _held =
            PathLock::acquire(path.clone(), Instant::now() + Duration::from_secs(3)).unwrap();
        let started = Instant::now();
        let error = PathLock::acquire(path, Instant::now() + Duration::from_millis(50))
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_shared_lock_blocks_an_exclusive_one_but_not_another_shared() {
        let path = lock_path("shared.lock");
        let first = File::create(&path).unwrap();
        let second = File::open(&path).unwrap();
        let soon = || Instant::now() + Duration::from_millis(30);
        wait(&first, false, soon()).unwrap();
        wait(&second, false, soon()).unwrap();
        fs2::FileExt::unlock(&second).unwrap();
        assert_eq!(
            wait(&second, true, soon()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn a_stale_lock_file_without_a_holder_is_taken_at_once() {
        let path = lock_path("stale.lock");
        fs::write(&path, b"pid=1\n").unwrap();
        let lock =
            PathLock::acquire(path.clone(), Instant::now() + Duration::from_millis(50)).unwrap();
        assert!(is_current(&lock._file, &path).unwrap());
        drop(lock);
        #[cfg(unix)]
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_whose_file_was_removed_is_not_current() {
        let path = lock_path("removed.lock");
        let held = File::create(&path).unwrap();
        assert!(is_current(&held, &path).unwrap());
        fs::remove_file(&path).unwrap();
        assert!(!is_current(&held, &path).unwrap());
        let _newer = File::create(&path).unwrap();
        assert!(!is_current(&held, &path).unwrap());
    }
}
