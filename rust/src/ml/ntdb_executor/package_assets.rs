// SPDX-License-Identifier: AGPL-3.0-only
//! The files of an NTDB package, held open from the start of its load so the
//! load can check that none of them changed or was replaced meanwhile. Only
//! metadata is compared; asset bytes are never hashed.
use std::{
    fs::{File, Metadata},
    path::{Path, PathBuf},
    time::SystemTime,
};

use super::{ntdb_error, NtdbResult};

pub(super) struct PackageAssetStamps {
    assets: Vec<Asset>,
}

struct Asset {
    path: PathBuf,
    file: File,
    stamp: AssetStamp,
}

#[derive(Debug, PartialEq, Eq)]
struct AssetStamp {
    length: u64,
    modified: SystemTime,
    identity: platform::Stamp,
}

impl AssetStamp {
    fn read(file: &File) -> std::io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            length: metadata.len(),
            modified: metadata.modified()?,
            identity: platform::stamp(file, &metadata)?,
        })
    }
}

impl PackageAssetStamps {
    pub(super) fn new(package_dir: &Path, files: Vec<String>) -> NtdbResult<Self> {
        let assets = files
            .into_iter()
            .map(|relative| {
                let path = package_dir.join(&relative);
                // Keep normal read/write/delete sharing so atomic model updates remain possible.
                let file = File::open(&path)?;
                let stamp = AssetStamp::read(&file)?;
                Ok(Asset { path, file, stamp })
            })
            .collect::<NtdbResult<Vec<_>>>()?;
        Ok(Self { assets })
    }

    pub(super) fn require_unchanged_assets(&self) -> NtdbResult<()> {
        for asset in &self.assets {
            // Check both the held file (in-place writes) and its current path (replacement).
            let unchanged = (|| -> std::io::Result<bool> {
                let held = AssetStamp::read(&asset.file)?;
                let current = AssetStamp::read(&File::open(&asset.path)?)?;
                Ok(held == asset.stamp && current == asset.stamp)
            })();
            match unchanged {
                Ok(true) => {}
                result => {
                    let detail = result
                        .err()
                        .map(|error| format!(": {error}"))
                        .unwrap_or_default();
                    return Err(ntdb_error(format!(
                        "NTDB assets changed or became unavailable while the package loaded: {}{detail}; reload",
                        asset.path.display()
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
mod platform {
    use super::{File, Metadata};
    use std::os::unix::fs::MetadataExt;

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Stamp {
        device: u64,
        inode: u64,
        changed_seconds: i64,
        changed_nanoseconds: i64,
    }

    pub(super) fn stamp(_file: &File, metadata: &Metadata) -> std::io::Result<Stamp> {
        Ok(Stamp {
            device: metadata.dev(),
            inode: metadata.ino(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

#[cfg(windows)]
mod platform {
    use super::{File, Metadata};
    use std::{ffi::c_void, mem::MaybeUninit, os::windows::io::AsRawHandle};

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Stamp {
        volume: u64,
        file_id: [u8; 16],
        change_time: i64,
    }

    #[repr(C)]
    struct FileBasicInfo {
        creation_time: i64,
        last_access_time: i64,
        last_write_time: i64,
        change_time: i64,
        file_attributes: u32,
    }

    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(
            file: *mut c_void,
            class: i32,
            information: *mut c_void,
            size: u32,
        ) -> i32;
    }

    // https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex
    pub(super) fn stamp(file: &File, _metadata: &Metadata) -> std::io::Result<Stamp> {
        let mut basic = MaybeUninit::<FileBasicInfo>::uninit();
        let mut identity = MaybeUninit::<FileIdInfo>::uninit();
        // SAFETY: the live File owns the handle; each output matches its documented
        // FILE_INFO_BY_HANDLE_CLASS layout and is read only after successful initialization.
        unsafe {
            if GetFileInformationByHandleEx(
                file.as_raw_handle(),
                0,
                basic.as_mut_ptr().cast(),
                std::mem::size_of::<FileBasicInfo>() as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if GetFileInformationByHandleEx(
                file.as_raw_handle(),
                18,
                identity.as_mut_ptr().cast(),
                std::mem::size_of::<FileIdInfo>() as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let basic = basic.assume_init();
            let identity = identity.assume_init();
            Ok(Stamp {
                volume: identity.volume_serial_number,
                file_id: identity.file_id,
                change_time: basic.change_time,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("ark-asset-stamps-{name}-{}", std::process::id()));
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("weights.bin"), b"original bytes").unwrap();
            Self(root)
        }
        fn path(&self) -> PathBuf {
            self.0.join("weights.bin")
        }
        fn stamps(&self) -> PackageAssetStamps {
            PackageAssetStamps::new(&self.0, vec!["weights.bin".into()]).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn restore_mtime(path: &Path, time: SystemTime) {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    #[test]
    fn unchanged_assets_pass() {
        let fixture = Fixture::new("unchanged");
        fixture.stamps().require_unchanged_assets().unwrap();
    }

    #[test]
    fn atomic_replacement_with_restored_mtime_is_rejected() {
        let fixture = Fixture::new("replacement");
        let stamps = fixture.stamps();
        let mtime = fs::metadata(fixture.path()).unwrap().modified().unwrap();
        let replacement = fixture.0.join("replacement");
        fs::write(&replacement, b"modified bytes").unwrap();
        restore_mtime(&replacement, mtime);
        fs::rename(replacement, fixture.path()).unwrap();
        assert!(stamps
            .require_unchanged_assets()
            .unwrap_err()
            .to_string()
            .contains("assets changed"));
    }

    #[test]
    fn in_place_rewrite_with_restored_mtime_is_rejected() {
        let fixture = Fixture::new("rewrite");
        let stamps = fixture.stamps();
        let mtime = fs::metadata(fixture.path()).unwrap().modified().unwrap();
        // Same-length rewrites are only visible through ctime, whose resolution is a
        // kernel tick on coarse-timestamp filesystems; step past it before rewriting.
        std::thread::sleep(std::time::Duration::from_millis(50));
        fs::write(fixture.path(), b"modified bytes").unwrap();
        restore_mtime(&fixture.path(), mtime);
        assert!(stamps
            .require_unchanged_assets()
            .unwrap_err()
            .to_string()
            .contains("assets changed"));
    }
}
