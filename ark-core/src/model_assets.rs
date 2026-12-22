// SPDX-License-Identifier: MIT OR Apache-2.0
//! Revision-pinned models that a Core user registers. A [`ModelSpec`] names a
//! model's repository, pin, cache directory and optional environment override;
//! Core resolves the directory, checks that it holds the pinned revision,
//! fetches the files the caller lists and prepares their generated files in one
//! [`ModelSpec::prepare`], so a user such as Ark keeps only its model table and
//! model-specific file lists. The pins of Ark's NTDB packages and of its GLiNER
//! model are registered here ([`NTDB_INJECTION`], [`NTDB_INJECTION_LION`],
//! [`GLINER_SMALL`], ...), like
//! Wolf's; Ark keeps their categories, file lists and executors.
use crate::{warmup::DownloadPolicy, ScanError};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// Names the revision a managed model directory holds; written after its files.
pub const REVISION_MARKER: &str = ".patronus-revision";

/// One revision-pinned model below a model cache root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ModelSpec {
    /// Public model name, used in logs and progress reports.
    pub id: &'static str,
    /// Hugging Face repository.
    pub repository: &'static str,
    /// Immutable commit revision the cache is pinned to.
    pub revision: &'static str,
    /// Directory inside the repository that holds the model files; empty for its root.
    pub source_prefix: &'static str,
    /// Model directory below the cache root.
    pub cache_subdir: &'static str,
    /// Environment variable naming a local directory that replaces the cache directory.
    /// Such a directory is the caller's own: Core neither checks its pin nor fetches into it.
    pub env_override: Option<&'static str>,
    /// Files this model ships byte for byte with other models: one copy below the cache
    /// root, linked into the model directory instead of fetched once per model.
    pub shared: &'static [SharedPin],
}

/// A file several pinned models ship byte for byte. [`ModelSpec::prepare`] fetches it
/// once, at the pin of the first model that needs it, into `cache_path` below the model
/// cache root, checks it against `blake3` and links it into every model directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SharedPin {
    /// Path inside the model directory and below the source prefix.
    pub relative: &'static str,
    /// The shared copy below the model cache root; named by its content.
    pub cache_path: &'static str,
    /// BLAKE3 digest of the shared copy.
    pub blake3: &'static str,
}

impl SharedPin {
    /// The shared copy below `root`.
    pub fn path(&self, root: &Path) -> PathBuf {
        crate::warmup::join_relative(root, self.cache_path)
    }

    /// Check the shared copy below `root` against [`Self::blake3`]; a copy that differs
    /// is removed, so the next preparation fetches it again. `source` names the model in
    /// the error.
    fn verify(&self, root: &Path, source: &ModelSpec) -> Result<(), ScanError> {
        let shared = self.path(root);
        let digest = crate::assets::compact_tokenizer::file_blake3(&shared).map_err(asset)?;
        if digest != self.blake3 {
            let _ = fs::remove_file(&shared);
            return Err(ScanError::Asset(format!(
                "{} of {} at {} has BLAKE3 {digest}, expected the shared {}",
                self.relative, source.id, source.revision, self.blake3
            )));
        }
        Ok(())
    }

    /// Prepare only the shared copy below `root`, for a model that does not ship the file
    /// itself but loads it (Wolf Defender Edge, on a pruned copy of [`MMBERT_TOKENIZER`]):
    /// unless present, fetch it from `source` at its pin and check it; with `generate`,
    /// write the compact mmBERT tokenizer next to it. `None` when it is absent and
    /// downloads are disabled.
    pub fn prepare(
        &self,
        root: &Path,
        source: &ModelSpec,
        options: &PrepareOptions<'_>,
    ) -> Result<Option<PathBuf>, ScanError> {
        let shared = self.path(root);
        if !shared.is_file() {
            if options.download == DownloadPolicy::Never {
                return Ok(None);
            }
            fetch_shared(self, root, source, options.progress)?;
            self.verify(root, source)?;
        }
        if options.generate {
            prepare_generated_files(source.id, shared.parent().unwrap_or(root), &[self.relative]);
        }
        Ok(Some(shared))
    }
}

#[cfg(feature = "download")]
fn fetch_shared(
    pin: &SharedPin,
    root: &Path,
    source: &ModelSpec,
    progress: Option<&Progress<'_>>,
) -> Result<(), ScanError> {
    fetch_files(&[source.file(pin.relative, pin.path(root))], 1, progress)
}

#[cfg(not(feature = "download"))]
fn fetch_shared(
    _: &SharedPin,
    _: &Path,
    _: &ModelSpec,
    _: Option<&Progress<'_>>,
) -> Result<(), ScanError> {
    Err(no_download())
}

/// The mmBERT 256k `tokenizer.json` that the unified, routing and threat L3 bundles,
/// Wolf Small and Wolf Base and the shared L2 encoder ship byte for byte.
pub const MMBERT_TOKENIZER: SharedPin = SharedPin {
    relative: "tokenizer.json",
    cache_path: "shared/tokenizer/mmbert-256k-01e0f0d31015fa48/tokenizer.json",
    blake3: "01e0f0d31015fa48f99c5e7aea639fbf136181e632cfbf40156862aced7b20b1",
};

impl ModelSpec {
    /// A model at the root of `repository`, without environment override.
    pub const fn new(
        id: &'static str,
        repository: &'static str,
        revision: &'static str,
        cache_subdir: &'static str,
    ) -> Self {
        Self {
            id,
            repository,
            revision,
            source_prefix: "",
            cache_subdir,
            env_override: None,
            shared: &[],
        }
    }

    /// The same model, sharing the copy of each of `shared` with the other models.
    pub const fn with_shared(mut self, shared: &'static [SharedPin]) -> Self {
        self.shared = shared;
        self
    }

    /// The same model, read from `prefix` inside its repository.
    pub const fn with_source_prefix(mut self, prefix: &'static str) -> Self {
        self.source_prefix = prefix;
        self
    }

    /// The same model, replaced by the directory the environment variable `key` names.
    pub const fn with_env_override(mut self, key: &'static str) -> Self {
        self.env_override = Some(key);
        self
    }

    /// The local directory the environment override names, when it is set. A renamed
    /// override ([`RENAMED_ENV_OVERRIDES`]) still reads its old name when the new one is unset,
    /// and warns once.
    pub fn override_dir(&self) -> Option<PathBuf> {
        let key = self.env_override?;
        std::env::var_os(key)
            .or_else(|| {
                let &(old, _) = RENAMED_ENV_OVERRIDES.iter().find(|(_, new)| *new == key)?;
                let dir = std::env::var_os(old)?;
                crate::deprecation::warn_deprecated(old, key);
                Some(dir)
            })
            .map(PathBuf::from)
    }

    /// The managed cache directory below `root`.
    pub fn cache_dir(&self, root: &Path) -> PathBuf {
        crate::warmup::join_relative(root, self.cache_subdir)
    }

    /// The directory to load from: the environment override, else the cache directory.
    pub fn dir(&self, root: &Path) -> PathBuf {
        self.override_dir().unwrap_or_else(|| self.cache_dir(root))
    }

    /// Whether `dir`'s revision marker names this model's pin.
    pub fn is_current(&self, dir: &Path) -> bool {
        stored_revision(dir)
            .is_ok_and(|stored| stored.as_deref().map(str::trim) == Some(self.revision))
    }

    /// Whether `dir` holds this model's pin and every file of `files`.
    pub fn files_present(&self, dir: &Path, files: &[&str]) -> bool {
        self.is_current(dir) && files.iter().all(|file| dir.join(file).is_file())
    }

    /// The fetch of `relative` (below the source prefix) at this model's pin into `dest`.
    pub fn file(&self, relative: &str, dest: PathBuf) -> ModelFile {
        let prefix = self.source_prefix.trim_matches('/');
        let relative = relative.trim_start_matches('/');
        ModelFile {
            repository: self.repository,
            revision: self.revision,
            source: if prefix.is_empty() {
                relative.to_owned()
            } else {
                format!("{prefix}/{relative}")
            },
            dest,
            required: true,
            label: self.id,
        }
    }

    /// Prepare this model in the cache directory below `root` for loading `files`: when
    /// the directory does not hold the pin with every file, fetch them (all of them for
    /// another pin) and mark it current, or fail under [`DownloadPolicy::Never`]. With
    /// `generate`, then write the generated files (see [`PrepareOptions::generate`]) of a
    /// fetched model; a directory whose revision marker already names the pin is not read
    /// again, as its generated files were written when it was fetched.
    pub fn prepare(
        &self,
        root: &Path,
        files: &[&str],
        options: &PrepareOptions<'_>,
    ) -> Result<PathBuf, ScanError> {
        let dir = self.cache_dir(root);
        self.link_shared(root, &dir, files)?;
        if self.files_present(&dir, files) {
            return Ok(dir);
        }
        if options.download == DownloadPolicy::Never {
            return Err(ScanError::Asset(format!(
                "missing {} assets at {}; downloads disabled",
                self.id,
                dir.display()
            )));
        }
        self.fetch(root, &dir, files, options.progress)?;
        if options.generate {
            prepare_generated_files(self.id, &dir, files);
        }
        Ok(dir)
    }

    /// The shared pin of `file`, if this model shares it.
    fn shared_pin(&self, file: &str) -> Option<&'static SharedPin> {
        self.shared.iter().find(|pin| pin.relative == file)
    }

    /// Link the shared copies of `files` that are already below `root` into `dir`.
    fn link_shared(&self, root: &Path, dir: &Path, files: &[&str]) -> Result<(), ScanError> {
        for pin in files.iter().filter_map(|file| self.shared_pin(file)) {
            let shared = pin.path(root);
            let dest = dir.join(pin.relative);
            let linked = fs::canonicalize(&dest)
                .is_ok_and(|target| fs::canonicalize(&shared).is_ok_and(|path| path == target));
            if shared.is_file() && !linked {
                // A complete read-only cache keeps the copy it already has.
                if let Err(error) = link_shared_file(&shared, &dest) {
                    if !dest.is_file() {
                        return Err(ScanError::Asset(format!(
                            "link {}: {error}",
                            shared.display()
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Fetch `files` into `dir`: those missing, or all of them when `dir` holds another
    /// pin; a shared file goes to its shared copy, once, and is linked. Then mark it current.
    #[cfg(feature = "download")]
    fn fetch(
        &self,
        root: &Path,
        dir: &Path,
        files: &[&str],
        progress: Option<&Progress<'_>>,
    ) -> Result<(), ScanError> {
        let current = self.is_current(dir);
        let missing = files
            .iter()
            .filter(|file| match self.shared_pin(file) {
                Some(pin) => !pin.path(root).is_file(),
                None => !current || !dir.join(file).is_file(),
            })
            .map(|file| {
                let dest = self
                    .shared_pin(file)
                    .map_or_else(|| dir.join(file), |pin| pin.path(root));
                self.file(file, dest)
            })
            .collect::<Vec<_>>();
        fetch_files(&missing, files.len(), progress)?;
        for pin in files.iter().filter_map(|file| self.shared_pin(file)) {
            pin.verify(root, self)?;
        }
        self.link_shared(root, dir, files)?;
        self.mark_current(dir)
    }

    #[cfg(not(feature = "download"))]
    fn fetch(
        &self,
        _: &Path,
        _: &Path,
        _: &[&str],
        _: Option<&Progress<'_>>,
    ) -> Result<(), ScanError> {
        Err(no_download())
    }

    /// Prepare a package-style model, whose own `manifest` file lists its
    /// files, in the cache directory below `root`: fetch the manifest when the
    /// directory does not hold the pin (or lacks it), then `list` the package
    /// from the directory and whether it already held the pin. Fetch the
    /// listed files that are missing (all of them for another pin) and the
    /// shared files whose copy is not current, link every shared copy into
    /// the directory, mark it current, or fail under
    /// [`DownloadPolicy::Never`] when anything is to fetch. With `generate`,
    /// then write the generated files of the listed files.
    pub fn prepare_package(
        &self,
        root: &Path,
        manifest: &str,
        list: impl FnOnce(&Path, bool) -> Result<PackageFiles, ScanError>,
        options: &PrepareOptions<'_>,
    ) -> Result<PathBuf, ScanError> {
        let dir = self.cache_dir(root);
        let current = self.is_current(&dir);
        let refuse = |options: &PrepareOptions<'_>| -> Result<(), ScanError> {
            if options.download == DownloadPolicy::Never {
                return Err(ScanError::Asset(format!(
                    "missing {} assets at {}; downloads disabled",
                    self.id,
                    dir.display()
                )));
            }
            Ok(())
        };
        let manifest_path = dir.join(manifest);
        let fetch_manifest = !current || !manifest_path.is_file();
        if fetch_manifest {
            refuse(options)?;
            self.fetch_package(&[self.file(manifest, manifest_path)], 1, options.progress)?;
        }
        let package = list(&dir, current)?;
        let fetches = package
            .shared
            .iter()
            .filter(|file| !file.current)
            .map(|file| self.file(&file.relative, file.path.clone()))
            .chain(
                package
                    .files
                    .iter()
                    .filter(|file| !current || !dir.join(file).is_file())
                    .map(|file| self.file(file, dir.join(file))),
            )
            .collect::<Vec<_>>();
        if !fetches.is_empty() {
            refuse(options)?;
            let total = package.files.len() + package.shared.len() + 1;
            self.fetch_package(&fetches, total, options.progress)?;
        }
        for file in &package.shared {
            link_shared_file(&file.path, &dir.join(&file.relative)).map_err(|error| {
                ScanError::Asset(format!("link {}: {error}", file.path.display()))
            })?;
        }
        #[cfg(feature = "download")]
        if fetch_manifest || !fetches.is_empty() {
            self.mark_current(&dir)?;
        }
        if options.generate {
            let files = package.files.iter().map(String::as_str).collect::<Vec<_>>();
            prepare_generated_files(self.id, &dir, &files);
        }
        Ok(dir)
    }

    #[cfg(feature = "download")]
    fn fetch_package(
        &self,
        files: &[ModelFile],
        total: usize,
        progress: Option<&Progress<'_>>,
    ) -> Result<(), ScanError> {
        fetch_files(files, total, progress)
    }

    #[cfg(not(feature = "download"))]
    fn fetch_package(
        &self,
        _: &[ModelFile],
        _: usize,
        _: Option<&Progress<'_>>,
    ) -> Result<(), ScanError> {
        Err(no_download())
    }

    /// Write `dir`'s revision marker; call it once every file of the pin is in place.
    #[cfg(feature = "download")]
    pub fn mark_current(&self, dir: &Path) -> Result<(), ScanError> {
        fs::create_dir_all(dir).map_err(asset)?;
        atomic_marker(dir, REVISION_MARKER, self.revision)
    }
}

/// The files of a package-style model, as its manifest lists them
/// ([`ModelSpec::prepare_package`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageFiles {
    /// Files inside the model directory, below the source prefix; neither
    /// the manifest nor a shared file.
    pub files: Vec<String>,
    /// Files the model shares with other models.
    pub shared: Vec<SharedFile>,
}

/// A file several models share: one copy at `path`, linked into each model
/// directory at `relative`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFile {
    /// Path inside the model directory and below the source prefix.
    pub relative: String,
    /// The shared copy.
    pub path: PathBuf,
    /// Whether the shared copy is current; one that is not is fetched again.
    pub current: bool,
}

/// Link `dest` to the shared copy `shared`, replacing what `dest` held: a
/// symbolic link, or on Windows a hard link where it can. A symbolic link
/// names `shared` relative to `dest`'s own directory, so it resolves whatever
/// the working directory and keeps resolving after the cache is moved.
pub fn link_shared_file(shared: &Path, dest: &Path) -> io::Result<()> {
    let dest_dir = dest.parent().filter(|dir| !dir.as_os_str().is_empty());
    if let Some(dir) = dest_dir {
        fs::create_dir_all(dir)?;
    }
    if fs::symlink_metadata(dest).is_ok() {
        fs::remove_file(dest)?;
    }
    #[cfg(any(unix, windows))]
    let target = relative_link_target(shared, dest_dir.unwrap_or(Path::new(".")))?;
    #[cfg(unix)]
    return std::os::unix::fs::symlink(target, dest);
    #[cfg(windows)]
    return fs::hard_link(shared, dest)
        .or_else(|_| std::os::windows::fs::symlink_file(target, dest));
    #[cfg(not(any(unix, windows)))]
    return fs::hard_link(shared, dest);
}

/// `shared` as seen from the directory `dir`: the way up from `dir` to the
/// deepest directory both share, then down to `shared`. Both directories are
/// resolved first, so neither the working directory nor a symbolic link on
/// the way changes where the link points.
#[cfg(any(unix, windows))]
fn relative_link_target(shared: &Path, dir: &Path) -> io::Result<PathBuf> {
    let name = shared.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("shared file {} has no file name", shared.display()),
        )
    })?;
    let shared_dir = match shared.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => fs::canonicalize(parent)?,
        _ => fs::canonicalize(".")?,
    };
    let dir = fs::canonicalize(dir)?;
    let common = shared_dir
        .components()
        .zip(dir.components())
        .take_while(|(left, right)| left == right)
        .count();
    let mut target = dir
        .components()
        .skip(common)
        .map(|_| std::path::Component::ParentDir)
        .collect::<PathBuf>();
    target.extend(shared_dir.components().skip(common));
    target.push(name);
    Ok(target)
}

#[cfg(not(feature = "download"))]
fn no_download() -> ScanError {
    ScanError::Config("asset download requires the Core download feature".into())
}

/// How [`ModelSpec::prepare`] treats a missing model and its generated files.
#[derive(Clone, Copy, Default)]
pub struct PrepareOptions<'a> {
    /// Whether a missing model, or one cached at another pin, is fetched.
    pub download: DownloadPolicy,
    /// Whether the generated files are written: the compact mmBERT tokenizer next to its
    /// `tokenizer.json` and external weight data for the `.onnx` graphs among the files.
    /// Loading only consumes them, so a delivery step sets it and a runtime start does not.
    pub generate: bool,
    /// Reports `(completed, total)` files of a fetch.
    pub progress: Option<&'a Progress<'a>>,
}

/// One file to fetch from a pinned repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelFile {
    pub repository: &'static str,
    pub revision: &'static str,
    /// Path inside the repository.
    pub source: String,
    pub dest: PathBuf,
    /// Whether a missing file fails the fetch; an optional one is skipped.
    pub required: bool,
    /// Name used in logs.
    pub label: &'static str,
}

/// Reports `(completed, total)` files; it may run on several fetch threads.
pub type Progress<'a> = dyn Fn(usize, usize) + Sync + 'a;

/// Parallel file fetches; more mostly contend for the same connection.
#[cfg(feature = "download")]
const FETCH_WORKERS: usize = 6;

/// Fetch `files` in parallel with Core's downloader (retries, per-file lock, atomic
/// replace). `total` counts the files already in place too: progress starts at
/// `total - files.len()` and reports every finished file.
#[cfg(feature = "download")]
pub fn fetch_files(
    files: &[ModelFile],
    total: usize,
    progress: Option<&Progress<'_>>,
) -> Result<(), ScanError> {
    let done = total.saturating_sub(files.len());
    if let Some(progress) = progress {
        progress(done, total);
    }
    if files.is_empty() {
        return Ok(());
    }
    let token = crate::assets::download::get_hf_token();
    run_bounded(
        files,
        FETCH_WORKERS,
        |file| {
            crate::assets::download::download_hf_file_at_revision(
                token.as_deref(),
                file.repository,
                file.revision,
                &file.source,
                &file.dest,
                file.required,
                file.label,
            )
            .map(drop)
            .map_err(asset)
        },
        |completed| {
            if let Some(progress) = progress {
                progress(done + completed, total);
            }
        },
    )
}

/// Run `work` over `items` on at most `workers` threads; the first error stops new work.
/// `finished` receives the running count of completed items, in order.
#[cfg(feature = "download")]
fn run_bounded<T: Sync>(
    items: &[T],
    workers: usize,
    work: impl Fn(&T) -> Result<(), ScanError> + Sync,
    finished: impl Fn(usize) + Sync,
) -> Result<(), ScanError> {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, PoisonError,
    };
    let next = AtomicUsize::new(0);
    let completed = Mutex::new(0_usize);
    let failure = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers.min(items.len()) {
            scope.spawn(|| loop {
                if failure
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_some()
                {
                    break;
                }
                let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    break;
                };
                if let Err(error) = work(item) {
                    failure
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get_or_insert(error);
                    break;
                }
                let mut completed = completed.lock().unwrap_or_else(PoisonError::into_inner);
                *completed += 1;
                finished(*completed);
            });
        }
    });
    match failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Prepare the generated files of a fetched model in `dir`: the compact mmBERT tokenizer
/// next to its `tokenizer.json`, and external weight data for the `.onnx` graphs among
/// `files`, so ONNX Runtime memory-maps them. Both steps are best effort: a failure is
/// logged and leaves the source files, which load as before.
fn prepare_generated_files(id: &str, dir: &Path, files: &[&str]) {
    let tokenizer = dir.join("tokenizer.json");
    if tokenizer.is_file() {
        match crate::assets::mmbert_tokenizer::ensure_mmbert_compact_tokenizer(id, &tokenizer) {
            Ok(Some(path)) => log::debug!("compact tokenizer of {id} ready at {}", path.display()),
            Ok(None) => log::debug!("{id} has no compact tokenizer format"),
            Err(error) => log::warn!(
                "failed to prepare the compact tokenizer of {id} at {}: {error}; tokenizer.json remains available",
                dir.display()
            ),
        }
    }
    for graph in files
        .iter()
        .filter(|file| file.ends_with(".onnx"))
        .map(|file| dir.join(file))
    {
        match crate::onnx::externalize_weights(&graph) {
            Ok(true) => log::info!("moved the weights of {} to external data", graph.display()),
            Ok(false) => {}
            Err(error) => log::warn!(
                "weights of {} stay inline; external data rewrite failed: {error}",
                graph.display()
            ),
        }
    }
}

/// The raw revision marker of `dir`, if it has one.
pub(crate) fn stored_revision(dir: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(dir.join(REVISION_MARKER)) {
        Ok(revision) => Ok(Some(revision)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn asset(error: impl std::fmt::Display) -> ScanError {
    ScanError::Asset(error.to_string())
}

/// Write `value` to `dir/name` through a synced temporary file and a rename, so a reader
/// never sees a partial marker.
#[cfg(feature = "download")]
pub(crate) fn atomic_marker(dir: &Path, name: &str, value: &str) -> Result<(), ScanError> {
    use std::{
        io::Write,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = dir.join(format!(
        "{name}.tmp-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(asset)?;
        file.write_all(value.as_bytes()).map_err(asset)?;
        file.sync_all().map_err(asset)?;
        drop(file);
        fs::rename(&path, dir.join(name)).map_err(asset)
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

/// Ark's Dynamic PII model: GLiNER small v2.5 (edge export).
pub const GLINER_SMALL: ModelSpec = ModelSpec::new(
    "gliner_small-v2.5-edge",
    "patronus-studio/gliner_small-v2.5-edge",
    "6cfcbd93d7fc6f5e1658f80afa38f73891b91693",
    "dynamic_pii/gliner_small_v2_5",
);

const WOLF_SMALL: &crate::wolf::WolfModelSpec =
    &crate::wolf::WOLF_MODELS[crate::wolf::WolfModel::Small as usize];

/// Where a model that loads [`MMBERT_TOKENIZER`] without shipping it (Wolf Defender
/// Edge) fetches the shared copy from: Wolf Small's repository at Wolf Small's pin.
pub const MMBERT_TOKENIZER_SOURCE: ModelSpec = ModelSpec::new(
    WOLF_SMALL.id,
    WOLF_SMALL.repository,
    WOLF_SMALL.revision,
    "wolf/wolf-defender-small",
);

/// Ark's NTDB L2 packages: each lives below `<category dir>/l2_ntdb` of the
/// model cache, is read from the `l2` folder of its repository and lists its
/// files in its own manifest ([`ModelSpec::prepare_package`]).
const fn ntdb_package(
    id: &'static str,
    repository: &'static str,
    revision: &'static str,
    cache_subdir: &'static str,
    source_prefix: &'static str,
    env_override: &'static str,
) -> ModelSpec {
    ModelSpec::new(id, repository, revision, cache_subdir)
        .with_source_prefix(source_prefix)
        .with_env_override(env_override)
}

/// Environment overrides renamed after the category they serve, as (old name, new name). The old
/// name still works, warns once and is removed in 0.3.0 at the earliest.
pub const RENAMED_ENV_OVERRIDES: [(&str, &str); 2] = [
    (
        "PATRONUS_NTDB_SENSITIVE_DOCUMENTS_DIR",
        "PATRONUS_NTDB_SENSITIVE_DOCUMENT_DIR",
    ),
    (
        "PATRONUS_NTDB_THREAT_DIR",
        "PATRONUS_NTDB_UNSAFE_ACTION_DIR",
    ),
];

/// The injection NTDB package of the dedicated Wolf L3, from Wolf Small's
/// repository at Wolf Small's pin.
pub const NTDB_INJECTION: ModelSpec = ntdb_package(
    WOLF_SMALL.id,
    WOLF_SMALL.repository,
    WOLF_SMALL.revision,
    "injection/l2_ntdb/injection_current",
    "l2",
    "PATRONUS_NTDB_INJECTION_DIR",
);

/// The injection NTDB package of the unified Lion Warden L3: the v2.1 package
/// of the same repository, which Lion's promotion was tuned on. It keeps this
/// pin when Wolf Small moves, in its own cache directory.
pub const NTDB_INJECTION_LION: ModelSpec = ntdb_package(
    WOLF_SMALL.id,
    WOLF_SMALL.repository,
    "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07",
    "injection/l2_ntdb/injection_lion",
    "l2",
    "PATRONUS_NTDB_INJECTION_LION_DIR",
);

pub const NTDB_SENSITIVE_DOCUMENT: ModelSpec = ntdb_package(
    "orca-sonar-document-classifier",
    "patronus-studio/orca-sonar-document-classifier",
    "efa2b1724946fb2de5a22ce58ef99d7b246c2798",
    "sensitive_document/l2_ntdb/sensitive_document_current",
    "l2",
    "PATRONUS_NTDB_SENSITIVE_DOCUMENT_DIR",
);

pub const NTDB_ROUTING: ModelSpec = ntdb_package(
    "unified-v3-routing",
    "patronus-studio/panther-read-intent-classifier",
    "74ec1d568bdddc34d408d4e96ce52b5dd7789cbe",
    "routing/l2_ntdb/routing_current",
    "l2",
    "PATRONUS_NTDB_ROUTING_DIR",
);

pub const NTDB_THREAT: ModelSpec = ntdb_package(
    "unified-v3-threat",
    "patronus-studio/wolf-defender-threat-classifier",
    "6520c1f43c716d1210321aecc7681446dd5ce317",
    "threat/l2_ntdb/threat_current",
    "l2",
    "PATRONUS_NTDB_UNSAFE_ACTION_DIR",
);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn registered_ntdb_packages_have_their_own_directories_and_overrides() {
        let packages = [
            NTDB_INJECTION,
            NTDB_INJECTION_LION,
            NTDB_SENSITIVE_DOCUMENT,
            NTDB_ROUTING,
            NTDB_THREAT,
        ];
        for (i, package) in packages.iter().enumerate() {
            assert!(package.cache_subdir.contains("/l2_ntdb/"), "{}", package.id);
            assert!(package.source_prefix.starts_with("l2"), "{}", package.id);
            assert_eq!(package.revision.len(), 40, "{}", package.id);
            assert!(packages[..i]
                .iter()
                .all(|other| other.cache_subdir != package.cache_subdir
                    && other.env_override != package.env_override));
        }
        // Wolf's injection package follows Wolf Small; Lion's keeps the v2.1
        // package of the same repository.
        let wolf = crate::wolf::WolfModel::Small.spec();
        for package in [NTDB_INJECTION, NTDB_INJECTION_LION] {
            assert_eq!((package.id, package.repository), (wolf.id, wolf.repository));
        }
        assert_eq!(NTDB_INJECTION.revision, wolf.revision);
        assert_eq!(
            NTDB_INJECTION_LION.revision,
            "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07"
        );
        assert!(wolf
            .legacy_revisions
            .contains(&NTDB_INJECTION_LION.revision));
        assert_eq!(GLINER_SMALL.env_override, None);
        assert_eq!(GLINER_SMALL.source_prefix, "");
    }

    const SPEC: ModelSpec = ModelSpec::new("test-model", "org/repo", "rev-a", "models/test")
        .with_source_prefix("/l2/")
        .with_env_override("PATRONUS_MODEL_ASSETS_TEST_DIR");

    struct Directory(PathBuf);
    impl Directory {
        fn new(name: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "ark-model-assets-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_env_override_replaces_the_cache_dir() {
        let root = Path::new("/models");
        // Raw strings: `Path` equality would accept a `/` left inside on Windows.
        let cache_dir = root.join("models").join("test");
        assert_eq!(SPEC.cache_dir(root).as_os_str(), cache_dir.as_os_str());
        assert_eq!(SPEC.dir(root), cache_dir);
        std::env::set_var("PATRONUS_MODEL_ASSETS_TEST_DIR", "/local/export");
        assert_eq!(SPEC.dir(root), PathBuf::from("/local/export"));
        assert_eq!(SPEC.cache_dir(root), cache_dir);
        std::env::remove_var("PATRONUS_MODEL_ASSETS_TEST_DIR");
        assert_eq!(SPEC.override_dir(), None);
    }

    #[test]
    fn a_renamed_env_override_still_reads_its_old_name() {
        let [(old, new), (_, unsafe_action)] = RENAMED_ENV_OVERRIDES;
        assert_eq!(NTDB_SENSITIVE_DOCUMENT.env_override, Some(new));
        assert_eq!(NTDB_THREAT.env_override, Some(unsafe_action));
        std::env::set_var(old, "/local/old");
        assert_eq!(
            NTDB_SENSITIVE_DOCUMENT.override_dir(),
            Some(PathBuf::from("/local/old"))
        );
        std::env::set_var(new, "/local/new");
        assert_eq!(
            NTDB_SENSITIVE_DOCUMENT.override_dir(),
            Some(PathBuf::from("/local/new"))
        );
        std::env::remove_var(old);
        std::env::remove_var(new);
        assert_eq!(NTDB_SENSITIVE_DOCUMENT.override_dir(), None);
    }

    #[test]
    fn files_resolve_below_the_source_prefix_at_the_pin() {
        let file = SPEC.file("/tokenizer/tokenizer.json", PathBuf::from("dest"));
        assert_eq!(file.source, "l2/tokenizer/tokenizer.json");
        assert_eq!((file.repository, file.revision), ("org/repo", "rev-a"));
        assert!(file.required);
        let root = ModelSpec::new("m", "org/repo", "rev", "m").file("config.json", "d".into());
        assert_eq!(root.source, "config.json");
    }

    #[test]
    fn a_model_is_present_only_at_its_pin_with_every_file() {
        let dir = Directory::new("present");
        fs::write(dir.0.join("model.onnx"), b"graph").unwrap();
        assert!(!SPEC.is_current(&dir.0));
        assert!(!SPEC.files_present(&dir.0, &["model.onnx"]));
        fs::write(dir.0.join(REVISION_MARKER), "rev-a\n").unwrap();
        assert!(SPEC.files_present(&dir.0, &["model.onnx"]));
        assert!(!SPEC.files_present(&dir.0, &["model.onnx", "config.json"]));
        fs::write(dir.0.join(REVISION_MARKER), "rev-b").unwrap();
        assert!(!SPEC.files_present(&dir.0, &["model.onnx"]));
    }

    #[test]
    fn a_present_package_links_its_shared_files_and_a_stale_one_needs_permission() {
        let root = Directory::new("prepare-package");
        let dir = SPEC.cache_dir(&root.0);
        let offline = PrepareOptions::default();
        let error = SPEC
            .prepare_package(&root.0, "manifest.json", |_, _| unreachable!(), &offline)
            .unwrap_err();
        assert!(error.to_string().contains("downloads disabled"), "{error}");

        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("manifest.json"), b"{}").unwrap();
        fs::write(dir.join("head.bin"), b"head").unwrap();
        fs::write(dir.join(REVISION_MARKER), "rev-a").unwrap();
        let shared = root.0.join("shared/tokenizer.json");
        fs::create_dir_all(shared.parent().unwrap()).unwrap();
        fs::write(&shared, b"tokens").unwrap();
        let package = |current| PackageFiles {
            files: vec!["head.bin".into()],
            shared: vec![SharedFile {
                relative: "tok/tokenizer.json".into(),
                path: shared.clone(),
                current,
            }],
        };
        let prepared = SPEC
            .prepare_package(
                &root.0,
                "manifest.json",
                |listed, pinned| {
                    assert_eq!((listed, pinned), (dir.as_path(), true));
                    Ok(package(true))
                },
                &offline,
            )
            .unwrap();
        assert_eq!(prepared, dir);
        assert_eq!(fs::read(dir.join("tok/tokenizer.json")).unwrap(), b"tokens");

        let error = SPEC
            .prepare_package(
                &root.0,
                "manifest.json",
                |_, _| Ok(package(false)),
                &offline,
            )
            .unwrap_err();
        assert!(error.to_string().contains("downloads disabled"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_shared_link_resolves_from_its_own_directory_and_survives_a_move() {
        let root = Directory::new("link-relative");
        let shared = root.0.join("shared/encoder/embedding_matrix.f16");
        fs::create_dir_all(shared.parent().unwrap()).unwrap();
        fs::write(&shared, b"matrix").unwrap();
        let dest = root.0.join("l2/package/minilm/embedding_matrix.f16");
        // Spell both paths relative to the working directory, as a relative
        // cache root does.
        let up = std::env::current_dir()
            .unwrap()
            .components()
            .skip(1)
            .map(|_| "..")
            .collect::<PathBuf>();
        let relative = |path: &Path| up.join(path.strip_prefix("/").unwrap());
        link_shared_file(&relative(&shared), &relative(&dest)).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"matrix");
        assert!(fs::read_link(&dest).unwrap().is_relative());

        let moved = root.0.with_extension("moved");
        fs::rename(&root.0, &moved).unwrap();
        let read = fs::read(moved.join("l2/package/minilm/embedding_matrix.f16"));
        fs::rename(&moved, &root.0).unwrap();
        assert_eq!(read.unwrap(), b"matrix");
    }

    #[test]
    fn preparing_a_present_model_needs_no_download_and_a_missing_one_needs_permission() {
        let root = Directory::new("prepare-policy");
        let dir = SPEC.cache_dir(&root.0);
        let files = ["model.onnx"];
        let offline = PrepareOptions::default();
        let error = SPEC.prepare(&root.0, &files, &offline).unwrap_err();
        assert!(matches!(error, ScanError::Asset(_)), "{error}");
        assert!(error.to_string().contains("test-model"), "{error}");
        assert!(error.to_string().contains("downloads disabled"), "{error}");

        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("model.onnx"), b"graph").unwrap();
        fs::write(dir.join(REVISION_MARKER), "rev-a").unwrap();
        for download in [DownloadPolicy::Never, DownloadPolicy::Missing] {
            let options = PrepareOptions {
                download,
                ..PrepareOptions::default()
            };
            assert_eq!(SPEC.prepare(&root.0, &files, &options).unwrap(), dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_shared_file_has_one_copy_linked_into_every_model_that_ships_it() {
        const PIN: SharedPin = SharedPin {
            relative: "tokenizer.json",
            cache_path: "shared/tokenizer/test/tokenizer.json",
            blake3: "unused-offline",
        };
        let root = Directory::new("shared-pin");
        let shared = PIN.path(&root.0);
        fs::create_dir_all(shared.parent().unwrap()).unwrap();
        fs::write(&shared, b"vocabulary").unwrap();
        let files = ["model.onnx", "tokenizer.json"];
        let offline = PrepareOptions::default();
        let models = [
            ModelSpec::new("first", "org/first", "rev-1", "models/first").with_shared(&[PIN]),
            ModelSpec::new("second", "org/second", "rev-2", "models/second").with_shared(&[PIN]),
        ];
        for (i, model) in models.iter().enumerate() {
            let dir = model.cache_dir(&root.0);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("model.onnx"), b"graph").unwrap();
            fs::write(dir.join(REVISION_MARKER), model.revision).unwrap();
            if i == 1 {
                // A copy fetched before the file was shared gives way to the link.
                fs::write(dir.join("tokenizer.json"), b"vocabulary").unwrap();
            }
            assert_eq!(model.prepare(&root.0, &files, &offline).unwrap(), dir);
            let linked = dir.join("tokenizer.json");
            assert!(fs::symlink_metadata(&linked).unwrap().is_symlink());
            assert_eq!(
                fs::canonicalize(&linked).unwrap(),
                fs::canonicalize(&shared).unwrap()
            );
        }
        // A model that does not share the file still needs its own copy.
        let own = ModelSpec::new("own", "org/own", "rev-3", "models/own");
        let dir = own.cache_dir(&root.0);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("model.onnx"), b"graph").unwrap();
        fs::write(dir.join(REVISION_MARKER), own.revision).unwrap();
        let error = own.prepare(&root.0, &files, &offline).unwrap_err();
        assert!(error.to_string().contains("downloads disabled"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_cache_keeps_its_own_copy_of_a_shared_file() {
        use std::os::unix::fs::PermissionsExt;
        const PIN: SharedPin = SharedPin {
            relative: "tokenizer.json",
            cache_path: "shared/tokenizer/test/tokenizer.json",
            blake3: "unused-offline",
        };
        let root = Directory::new("shared-read-only");
        let shared = PIN.path(&root.0);
        fs::create_dir_all(shared.parent().unwrap()).unwrap();
        fs::write(&shared, b"vocabulary").unwrap();
        let model =
            ModelSpec::new("copied", "org/copied", "rev-1", "models/copied").with_shared(&[PIN]);
        let dir = model.cache_dir(&root.0);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("model.onnx"), b"graph").unwrap();
        fs::write(dir.join("tokenizer.json"), b"vocabulary").unwrap();
        fs::write(dir.join(REVISION_MARKER), model.revision).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let prepared = model.prepare(
            &root.0,
            &["model.onnx", "tokenizer.json"],
            &PrepareOptions::default(),
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(prepared.unwrap(), dir);
        assert!(!fs::symlink_metadata(dir.join("tokenizer.json"))
            .unwrap()
            .is_symlink());
    }

    #[test]
    fn a_model_that_loads_a_shared_file_without_shipping_it_prepares_only_the_shared_copy() {
        let content = b"full vocabulary";
        let digest = blake3::hash(content).to_hex().to_string();
        let pin = SharedPin {
            relative: "tokenizer.json",
            cache_path: "shared/tokenizer/test/tokenizer.json",
            blake3: Box::leak(digest.into_boxed_str()),
        };
        let root = Directory::new("shared-only");
        let offline = PrepareOptions::default();
        // Absent and downloads disabled: the caller keeps its own file.
        assert_eq!(pin.prepare(&root.0, &SPEC, &offline).unwrap(), None);
        let shared = pin.path(&root.0);
        fs::create_dir_all(shared.parent().unwrap()).unwrap();
        fs::write(&shared, content).unwrap();
        assert_eq!(
            pin.prepare(&root.0, &SPEC, &offline).unwrap(),
            Some(shared.clone())
        );
        // No model directory of the source is created or marked.
        assert!(!SPEC.cache_dir(&root.0).exists());
        pin.verify(&root.0, &SPEC).unwrap();
        fs::write(&shared, b"another vocabulary").unwrap();
        let error = pin.verify(&root.0, &SPEC).unwrap_err();
        assert!(error.to_string().contains("expected the shared"), "{error}");
        assert!(!shared.exists(), "a differing shared copy is removed");
    }

    #[cfg(not(feature = "download"))]
    #[test]
    fn preparing_a_missing_model_without_the_download_feature_is_a_config_error() {
        let root = Directory::new("prepare-no-download");
        let options = PrepareOptions {
            download: DownloadPolicy::Missing,
            ..PrepareOptions::default()
        };
        let error = SPEC
            .prepare(&root.0, &["model.onnx"], &options)
            .unwrap_err();
        assert!(matches!(error, ScanError::Config(_)), "{error}");
    }

    #[cfg(feature = "download")]
    #[test]
    fn marking_current_writes_the_pin_atomically() {
        let dir = Directory::new("mark");
        let nested = dir.0.join("new/model");
        SPEC.mark_current(&nested).unwrap();
        assert_eq!(
            fs::read_to_string(nested.join(REVISION_MARKER)).unwrap(),
            "rev-a"
        );
        assert_eq!(fs::read_dir(&nested).unwrap().count(), 1);
        assert!(SPEC.is_current(&nested));
    }

    #[cfg(feature = "download")]
    #[test]
    fn fetching_nothing_reports_the_files_in_place() {
        let reports = std::sync::Mutex::new(Vec::new());
        let report = |done, total| reports.lock().unwrap().push((done, total));
        fetch_files(&[], 3, Some(&report)).unwrap();
        assert_eq!(*reports.lock().unwrap(), vec![(3, 3)]);
    }

    #[cfg(feature = "download")]
    #[test]
    fn parallel_work_is_bounded_ordered_in_progress_and_stops_at_an_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let active = AtomicUsize::new(0);
        let maximum = AtomicUsize::new(0);
        let reported = std::sync::Mutex::new(Vec::new());
        let items = (0..12).collect::<Vec<_>>();
        // The first four items meet here, so all four workers run at once.
        let first_four = std::sync::Barrier::new(4);
        run_bounded(
            &items,
            4,
            |item| {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(now, Ordering::SeqCst);
                if *item < 4 {
                    first_four.wait();
                }
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            },
            |completed| reported.lock().unwrap().push(completed),
        )
        .unwrap();
        assert_eq!(maximum.load(Ordering::SeqCst), 4);
        assert_eq!(*reported.lock().unwrap(), (1..=12).collect::<Vec<_>>());

        let started = AtomicUsize::new(0);
        let error = run_bounded(
            &items,
            1,
            |item| {
                started.fetch_add(1, Ordering::SeqCst);
                if *item == 2 {
                    Err(asset("broken"))
                } else {
                    Ok(())
                }
            },
            |_| {},
        )
        .unwrap_err();
        assert!(error.to_string().contains("broken"));
        assert_eq!(started.load(Ordering::SeqCst), 3);
    }

    /// The files a generating preparation reads and rewrites: a supported `tokenizer.json`
    /// and a graph with inline weights.
    fn generated_sources(dir: &Path) -> PathBuf {
        crate::assets::mmbert_tokenizer::tests::write_supported_tokenizer(
            &dir.join("tokenizer.json"),
            "prepare",
        );
        let graph = dir.join("onnx/model.onnx");
        fs::create_dir_all(graph.parent().unwrap()).unwrap();
        fs::write(&graph, crate::onnx::testing::model_with_weights()).unwrap();
        graph
    }

    const GENERATED_FROM: [&str; 2] = ["onnx/model.onnx", "tokenizer.json"];

    #[test]
    fn the_generated_files_are_the_compact_tokenizer_and_external_weights() {
        use crate::onnx::{external_data_path, has_inline_weights};
        let dir = Directory::new("generate");
        let graph = generated_sources(&dir.0);
        prepare_generated_files("mmbert-test", &dir.0, &GENERATED_FROM);
        assert!(dir.0.join("tokenizer.mmbpe").is_file());
        assert!(!has_inline_weights(&graph).unwrap());
        assert!(external_data_path(&graph).is_file());
    }

    /// A cached model whose revision marker names the pin is not read again, even by a
    /// generating preparation: its compact tokenizer and external weights stay unwritten.
    #[test]
    fn a_generating_preparation_does_not_read_a_model_already_at_its_pin() {
        let dir = Directory::new("prepare");
        let graph = generated_sources(&dir.0);
        let spec = ModelSpec::new("mmbert-test", "org/repo", "rev", "");
        fs::write(dir.0.join(REVISION_MARKER), "rev").unwrap();
        let generate = PrepareOptions {
            generate: true,
            ..PrepareOptions::default()
        };
        assert_eq!(
            spec.prepare(&dir.0, &GENERATED_FROM, &generate).unwrap(),
            dir.0
        );
        assert!(!dir.0.join("tokenizer.mmbpe").exists());
        assert!(crate::onnx::has_inline_weights(&graph).unwrap());
    }

    /// Without a revision marker the same files are not trusted: the preparation checks
    /// them and, with downloads off, refuses instead of using them.
    #[test]
    fn a_model_without_a_revision_marker_is_still_checked() {
        let dir = Directory::new("prepare-unmarked");
        generated_sources(&dir.0);
        let spec = ModelSpec::new("mmbert-test", "org/repo", "rev", "");
        let generate = PrepareOptions {
            generate: true,
            ..PrepareOptions::default()
        };
        let error = spec
            .prepare(&dir.0, &GENERATED_FROM, &generate)
            .unwrap_err();
        assert!(error.to_string().contains("downloads disabled"), "{error}");
        assert!(!dir.0.join("tokenizer.mmbpe").exists());
    }
}
