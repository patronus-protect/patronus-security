// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's dynamic PII L3: Ark Core's mGLiNERx runtime ([`Runtime`]) with the gateway's idle TTL,
//! in process or on mGLiNERx's Triton server (`triton.mglinerx`).
use std::path::Path;

use patronus_ark_core::{
    mglinerx::{self, Mglinerx, Runtime},
    ExecutionBackend, OnnxRuntimeOptions,
};

use super::{l3_settings::L3ModelSettings, remote_mglinerx::RemoteMglinerx};

/// The model directory `dir` lacks one of the files that loading `experts` needs
/// ([`mglinerx::files_for`]): the shared model and those experts' graphs.
pub(crate) fn validate_path(dir: &Path, experts: &[String]) -> Result<(), String> {
    match mglinerx::files_for(experts)
        .into_iter()
        .find(|file| !dir.join(file).is_file())
    {
        Some(missing) => Err(format!(
            "missing mGLiNERx asset {}",
            dir.join(missing).display()
        )),
        None => Ok(()),
    }
}

/// The runtime of the model in `path`, which holds the files of `experts`, under the gateway's
/// L3 `settings`: its idle TTL, and its graphs on Triton when `triton.mglinerx` names a server,
/// else in process on `backend` with the worker's ONNX Runtime `options`, as Core's scanner
/// opens it.
pub(crate) fn runtime(
    path: impl AsRef<Path>,
    experts: &[String],
    settings: &L3ModelSettings,
    backend: ExecutionBackend,
    options: OnnxRuntimeOptions,
) -> Result<Runtime, Box<dyn std::error::Error>> {
    let dir = path.as_ref().to_path_buf();
    validate_path(&dir, experts)?;
    let triton = settings.triton.mglinerx.clone();
    Ok(Runtime::new(
        dir,
        settings.ttl()?,
        Box::new(
            move |dir, experts| match RemoteMglinerx::new(&triton, experts)? {
                Some(remote) => Mglinerx::with_graphs(dir, experts, Box::new(remote)),
                None => Mglinerx::open(dir, experts, backend, options),
            },
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_needs_the_files_of_the_loaded_experts_only() {
        let dir =
            std::env::temp_dir().join(format!("ark-mglinerx-validate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let error = validate_path(&dir, &[]).unwrap_err();
        assert!(error.contains("experts.json"), "{error}");
        for file in mglinerx::files_for(&[]) {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"").unwrap();
        }
        // The shared model alone is enough without experts, not for expert A.
        validate_path(&dir, &[]).unwrap();
        let error = validate_path(&dir, &["A".to_string()]).unwrap_err();
        assert!(error.ends_with("A.onnx"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
