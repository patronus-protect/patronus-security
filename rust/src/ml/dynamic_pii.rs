// SPDX-License-Identifier: AGPL-3.0-only
//! Ark's dynamic PII L3: Ark Core's mGLiNERx runtime ([`Runtime`]) with the gateway's idle TTL,
//! in process or on mGLiNERx's Triton server (`triton.mglinerx`).
use std::path::Path;

use patronus_ark_core::{
    mglinerx::{self, Mglinerx, Runtime},
    ExecutionBackend, OnnxRuntimeOptions,
};

use super::{l3_settings::L3ModelSettings, remote_mglinerx::RemoteMglinerx};

/// The files of the model directory `dir` lack one of [`mglinerx::FILES`].
pub(crate) fn validate_path(dir: &Path) -> Result<(), String> {
    match mglinerx::FILES
        .iter()
        .find(|file| !dir.join(file).is_file())
    {
        Some(missing) => Err(format!(
            "missing mGLiNERx asset {}",
            dir.join(missing).display()
        )),
        None => Ok(()),
    }
}

/// The runtime of the model in `path` under the gateway's L3 `settings`: its idle TTL, and its
/// graphs on Triton when `triton.mglinerx` names a server, else in process.
pub(crate) fn runtime(
    path: impl AsRef<Path>,
    settings: &L3ModelSettings,
) -> Result<Runtime, Box<dyn std::error::Error>> {
    let dir = path.as_ref().to_path_buf();
    validate_path(&dir)?;
    let triton = settings.triton.mglinerx.clone();
    Ok(Runtime::new(
        dir,
        settings.ttl()?,
        Box::new(
            move |dir, experts| match RemoteMglinerx::new(&triton, experts)? {
                Some(remote) => Mglinerx::with_graphs(dir, experts, Box::new(remote)),
                None => Mglinerx::open(
                    dir,
                    experts,
                    ExecutionBackend::Auto,
                    OnnxRuntimeOptions::default(),
                ),
            },
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_without_every_model_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("ark-mglinerx-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let error = validate_path(&dir).unwrap_err();
        assert!(error.contains("experts.json"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
