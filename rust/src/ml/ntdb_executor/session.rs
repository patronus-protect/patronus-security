// SPDX-License-Identifier: AGPL-3.0-only
use super::{ntdb_error, NtdbResult};
use ort::session::Session;
use std::path::Path;

pub(crate) fn load_single_thread_session(path: impl AsRef<Path>) -> NtdbResult<Session> {
    let path = path.as_ref();
    let builder = crate::ml::onnx::new_session_builder()
        .map_err(|err| ntdb_error(format!("failed to create ORT session builder: {err}")))?;
    let builder = builder
        .with_intra_threads(1)
        .map_err(|err| ntdb_error(format!("failed to set ORT intra threads: {err}")))?;
    let builder = builder
        .with_inter_threads(1)
        .map_err(|err| ntdb_error(format!("failed to set ORT inter threads: {err}")))?;
    let builder = builder
        .with_intra_op_spinning(false)
        .map_err(|err| ntdb_error(format!("failed to disable ORT spinning: {err}")))?;
    crate::ml::onnx::commit_session(builder, path).map_err(|err| {
        ntdb_error(format!(
            "failed to load ORT model {}: {err}",
            path.display()
        ))
    })
}
