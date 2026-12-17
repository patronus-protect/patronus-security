// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit engine's Wolf segments run on the threads set in `onnx_runtime`, in a
//! process where Ark committed ONNX Runtime's global thread pool (as its warmup does). Its own
//! test binary: the thread count of the process is the measurement.
#![cfg(all(feature = "l3-early-exit", target_os = "linux"))]

use std::path::Path;

use patronus_ark::ml::layered::engine::LayeredExitEngine;
use patronus_ark_core::OnnxRuntimeOptions;

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

/// Regression: once Ark committed the global thread pool, the segment sessions used it (every
/// core) instead of the threads `onnx_runtime` sets, while Wolf alone ran on its own; the two
/// could not be compared. Each segment session now has its own pool of `intra_threads`: with
/// three threads per session, loading the engine starts worker threads of its own.
#[test]
fn segments_run_on_their_own_threads_beside_the_global_pool() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l3_early_exit");
    // A session on the global pool commits it before the count.
    patronus_ark_core::onnx::warmup_runtime();
    let options = |intra_threads| OnnxRuntimeOptions {
        intra_threads: Some(intra_threads),
        inter_threads: Some(1),
        ..OnnxRuntimeOptions::default()
    };
    let load = |intra_threads| {
        LayeredExitEngine::load(
            &fixtures.join("package"),
            &fixtures.join("model.onnx"),
            options(intra_threads),
            None,
            None,
        )
        .unwrap()
    };
    // One thread per session: ONNX Runtime runs it on the calling thread, no worker.
    let _warm = load(1);
    let before = threads();
    let _engine = load(3);
    let started = threads() - before;
    // Three segments (exits at 2 and 4 of six layers), two workers each.
    assert!(
        started >= 2 * 3,
        "{started} worker threads for three segments"
    );
}
