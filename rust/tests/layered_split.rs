// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit engine split into Ark's L2 (exit 0) and L3 (the deeper exits and the rest
//! of Wolf), on the tiny Wolf fixture (`l3_early_exit_wolf`) with the point `mixed` of
//! `fixtures/layered_exit_fused_run.json`, the fused run of the code before the split. Every
//! test starts ONNX Runtime as Ark does ([`warmup_runtime`]) before it loads a model: the
//! runtime's threading decides the last bits of a long sum, and the fixture was recorded so.
#![cfg(feature = "l3-early-exit")]

use std::path::{Path, PathBuf};

use patronus_ark::ml::layered::engine::LayeredExitEngine;
use patronus_ark_core::onnx::warmup_runtime;
use patronus_ark_core::{OnnxRuntimeOptions, ScanControl};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// ONNX Runtime options with one thread per session.
fn one_thread() -> OnnxRuntimeOptions {
    OnnxRuntimeOptions {
        intra_threads: Some(1),
        ..OnnxRuntimeOptions::default()
    }
}

/// Copies the directory `from` with its subdirectories to `to`.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_dir(&path, &target);
        } else {
            std::fs::copy(&path, &target).unwrap();
        }
    }
}

/// The tiny Wolf fixture (`l3_early_exit_wolf`) as a Wolf bundle in `dir`, its package with the
/// point `mixed` of the fused-run fixture: exit 0 lets some chunks go and keeps others, exit 2
/// keeps one of those, the rest run the whole model.
fn mixed_wolf_bundle(dir: &Path, recorded: &serde_json::Value) -> PathBuf {
    let fixtures = fixture("l3_early_exit_wolf");
    let package = dir.join("package");
    copy_dir(&fixtures.join("package"), &package);
    let path = package.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let thresholds = &recorded["thresholds"];
    manifest["exits"][0]["thresholds"]["mixed"] = thresholds["exit_0"].clone();
    manifest["exits"][1]["thresholds"]["mixed"] = thresholds["exit_2"].clone();
    manifest["document"]["thresholds"]["mixed"] = thresholds["document"].clone();
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    std::fs::write(
        dir.join("tokenizer.mmbpe"),
        patronus_ark_core::test_fixtures::TOKENIZER_MMBPE,
    )
    .unwrap();
    std::fs::copy(fixtures.join("model.onnx"), dir.join("model_fp16.onnx")).unwrap();
    std::fs::write(dir.join("config.json"), r#"{"num_labels":2}"#).unwrap();
    package
}

/// The fused-run fixture: the document and the chunks of the code before L2 and L3 were split.
fn fused_run_fixture() -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(fixture("layered_exit_fused_run.json")).unwrap()).unwrap()
}

/// A fixture run's text, from its segments.
fn fixture_text(run: &serde_json::Value) -> String {
    run["segments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|segment| {
            segment[0]
                .as_str()
                .unwrap()
                .repeat(segment[1].as_u64().unwrap() as usize)
        })
        .collect()
}

/// `actual` within 1e-6 of `expected`, relative to its size.
fn assert_near(actual: f64, expected: f64, what: &str) {
    assert!(
        (actual - expected).abs() <= 1e-6 * expected.abs().max(1.0),
        "{what}: {actual} != {expected}"
    );
}

/// Regression: the fused layered run (exit 0 and the deeper exits in one pass) gives the
/// documents and chunks the fixture recorded.
#[test]
fn the_fused_run_gives_the_recorded_documents() {
    use patronus_ark_core::wolf::{WolfConfig, WolfRunner};
    warmup_runtime();
    let fixture = fused_run_fixture();
    let dir = std::env::temp_dir().join(format!("ark-layered-fused-{}", std::process::id()));
    let package = mixed_wolf_bundle(&dir, &fixture);
    let config = WolfConfig {
        bundle_dir: Some(dir.clone()),
        execution: patronus_ark_core::WolfExecutionOptions {
            batch_size: fixture["batch_size"].as_u64().unwrap() as usize,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut engine = None;
    let mut runner = WolfRunner::with_encoder(
        &config,
        patronus_ark_core::ExecutionBackend::Cpu,
        one_thread(),
        |model, _| {
            let loaded = LayeredExitEngine::load(&package, model, one_thread(), None)
                .map_err(|error| error.to_string())?;
            let encoder = loaded.encoder();
            engine = Some(loaded);
            Ok(encoder)
        },
    )
    .unwrap();
    let mut engine = engine.unwrap();
    let control = ScanControl::default();
    for expected in fixture["runs"].as_array().unwrap() {
        let text = fixture_text(expected);
        let windows = runner.token_windows(&text, &control).unwrap();
        let run = engine
            .run_document(&runner, windows, "mixed", &control, None)
            .unwrap();
        let document = &expected["document"];
        assert_near(
            run.document.logit,
            document["logit"].as_f64().unwrap(),
            "logit",
        );
        assert_near(
            run.document.probability,
            document["probability"].as_f64().unwrap(),
            "probability",
        );
        assert_eq!(run.document.matched, document["matched"].as_bool().unwrap());
        let chunks = expected["chunks"].as_array().unwrap();
        assert_eq!(run.chunks.len(), chunks.len());
        for (chunk, expected) in run.chunks.iter().zip(chunks) {
            assert_eq!(
                chunk.bytes.start,
                expected["start"].as_u64().unwrap() as usize
            );
            assert_eq!(chunk.bytes.end, expected["end"].as_u64().unwrap() as usize);
            assert_eq!(
                chunk.decided.layer,
                expected["layer"].as_u64().unwrap() as usize
            );
            for (value, expected) in chunk
                .decided
                .logits
                .iter()
                .zip(expected["logits"].as_array().unwrap())
            {
                assert_near(*value, expected.as_f64().unwrap(), "chunk logit");
            }
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
