// SPDX-License-Identifier: AGPL-3.0-only
//! The layered-exit engine on two tiny encoders of different width, depth and exits
//! (`scripts/l3_early_exit/tiny_encoder.py`) with their small packages
//! (`scripts/ntdb_layered/tiny_package.py`, whose operating points force every chunk through
//! the engine: `continue`, or `exit_at_<layer>`).
#![cfg(feature = "l3-early-exit")]

use std::path::{Path, PathBuf};

use ort::value::Tensor;
use patronus_ark::ml::layered::encoder::{load_session, SegmentDevice, TokenBatch};
use patronus_ark::ml::layered::engine::{read_manifest, Exit0Heads, LayeredExitEngine};
use patronus_ark_core::{OnnxRuntimeOptions, ScanControl};

/// The two encoders: fixture directory, exits after layer 0, layer count.
const ENCODERS: [(&str, &[usize], usize); 2] = [
    ("l3_early_exit", &[2, 4], 6),
    ("l3_early_exit_wide", &[3, 5, 7], 9),
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn engine(name: &str) -> LayeredExitEngine {
    engine_on(name, None)
}

fn engine_on(name: &str, device: Option<SegmentDevice>) -> LayeredExitEngine {
    LayeredExitEngine::load(
        &fixture(name).join("package"),
        &fixture(name).join("model.onnx"),
        one_thread(),
        device,
        None,
    )
    .unwrap()
}

/// ONNX Runtime options with one thread per segment session.
fn one_thread() -> OnnxRuntimeOptions {
    OnnxRuntimeOptions {
        intra_threads: Some(1),
        ..OnnxRuntimeOptions::default()
    }
}

/// Five chunks of up to 7 tokens, two of them padded.
fn batch() -> TokenBatch {
    let lengths = [7, 3, 7, 5, 1];
    let sequence = 7;
    let mut input_ids = Vec::new();
    let mut attention_mask = Vec::new();
    for (row, length) in lengths.iter().enumerate() {
        for token in 0..sequence {
            let real = token < *length;
            input_ids.push(if real {
                (row * 13 + token * 5) as i64 % 63 + 1
            } else {
                0
            });
            attention_mask.push(i64::from(real));
        }
    }
    TokenBatch {
        input_ids,
        attention_mask,
        rows: lengths.len(),
        sequence,
    }
}

/// The whole model's logits per chunk.
fn model_logits(name: &str, batch: &TokenBatch) -> Vec<[f64; 2]> {
    let mut session = load_session(&fixture(name).join("model.onnx"), 1).unwrap();
    let shape = [batch.rows, batch.sequence];
    let outputs = session
        .run(ort::inputs![
            "input_ids" => Tensor::from_array((shape, batch.input_ids.clone())).unwrap(),
            "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone())).unwrap(),
        ])
        .unwrap();
    let (_shape, values) = outputs["logits"].try_extract_tensor::<f32>().unwrap();
    values
        .chunks(2)
        .map(|row| [f64::from(row[0]), f64::from(row[1])])
        .collect()
}

fn assert_close(actual: [f64; 2], expected: [f64; 2]) {
    for (actual, expected) in actual.iter().zip(expected) {
        assert!(
            (actual - expected).abs() <= 1e-5 * expected.abs().max(1.0),
            "{actual} != {expected}"
        );
    }
}

/// With every promoter letting the chunks go on, each chunk runs the whole model and keeps
/// the model's own logits.
#[test]
fn without_an_exit_each_chunk_keeps_the_models_logits() {
    for (name, _, layers) in ENCODERS {
        let batch = batch();
        let mut engine = engine(name);
        let chunks = engine
            .chunks(&batch, "continue", &ScanControl::default())
            .unwrap();
        let expected = model_logits(name, &batch);
        assert_eq!(chunks.len(), expected.len());
        for (chunk, logits) in chunks.iter().zip(&expected) {
            assert_eq!(chunk.layer, layers, "{name}");
            assert_close(chunk.logits, *logits);
        }
    }
}

/// With a plugin execution provider library (`PATRONUS_ORT_EP_LIBRARY`, ONNX Runtime 1.31 or
/// newer, which every build bundles) the segments register it and still give the whole model's
/// logits: the fixtures are too small for the Patronus Runtime Engine, which refuses them, so
/// ONNX Runtime's CPU provider runs what the plugin leaves. Skipped without a library.
#[test]
fn a_plugin_execution_provider_leaves_the_logits_unchanged() {
    let Some(plugin) = patronus_ark_core::onnx::plugin_ep() else {
        eprintln!(
            "skipped: {} is not set",
            patronus_ark_core::onnx::EP_LIBRARY_ENV
        );
        return;
    };
    for (name, _, _) in ENCODERS {
        let batch = batch();
        let chunks = engine(name)
            .chunks(&batch, "continue", &ScanControl::default())
            .unwrap();
        for (chunk, logits) in chunks.iter().zip(&model_logits(name, &batch)) {
            assert_close(chunk.logits, *logits);
        }
    }
    assert!(patronus_ark_core::onnx::active_execution_providers().contains(&plugin.name));
}

/// Exit 0 of the package (Ark's L2) on its own session of the token embeddings.
fn exit_0(name: &str) -> Exit0Heads {
    let package = fixture(name).join("package");
    Exit0Heads::load(
        &package,
        &read_manifest(&package).unwrap(),
        &fixture(name).join("model.onnx"),
        one_thread(),
    )
    .unwrap()
}

/// Copies the package `from` to `to` with its manifest changed by `edit`.
fn edited_package(from: &Path, to: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    copy_dir(from, to);
    let path = to.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut manifest);
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
}

/// Regression: a package made for a model of another layer count or hidden width loaded and
/// then failed on every request or scored with the wrong heads. Each package loads only on a
/// model of its shape (the fixtures load in the tests above); another layer count or width is
/// refused at load, in L3 and in exit 0 (Ark's L2, loaded at warmup), with both shapes named.
#[test]
fn a_package_of_another_shape_is_refused_at_load() {
    // Six layers of width 8.
    let (name, _, layers) = ENCODERS[0];
    let model = fixture(name).join("model.onnx");
    let dir = std::env::temp_dir().join(format!("ark-layered-shape-{}", std::process::id()));
    let deeper = dir.join("deeper");
    edited_package(&fixture(name).join("package"), &deeper, |manifest| {
        manifest["l3_model"]["layers"] = (layers + 3).into();
    });
    // The wide encoder's heads (width 12) at its exits 0, 3 and 5, which lie in six layers.
    let wider = dir.join("wider");
    edited_package(
        &fixture("l3_early_exit_wide").join("package"),
        &wider,
        |manifest| {
            manifest["l3_model"]["layers"] = layers.into();
            manifest["exits"].as_array_mut().unwrap().pop();
        },
    );
    let refused = [
        (
            &deeper,
            "the package expects 9 layers and hidden width 8, the model has 6 layers and hidden width 8",
        ),
        (
            &wider,
            "the package expects 6 layers and hidden width 12, the model has 6 layers and hidden width 8",
        ),
    ];
    for (package, expected) in refused {
        let l3 = LayeredExitEngine::load(package, &model, one_thread(), None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(l3.ends_with(expected), "{l3}");
        let l2 = Exit0Heads::load(
            package,
            &read_manifest(package).unwrap(),
            &model,
            one_thread(),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(l2.ends_with(expected), "{l2}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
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

/// Every chunk leaves at the exit its operating point forces, with its heads' log odds: at exit
/// 0 (Ark's L2) on the token embeddings, at the deeper exits in L3, which never lets a chunk
/// leave at exit 0 (L2 answered those).
#[test]
fn chunks_leave_at_each_exit_of_each_model() {
    for (name, exits, _) in ENCODERS {
        let batch = batch();
        let rows = exit_0(name)
            .rows(&batch, "exit_at_0", &ScanControl::default())
            .unwrap();
        assert_eq!(rows.len(), batch.rows);
        assert!(
            rows.iter()
                .all(|row| !row.continues && row.logits.iter().all(|v| v.is_finite())),
            "{name}: {rows:?}"
        );
        let mut engine = engine(name);
        let kept = engine
            .chunks(&batch, "exit_at_0", &ScanControl::default())
            .unwrap();
        assert!(kept.iter().all(|chunk| chunk.layer > 0), "{name}: {kept:?}");
        for layer in exits.iter().copied() {
            let chunks = engine
                .chunks(&batch, &format!("exit_at_{layer}"), &ScanControl::default())
                .unwrap();
            assert_eq!(chunks.len(), batch.rows);
            assert!(
                chunks
                    .iter()
                    .all(|chunk| chunk.layer == layer && chunk.logits.iter().all(|v| v.is_finite())),
                "{name} at {layer}: {chunks:?}"
            );
        }
    }
}

/// The engine on a device (here the CPU provider with IO binding) leaves every chunk where the
/// host engine does, with the same logits.
#[test]
fn the_device_engine_decides_like_the_host_engine() {
    for (name, exits, _) in ENCODERS {
        let batch = batch();
        let mut host = engine(name);
        let mut device = engine_on(name, Some(SegmentDevice::Cpu));
        let points = std::iter::once("continue".to_string()).chain(
            std::iter::once(0)
                .chain(exits.iter().copied())
                .map(|layer| format!("exit_at_{layer}")),
        );
        for point in points {
            let expected = host
                .chunks(&batch, &point, &ScanControl::default())
                .unwrap();
            let chunks = device
                .chunks(&batch, &point, &ScanControl::default())
                .unwrap();
            assert_eq!(chunks.len(), expected.len());
            for (chunk, expected) in chunks.iter().zip(&expected) {
                assert_eq!(chunk.layer, expected.layer, "{name} at {point}");
                assert_close(chunk.logits, expected.logits);
            }
        }
    }
}

/// L2 and L3 need a known point.
#[test]
fn l2_and_l3_need_a_known_point() {
    for (name, _, _) in ENCODERS {
        let mut engine = engine(name);
        assert_eq!(engine.document_threshold("continue").unwrap(), 0.5);
        assert!(engine.document_threshold("unknown").is_err());
        assert!(engine
            .chunks(&batch(), "unknown", &ScanControl::default())
            .is_err());
        assert!(exit_0(name)
            .rows(&batch(), "unknown", &ScanControl::default())
            .is_err());
    }
}

/// L3 after L2: started after exit 0 with the decisions exit 0 (Ark's L2) took on each chunk,
/// the engine leaves every chunk where the engine that runs exit 0 itself does, with the same
/// logits, at every point, on the host and on a device; one decision per chunk is required.
#[test]
fn l3_after_l2_s_exit_0_decides_like_the_whole_engine() {
    for (name, exits, _) in ENCODERS {
        let batch = batch();
        let points = std::iter::once("continue".to_string()).chain(
            std::iter::once(0)
                .chain(exits.iter().copied())
                .map(|layer| format!("exit_at_{layer}")),
        );
        let mut host = engine(name);
        let mut device = engine_on(name, Some(SegmentDevice::Cpu));
        for point in points {
            let decisions: Vec<usize> = exit_0(name)
                .rows(&batch, &point, &ScanControl::default())
                .unwrap()
                .iter()
                .map(|row| row.decision)
                .collect();
            let expected = host
                .chunks(&batch, &point, &ScanControl::default())
                .unwrap();
            for engine in [&mut host, &mut device] {
                let chunks = engine
                    .chunks_after_exit_0(&batch, &decisions, &point, &ScanControl::default())
                    .unwrap();
                assert_eq!(chunks.len(), expected.len());
                for (chunk, expected) in chunks.iter().zip(&expected) {
                    assert_eq!(chunk.layer, expected.layer, "{name} at {point}");
                    assert_close(chunk.logits, expected.logits);
                }
            }
            assert!(host
                .chunks_after_exit_0(&batch, &decisions[1..], &point, &ScanControl::default())
                .is_err());
        }
    }
}
