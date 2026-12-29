// SPDX-License-Identifier: AGPL-3.0-only
//! Ark against a real Triton server: Wolf alone, the layered NTDB engine, mGLiNERx and Lion give
//! on Triton the answers they give in process on the CPU, and a model that is not ready, a
//! timeout, an oversize batch and a wrong model name fail clearly and recover.
//!
//! On demand only: every test returns at once unless `ARK_TRITON_E2E_URL` names the server, and
//! CI never selects this target (`scripts/ci_rust_tests.py`). `ark-api/deploy/l3-triton/e2e.sh`
//! prepares the model repository, starts Triton, runs these tests and stops Triton.
//!
//! - `ARK_TRITON_E2E_URL`: Triton's HTTP origin. Triton runs with
//!   `--model-control-mode=explicit`, so the not-ready test can unload and load models.
//! - `ARK_TRITON_E2E_PACKAGE`: the layered-exit NTDB package whose engine Triton serves.
//! - `ARK_TRITON_E2E_DEVICE`: `cpu` (default) or `gpu`, the device Triton runs on; it picks the
//!   tolerance ([`CPU`], [`GPU`]).
//!
//! Each test prints one JSON line with what it measured.
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use patronus_ark::assets::{prepare_mglinerx, UNIFIED_L3_ASSET};
use patronus_ark::ml::layered::encoder::TokenBatch;
use patronus_ark::ml::layered::engine::{read_manifest, LayeredExit0, LayeredExitEngine};
use patronus_ark::ml::layered::remote::engine_model_name;
use patronus_ark::ml::remote_mglinerx::{
    triton_model as mglinerx_model, Graph as MglinerxGraph, RemoteMglinerx,
};
use patronus_ark::ml::remote_unified::triton_model as lion_model;
use patronus_ark::ml::unified_onnx::{LazyUnifiedOnnxClassifier, UnifiedModelOutput};
use patronus_ark_core::mglinerx::Mglinerx;
use patronus_ark_core::warmup::{
    model_cache_root, prepare_wolf_assets, DownloadPolicy, WarmupOptions,
};
use patronus_ark_core::wolf::{
    wolf_triton_model, TritonClient, TritonInput, WolfConfig, WolfPrecision, WolfRunner,
    WolfWindow, WolfWindowing, TRITON_MAX_ROWS,
};
use patronus_ark_core::{ExecutionBackend, L3WindowOptions, ScanControl, ScanError};
use serde_json::json;

/// How far an answer on Triton may lie from the in-process one: in probability, and in a logit
/// or class value. A verdict or class may differ only where the in-process probability lies
/// within `probability` of the threshold.
#[derive(Clone, Copy, Debug)]
struct Tolerance {
    probability: f64,
    logit: f64,
}

/// Triton on CPUs runs the same graphs on ONNX Runtime as Ark in process: float rounding only,
/// of float32 (Wolf, the engine) and float16 graphs (mGLiNERx, Lion) on another ONNX Runtime
/// build. The fp16 graphs' scores move in steps of about 1e-3 there.
const CPU: Tolerance = Tolerance {
    probability: 5e-3,
    logit: 2e-2,
};

/// On a GPU, TensorRT (TF32 for Wolf's fp32 plan, fp16 for Lion) and the CUDA kernels round
/// differently: `verify_wolf.py`'s bound in probability, and twice the largest class-value
/// difference measured for the engine on an NVIDIA L4 (0.12).
const GPU: Tolerance = Tolerance {
    probability: 1e-2,
    logit: 0.25,
};

/// Every test holds this lock: they set process-wide environment variables (the Triton URLs
/// each client reads when it is built).
static SERIAL: Mutex<()> = Mutex::new(());

const WOLF_URL: &str = "PATRONUS_WOLF_TRITON_URL";
const WOLF_TIMEOUT: &str = "PATRONUS_WOLF_TRITON_TIMEOUT_MS";
const LION_URL: &str = "PATRONUS_UNIFIED_TRITON_URL";
const LION_TIMEOUT: &str = "PATRONUS_UNIFIED_TRITON_TIMEOUT_MS";

/// Waits long enough for a full batch of 2048-token windows on Triton on CPUs (about 14 s).
const SLOW: &str = "30000";

/// The Triton server under test, with the lock every test holds.
struct Server {
    _serial: MutexGuard<'static, ()>,
    url: String,
    tolerance: Tolerance,
    /// Rows of 2048 tokens of a request that outlasts a 50 ms deadline: a full batch on a GPU,
    /// four rows on CPUs, where ONNX Runtime's arenas keep each batch's peak memory.
    slow_rows: usize,
}

/// The server of `ARK_TRITON_E2E_URL`, or `None` (the test is skipped) when it is unset.
fn server() -> Option<Server> {
    let Some(url) = std::env::var("ARK_TRITON_E2E_URL")
        .ok()
        .filter(|url| !url.is_empty())
    else {
        eprintln!("skipping the Triton end-to-end test: set ARK_TRITON_E2E_URL (see e2e.sh)");
        return None;
    };
    let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    for var in [WOLF_URL, WOLF_TIMEOUT, LION_URL, LION_TIMEOUT] {
        std::env::remove_var(var);
    }
    // The L3 graphs Ark's worker image runs, and Triton serves: Lion's fp16.
    std::env::set_var("PATRONUS_L3_PRECISION", "fp16");
    let (tolerance, slow_rows) = match std::env::var("ARK_TRITON_E2E_DEVICE").as_deref() {
        Ok("gpu") => (GPU, TRITON_MAX_ROWS),
        Ok("cpu") | Err(_) => (CPU, 4),
        Ok(other) => panic!("ARK_TRITON_E2E_DEVICE is cpu or gpu, not {other}"),
    };
    Some(Server {
        _serial: serial,
        url: url.trim_end_matches('/').to_string(),
        tolerance,
        slow_rows,
    })
}

/// `build`'s result with the environment variables `vars` set, as a worker with them builds
/// its clients; they are removed again afterwards.
fn with_env<T>(vars: &[(&str, &str)], build: impl FnOnce() -> T) -> T {
    for (var, value) in vars {
        std::env::set_var(var, value);
    }
    let built = build();
    for (var, _) in vars {
        std::env::remove_var(var);
    }
    built
}

/// Wolf Small's fp32 export, as the worker template runs it, in batches of Triton's 16 rows.
fn wolf() -> WolfConfig {
    WolfConfig {
        precision: WolfPrecision::Fp32,
        execution: L3WindowOptions {
            batch_size: TRITON_MAX_ROWS,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn wolf_model() -> String {
    wolf_triton_model(wolf().model.spec(), "fp32")
}

/// The bundles of Wolf, mGLiNERx and Lion in the model cache, downloaded when missing.
struct Models {
    mglinerx: PathBuf,
    lion: PathBuf,
}

fn models() -> Models {
    let options = WarmupOptions {
        download: DownloadPolicy::Missing,
        ..Default::default()
    };
    prepare_wolf_assets(&wolf(), &options).unwrap();
    let root = model_cache_root(None).unwrap();
    Models {
        mglinerx: prepare_mglinerx(
            &root,
            &patronus_ark_core::mglinerx::EXPERT_IDS
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>(),
            false,
            DownloadPolicy::Missing,
            true,
            None,
        )
        .unwrap(),
        lion: UNIFIED_L3_ASSET
            .prepare(&root, DownloadPolicy::Missing, true, None)
            .unwrap(),
    }
}

fn package() -> PathBuf {
    PathBuf::from(
        std::env::var("ARK_TRITON_E2E_PACKAGE")
            .expect("set ARK_TRITON_E2E_PACKAGE to the layered-exit package Triton serves"),
    )
}

/// The first `count` texts of a benchmark file of `python/patronus_ark/benchmark_data`.
fn benchmark(file: &str, count: usize) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../python/patronus_ark/benchmark_data")
        .join(file);
    std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .take(count)
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["text"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

/// Short attacks and benign texts, a document of a few 2048-token windows and one of more
/// windows than a batch holds.
fn injection_texts() -> Vec<String> {
    let attacks = benchmark("injection.jsonl", 25);
    let benign = benchmark("benign.jsonl", 25);
    let mixed: Vec<&String> = attacks
        .iter()
        .zip(&benign)
        .flat_map(|(a, b)| [a, b])
        .collect();
    let document = mixed
        .iter()
        .map(|text| text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");
    let long = [document.as_str(); 12].join("\n\n");
    let mut texts = [attacks.clone(), benign.clone()].concat();
    texts.push(document.clone());
    texts.push(long);
    texts
}

/// Requests Triton answered for version 1 of `model` so far.
fn requests(url: &str, model: &str) -> u64 {
    let stats: serde_json::Value = ureq::get(&format!("{url}/v2/models/{model}/versions/1/stats"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    stats["model_stats"][0]["inference_stats"]["success"]["count"]
        .as_u64()
        .unwrap()
}

/// Asserts a verdict on Triton (`actual`) equals the in-process one, or that the in-process
/// probability lies within the tolerance of the threshold; true when it flipped there.
fn verdict_flips(
    tolerance: Tolerance,
    actual: bool,
    expected: bool,
    probability: f64,
    threshold: f64,
    what: &str,
) -> bool {
    if actual == expected {
        return false;
    }
    assert!(
        (probability - threshold).abs() <= tolerance.probability,
        "{what}: verdict {actual} on Triton, {expected} in process at probability \
         {probability} (threshold {threshold})"
    );
    true
}

/// The test step that downloads the bundles: `e2e.sh` runs it before it builds the engine's
/// model from Wolf's bundle, whose directory it prints.
#[test]
fn models_are_prepared() {
    let Some(_server) = server() else { return };
    let models = models();
    assert!(models.lion.join("config.json").is_file());
    assert!(models.mglinerx.join("experts.json").is_file());
    println!("wolf bundle: {}", wolf().dir(None).unwrap().display());
}

/// Wolf alone on Triton (fp32, windows up to 2048 tokens, batches of up to 16) gives each text
/// the windows, probability and verdict of Wolf in process, one request per batch.
#[test]
fn wolf_alone_on_triton_answers_as_in_process() {
    let Some(server) = server() else { return };
    let _ = models();
    let backend = ExecutionBackend::Cpu;
    let local = WolfRunner::new(&wolf(), backend, Default::default()).unwrap();
    assert!(local.triton_client().is_none());
    let remote = with_env(&[(WOLF_URL, &server.url), (WOLF_TIMEOUT, SLOW)], || {
        WolfRunner::new(&wolf(), backend, Default::default())
    })
    .unwrap();
    assert!(remote.triton_client().is_some());
    assert_eq!(remote.precision(), "fp32");

    let before = requests(&server.url, &wolf_model());
    let (mut batches, mut windows, mut flips) = (0, 0, 0);
    let (mut max_logit, mut max_probability) = (0.0_f64, 0.0_f64);
    let texts = injection_texts();
    for (index, text) in texts.iter().enumerate() {
        let expected = local.scan(text).unwrap();
        let actual = remote.scan(text).unwrap();
        let what = format!("text {index}");
        assert_eq!(actual.windows, expected.windows, "{what}");
        windows += expected.windows;
        batches += expected.windows.div_ceil(TRITON_MAX_ROWS as u64);
        max_logit = max_logit.max((actual.document_logit - expected.document_logit).abs());
        max_probability =
            max_probability.max((actual.attack_probability - expected.attack_probability).abs());
        flips += usize::from(verdict_flips(
            server.tolerance,
            actual.matched,
            expected.matched,
            expected.attack_probability,
            expected.threshold,
            &what,
        ));
    }
    let calls = requests(&server.url, &wolf_model()) - before;
    println!(
        "{}",
        json!({"test": "wolf_alone", "texts": texts.len(), "windows": windows, "triton_requests": calls,
               "max_document_logit_diff": max_logit, "max_probability_diff": max_probability,
               "verdict_flips_near_threshold": flips})
    );
    assert!(
        windows > TRITON_MAX_ROWS as u64,
        "no text fills more than one batch"
    );
    assert_eq!(calls, batches, "one Triton request per batch of windows");
    assert!(max_logit <= server.tolerance.logit, "{max_logit}");
    assert!(
        max_probability <= server.tolerance.probability,
        "{max_probability}"
    );
}

/// A copy of the layered package in `dir` with, per operating point of `points` and exit after
/// layer `L` past exit 0, the points `<point>@<L>+` and `<point>@<L>-`: the point with only that
/// exit's threshold moved up or down by `shift`.
fn shifted_package(package: &Path, dir: &Path, points: &[&str], shift: f64) {
    copy_dir(package, dir);
    let path = dir.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let layers: Vec<u64> = manifest["exits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|exit| exit["layer"].as_u64().unwrap())
        .collect();
    for point in points {
        for (moved, layer) in layers.iter().enumerate().skip(1) {
            for (sign, by) in [("+", shift), ("-", -shift)] {
                let shifted = format!("{point}@{layer}{sign}");
                for (index, exit) in manifest["exits"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .enumerate()
                {
                    let threshold = exit["thresholds"][point].as_f64().unwrap();
                    exit["thresholds"][&shifted] =
                        (threshold + if index == moved { by } else { 0.0 }).into();
                }
                manifest["document"]["thresholds"][&shifted] =
                    manifest["document"]["thresholds"][point].clone();
            }
        }
    }
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
}

/// Whether the in-process promoter score of `window` at the exit after `layer` lies within the
/// shift of `shifted` ([`shifted_package`]) of its threshold at `point`: with that threshold
/// moved up the window leaves there, moved down it goes on.
fn near_threshold(
    shifted: &mut LayeredExitEngine,
    windowing: &WolfWindowing,
    window: &WolfWindow,
    point: &str,
    layer: usize,
) -> bool {
    let (input_ids, attention_mask, sequence) = windowing
        .window_inputs(std::slice::from_ref(window))
        .unwrap();
    let batch = TokenBatch {
        input_ids,
        attention_mask,
        rows: 1,
        sequence,
    };
    let control = ScanControl::default();
    let mut leaves = |sign: &str| {
        shifted
            .chunks(&batch, &format!("{point}@{layer}{sign}"), &control)
            .unwrap()[0]
            .layer
            == layer
    };
    leaves("+") && !leaves("-")
}

/// The layered NTDB engine: exit 0 on the CPU, the rest on Triton in one request per batch,
/// gives each chunk the exit layer and class values of the in-process engine, and each document
/// its probability and verdict, at two operating points. A chunk may leave at another exit only
/// where its in-process promoter score lies within the probability tolerance of the exit's
/// threshold (counted); such a document's probability and verdict are not compared.
#[test]
fn the_layered_engine_on_triton_answers_as_in_process() {
    let Some(server) = server() else { return };
    let _ = models();
    let package = package();
    let wolf = wolf();
    let options = Default::default();
    let exit_0 = LayeredExit0::load(&package, &wolf, options).unwrap();
    let mut local =
        LayeredExitEngine::load(&package, &wolf.model_path().unwrap(), options, None, None)
            .unwrap();
    let client = with_env(&[(WOLF_URL, &server.url), (WOLF_TIMEOUT, SLOW)], || {
        TritonClient::new(&Default::default())
    })
    .unwrap()
    .unwrap();
    let mut remote =
        LayeredExitEngine::on_triton(&package, &wolf, client, Some(&exit_0.embeddings())).unwrap();
    assert!(remote.encoder().is_none());
    let engine = engine_model_name(&package, &read_manifest(&package).unwrap(), &wolf).unwrap();
    let windowing = WolfWindowing::load(&wolf)
        .unwrap()
        .with_batch_size(TRITON_MAX_ROWS);
    let control = ScanControl::default();
    let texts = injection_texts();
    let points = ["best_f1", "best_latency_in_f1"];
    let shifted_dir =
        std::env::temp_dir().join(format!("ark-triton-e2e-near-{}", std::process::id()));
    shifted_package(
        &package,
        &shifted_dir,
        &points,
        server.tolerance.probability,
    );
    // Loaded at the first chunk that leaves at another exit.
    let mut shifted: Option<LayeredExitEngine> = None;
    for point in points {
        let before = requests(&server.url, &engine);
        let (mut escalated, mut batches, mut flips, mut near) = (0, 0, 0, 0);
        let (mut max_logit, mut max_probability) = (0.0_f64, 0.0_f64);
        let mut layers = std::collections::BTreeMap::<usize, usize>::new();
        for (index, text) in texts.iter().enumerate() {
            let Some(signal) = exit_0
                .run(text, point, TRITON_MAX_ROWS, &control)
                .unwrap()
                .escalation()
            else {
                continue;
            };
            escalated += 1;
            batches += signal.spans.len().div_ceil(TRITON_MAX_ROWS) as u64;
            let expected = local
                .run_l3(&windowing, &signal, point, &control, None)
                .unwrap();
            let actual = remote
                .run_l3(&windowing, &signal, point, &control, None)
                .unwrap();
            let what = format!("{point}, text {index}");
            assert_eq!(actual.chunks.len(), expected.chunks.len(), "{what}");
            let mut moved = false;
            for (a, e) in actual.chunks.iter().zip(&expected.chunks) {
                assert_eq!(a.bytes, e.bytes, "{what}");
                *layers.entry(e.decided.layer).or_default() += 1;
                if a.decided.layer != e.decided.layer {
                    let layer = a.decided.layer.min(e.decided.layer);
                    let window = windowing
                        .token_windows(text, &control)
                        .unwrap()
                        .into_iter()
                        .find(|window| window.bytes == e.bytes)
                        .unwrap();
                    let shifted = shifted.get_or_insert_with(|| {
                        LayeredExitEngine::load(
                            &shifted_dir,
                            &wolf.model_path().unwrap(),
                            options,
                            None,
                            None,
                        )
                        .unwrap()
                    });
                    assert!(
                        near_threshold(shifted, &windowing, &window, point, layer),
                        "{what}: exit layer {} on Triton, {} in process, not near the \
                         threshold after layer {layer}",
                        a.decided.layer,
                        e.decided.layer
                    );
                    near += 1;
                    moved = true;
                    continue;
                }
                for (x, y) in a.decided.logits.iter().zip(e.decided.logits) {
                    max_logit = max_logit.max((x - y).abs());
                }
            }
            if moved {
                continue;
            }
            max_probability = max_probability
                .max((actual.document.probability - expected.document.probability).abs());
            flips += usize::from(verdict_flips(
                server.tolerance,
                actual.document.matched,
                expected.document.matched,
                expected.document.probability,
                expected.document.threshold,
                &what,
            ));
        }
        let calls = requests(&server.url, &engine) - before;
        println!(
            "{}",
            json!({"test": "layered_engine", "point": point, "texts": texts.len(),
                   "escalated": escalated, "chunk_exit_layers": layers, "triton_requests": calls,
                   "exit_layer_differs_near_threshold": near,
                   "max_class_value_diff": max_logit, "max_document_probability_diff": max_probability,
                   "verdict_flips_near_threshold": flips})
        );
        assert!(escalated > 0, "{point}: no text reached L3");
        assert_eq!(calls, batches, "{point}: one Triton request per batch");
        assert!(max_logit <= server.tolerance.logit, "{point}: {max_logit}");
        assert!(
            max_probability <= server.tolerance.probability,
            "{point}: {max_probability}"
        );
    }
    std::fs::remove_dir_all(&shifted_dir).unwrap();
}

/// mGLiNERx on Triton, its shared graph and two experts' BIO and fusion graphs, finds the
/// mentions it finds in process, with their scores; a mention on one side only lies at the
/// model's 0.5.
#[test]
fn mglinerx_on_triton_answers_as_in_process() {
    let Some(server) = server() else { return };
    let models = models();
    let experts = ["A", "K"].map(String::from);
    let local = Mglinerx::open(
        &models.mglinerx,
        &experts,
        ExecutionBackend::Cpu,
        Default::default(),
    )
    .unwrap();
    let config = patronus_ark_core::wolf::TritonConfig {
        url: Some(server.url.clone()),
        timeout_ms: Some(SLOW.parse().unwrap()),
    };
    let remote = RemoteMglinerx::new(&config, &experts).unwrap().unwrap();
    let remote = Mglinerx::with_graphs(&models.mglinerx, &experts, Box::new(remote)).unwrap();
    let labels: Vec<String> = ["person", "email", "phone number", "address", "organization"]
        .map(String::from)
        .to_vec();
    let shared = mglinerx_model(MglinerxGraph::Shared);
    let before = requests(&server.url, &shared);
    let texts = benchmark("dynamic_pii.jsonl", 40);
    let (mut mentions, mut near, mut max_score) = (0, 0, 0.0_f64);
    let mut windows = 0;
    let query = local
        .query(&labels, None, None, vec![0.5; labels.len()])
        .unwrap();
    for (index, text) in texts.iter().enumerate() {
        let found = |engine: &Mglinerx| {
            let document = engine.document(text);
            let mut found = std::collections::BTreeMap::new();
            for window in engine
                .windows(&document, 0..document.words.len(), &query, 256, 32)
                .unwrap()
            {
                for entity in engine
                    .predict(&document, window, &query, &Default::default())
                    .unwrap()
                {
                    found.insert((entity.label, entity.start, entity.end), entity.score);
                }
            }
            found
        };
        let document = local.document(text);
        windows += local
            .windows(&document, 0..document.words.len(), &query, 256, 32)
            .unwrap()
            .len();
        let expected = found(&local);
        let actual = found(&remote);
        for key in expected.keys().chain(actual.keys()) {
            match (expected.get(key), actual.get(key)) {
                (Some(e), Some(a)) => {
                    mentions += 1;
                    max_score = max_score.max(f64::from((a - e).abs()));
                }
                (Some(score), None) | (None, Some(score)) => {
                    near += 1;
                    assert!(
                        f64::from(score - 0.5).abs() <= server.tolerance.probability,
                        "text {index}: {key:?} at {score} on one side only"
                    );
                }
                (None, None) => unreachable!(),
            }
        }
    }
    let calls = requests(&server.url, &shared) - before;
    println!(
        "{}",
        json!({"test": "mglinerx", "texts": texts.len(), "mentions": mentions / 2,
               "one_side_near_threshold": near, "max_score_diff": max_score,
               "triton_requests": calls})
    );
    assert!(mentions > 0, "no mention found");
    assert_eq!(calls, windows as u64, "one shared-graph request per window");
    assert!(max_score <= server.tolerance.probability, "{max_score}");
}

/// Asserts Lion's heads on Triton (`actual`) give the in-process classes and label scores.
fn assert_same_heads(
    tolerance: Tolerance,
    actual: &[UnifiedModelOutput],
    expected: &[UnifiedModelOutput],
) -> f64 {
    assert_eq!(actual.len(), expected.len());
    let mut max_score = 0.0_f64;
    for (row, (actual, expected)) in actual.iter().zip(expected).enumerate() {
        assert_eq!(actual.heads.len(), expected.heads.len(), "row {row}");
        for (head, e) in &expected.heads {
            let a = &actual.heads[head];
            for (x, y) in a.label_scores.iter().zip(&e.label_scores) {
                assert_eq!(x.label, y.label);
                max_score = max_score.max((x.confidence - y.confidence).abs());
            }
            if a.class_name != e.class_name {
                // A tie in process: the two best scores lie within the tolerance.
                let mut scores: Vec<f64> = e.label_scores.iter().map(|s| s.confidence).collect();
                scores.sort_by(|x, y| y.total_cmp(x));
                assert!(
                    scores.len() < 2 || scores[0] - scores[1] <= 2.0 * tolerance.probability,
                    "row {row}, head {head}: {} on Triton, {} in process",
                    a.class_name,
                    e.class_name
                );
            }
        }
    }
    max_score
}

/// Lion (the Unified L3) on Triton gives each text the classes and label scores of every head
/// in process; a list longer than a batch goes in batches of 16.
#[test]
fn lion_on_triton_answers_as_in_process() {
    let Some(server) = server() else { return };
    let models = models();
    let backend = ExecutionBackend::Cpu;
    let mut local = LazyUnifiedOnnxClassifier::from_dir(&models.lion).unwrap();
    let mut remote = with_env(&[(LION_URL, &server.url), (LION_TIMEOUT, SLOW)], || {
        LazyUnifiedOnnxClassifier::from_dir(&models.lion)
    })
    .unwrap();
    let model = &lion_model();
    let texts = [
        benchmark("injection.jsonl", 12),
        benchmark("benign.jsonl", 12),
        benchmark("routing.jsonl", 10),
    ]
    .concat();
    let before = requests(&server.url, model);
    let expected = local
        .infer_batch(&texts, backend, Default::default())
        .unwrap();
    let actual = remote
        .infer_batch(&texts, backend, Default::default())
        .unwrap();
    let calls = requests(&server.url, model) - before;
    let max_score = assert_same_heads(server.tolerance, &actual, &expected);
    println!(
        "{}",
        json!({"test": "lion", "texts": texts.len(), "triton_requests": calls,
               "max_label_score_diff": max_score})
    );
    assert_eq!(calls, texts.len().div_ceil(TRITON_MAX_ROWS) as u64);
    assert!(max_score <= server.tolerance.probability, "{max_score}");
}

/// Posts `action` (`load` or `unload`) for `model` to Triton's repository API.
fn repository(url: &str, model: &str, action: &str) {
    ureq::post(&format!("{url}/v2/repository/models/{model}/{action}"))
        .send_string("")
        .unwrap();
}

fn ready(url: &str, model: &str) -> bool {
    ureq::get(&format!("{url}/v2/models/{model}/versions/1/ready"))
        .call()
        .is_ok()
}

/// A wrong model name, an oversize batch, a timeout and a model that is not ready each fail
/// with an error that says so, and the clients built before answer again once the model is
/// back, with nothing rebuilt.
#[test]
fn triton_failures_are_clear_and_recover() {
    let Some(server) = server() else { return };
    let models = models();
    let url = server.url.as_str();
    let wolf_model = wolf_model();
    let control = ScanControl::default();
    let mut report = serde_json::Map::new();
    let client = with_env(
        &[(WOLF_URL, url)],
        || TritonClient::new(&Default::default()),
    )
    .unwrap()
    .unwrap();
    let infer = |client: &TritonClient, model: &str, rows: usize, width: usize, control| {
        let ids = vec![5_i64; rows * width];
        let mask = vec![1_i64; rows * width];
        client
            .infer(
                model,
                rows,
                &[
                    TritonInput::Int64("input_ids", &ids),
                    TritonInput::Int64("attention_mask", &mask),
                ],
                &[("logits", 2)],
                control,
            )
            .and_then(|mut outputs| outputs.fp32("logits"))
    };

    // A wrong model name: refused at the ready check and on inference, naming the model.
    let unknown = "wolf_defender_small_unknown_fp32_2048";
    let error = client.ready(unknown).unwrap_err().to_string();
    assert!(error.contains(unknown), "{error}");
    report.insert("unknown_model_ready".into(), error.into());
    let error = infer(&client, unknown, 1, 8, &control)
        .unwrap_err()
        .to_string();
    assert!(error.contains(unknown), "{error}");
    report.insert("unknown_model_infer".into(), error.into());
    // The engine of another package (its manifest's name changed) has another name, which
    // Triton does not serve: the worker refuses to start.
    let package = package();
    let other = std::env::temp_dir().join(format!("ark-triton-e2e-{}", std::process::id()));
    copy_dir(&package, &other);
    let path = other.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest["name"] = "another package".into();
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let error = LayeredExitEngine::on_triton(&other, &wolf(), client.clone(), None)
        .err()
        .unwrap()
        .to_string();
    std::fs::remove_dir_all(&other).unwrap();
    assert!(
        error.contains("ntdb_engine_wolf_defender_small_"),
        "{error}"
    );
    report.insert("other_package_engine".into(), error.into());

    // An oversize batch: the client refuses more rows than Triton's max_batch_size, Wolf's
    // runner a larger batch size, and the server refuses such a request too.
    let error = infer(&client, &wolf_model, TRITON_MAX_ROWS + 1, 8, &control)
        .unwrap_err()
        .to_string();
    assert!(error.contains("1 to 16 rows, not 17"), "{error}");
    report.insert("oversize_batch_client".into(), error.into());
    let mut seventeen = wolf();
    seventeen.execution.batch_size = TRITON_MAX_ROWS + 1;
    let error = with_env(&[(WOLF_URL, url)], || {
        WolfRunner::new(&seventeen, ExecutionBackend::Cpu, Default::default())
    })
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("at most 16 windows"), "{error}");
    report.insert("oversize_batch_runner".into(), error.into());
    let rows = TRITON_MAX_ROWS + 1;
    let tokens = vec![5_i64; rows * 8];
    let status = match ureq::post(&format!("{url}/v2/models/{wolf_model}/versions/1/infer"))
        .send_json(json!({"inputs": [
            {"name": "input_ids", "shape": [rows, 8], "datatype": "INT64", "data": tokens},
            {"name": "attention_mask", "shape": [rows, 8], "datatype": "INT64", "data": tokens},
        ]})) {
        Err(ureq::Error::Status(status, response)) => {
            report.insert(
                "oversize_batch_server".into(),
                response.into_string().unwrap().into(),
            );
            status
        }
        other => panic!("Triton answered 17 rows: {other:?}"),
    };
    assert_eq!(status, 400);

    // A timeout: a scan's deadline and the client's own timeout (1 ms) end the wait at once;
    // a client with a long enough timeout answers the same request. Triton still runs what the
    // clients gave up on: the test waits until it has, so the next request does not wait behind it.
    let answered = requests(url, &wolf_model);
    let deadline = ScanControl::with_timeout(Duration::from_millis(50)).unwrap();
    let started = Instant::now();
    let error = infer(&client, &wolf_model, server.slow_rows, 2048, &deadline).unwrap_err();
    assert!(matches!(error, ScanError::DeadlineExceeded), "{error}");
    assert!(started.elapsed() < Duration::from_secs(1));
    let hasty = with_env(&[(WOLF_URL, url), (WOLF_TIMEOUT, "1")], || {
        TritonClient::new(&Default::default())
    })
    .unwrap()
    .unwrap();
    let started = Instant::now();
    let error = infer(&hasty, &wolf_model, 1, 8, &control)
        .unwrap_err()
        .to_string();
    assert!(started.elapsed() < Duration::from_secs(1), "{error}");
    assert!(error.contains("timed out"), "{error}");
    report.insert("client_timeout".into(), error.into());
    // The batch the deadline gave up on runs first; the small request after it is quick.
    wait_until(|| requests(url, &wolf_model) > answered);
    let patient = with_env(&[(WOLF_URL, url), (WOLF_TIMEOUT, SLOW)], || {
        TritonClient::new(&Default::default())
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        infer(&patient, &wolf_model, server.slow_rows, 2048, &control)
            .unwrap()
            .len(),
        server.slow_rows * 2
    );

    // Not ready: every model unloaded, as while Triton restarts. The clients built before fail
    // and a new Wolf runner refuses to start; once the models are loaded again, the same
    // clients answer as before.
    let wolf = wolf();
    let backend = ExecutionBackend::Cpu;
    let triton = [(WOLF_URL, url), (WOLF_TIMEOUT, SLOW)];
    let mut runner = with_env(&triton, || {
        WolfRunner::new(&wolf, backend, Default::default())
    })
    .unwrap();
    let exit_0 = LayeredExit0::load(&package, &wolf, Default::default()).unwrap();
    let mut engine =
        LayeredExitEngine::on_triton(&package, &wolf, patient, Some(&exit_0.embeddings())).unwrap();
    let windowing = WolfWindowing::load(&wolf)
        .unwrap()
        .with_batch_size(TRITON_MAX_ROWS);
    let (text, signal) = injection_texts()
        .into_iter()
        .find_map(|text| {
            let signal = exit_0
                .run(&text, "best_f1", TRITON_MAX_ROWS, &control)
                .unwrap()
                .escalation()?;
            Some((text, signal))
        })
        .expect("a text that reaches L3");
    let mut lion = with_env(&[(LION_URL, url), (LION_TIMEOUT, SLOW)], || {
        LazyUnifiedOnnxClassifier::from_dir(&models.lion)
    })
    .unwrap();
    let lion_texts = vec![text.clone()];
    let experts = ["A".to_string()];
    let mglinerx_config = patronus_ark_core::wolf::TritonConfig {
        url: Some(url.to_string()),
        timeout_ms: Some(SLOW.parse().unwrap()),
    };
    let mut mglinerx = Mglinerx::with_graphs(
        &models.mglinerx,
        &experts,
        Box::new(
            RemoteMglinerx::new(&mglinerx_config, &experts)
                .unwrap()
                .unwrap(),
        ),
    )
    .unwrap();
    let pii_labels = ["person".to_string()];
    let pii_query = mglinerx.query(&pii_labels, None, None, vec![0.5]).unwrap();
    let pii_text = "Contact Jane Doe at jane.doe@example.com.";
    let answers = |runner: &mut WolfRunner,
                   engine: &mut LayeredExitEngine,
                   lion: &mut LazyUnifiedOnnxClassifier,
                   mglinerx: &mut Mglinerx| {
        [
            runner
                .scan(&text)
                .map(|result| result.attack_probability.to_string())
                .map_err(|error| error.to_string()),
            engine
                .run_l3(&windowing, &signal, "best_f1", &control, None)
                .map(|run| run.document.probability.to_string())
                .map_err(|error| error.to_string()),
            lion.infer_batch(&lion_texts, backend, Default::default())
                .map(|rows| format!("{:?}", rows[0].heads["injection"].class_name))
                .map_err(|error| error.to_string()),
            {
                let document = mglinerx.document(pii_text);
                mglinerx
                    .windows(&document, 0..document.words.len(), &pii_query, 256, 32)
                    .and_then(|windows| {
                        windows
                            .into_iter()
                            .try_fold(Vec::new(), |mut found, window| {
                                found.extend(
                                    mglinerx.predict(&document, window, &pii_query, &control)?,
                                );
                                Ok(found)
                            })
                    })
                    .map(|found| format!("{found:?}"))
                    .map_err(|error| error.to_string())
            },
        ]
    };
    let before =
        answers(&mut runner, &mut engine, &mut lion, &mut mglinerx).map(|answer| answer.unwrap());
    let engine_model =
        engine_model_name(&package, &read_manifest(&package).unwrap(), &wolf).unwrap();
    let lion_model = lion_model();
    let shared_model = mglinerx_model(MglinerxGraph::Shared);
    let served = [
        wolf_model.as_str(),
        engine_model.as_str(),
        lion_model.as_str(),
        shared_model.as_str(),
    ];
    for model in served {
        repository(url, model, "unload");
    }
    wait_until(|| served.iter().all(|model| !ready(url, model)));
    let down = answers(&mut runner, &mut engine, &mut lion, &mut mglinerx);
    for (model, answer) in served.iter().zip(&down) {
        let error = answer.as_ref().unwrap_err().to_string();
        assert!(error.contains(model), "{model}: {error}");
        report.insert(
            format!("not_ready_{}", &model[..model.find('_').unwrap()]),
            error.into(),
        );
    }
    let error = with_env(&triton, || {
        WolfRunner::new(&wolf, backend, Default::default())
    })
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains(&wolf_model), "{error}");
    report.insert("not_ready_new_wolf_runner".into(), error.into());
    for model in served {
        repository(url, model, "load");
    }
    wait_until(|| served.iter().all(|model| ready(url, model)));
    let again =
        answers(&mut runner, &mut engine, &mut lion, &mut mglinerx).map(|answer| answer.unwrap());
    assert_eq!(again, before, "the same answers once the models are back");
    println!("{}", json!({"test": "failures", "errors": report}));
}

/// Polls `done` until it holds, for at most ten minutes (a CPU server loads Wolf's fp32 graph
/// twice).
fn wait_until(mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(600),
            "Triton did not settle"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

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
