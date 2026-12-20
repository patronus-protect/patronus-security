// SPDX-License-Identifier: AGPL-3.0-only
//! L3 of the layered NTDB engine on Triton (`PATRONUS_WOLF_TRITON_URL`): the engine graph
//! ([`super::cut::engine_graph`]) of a package and its Wolf model, one call per batch of the
//! chunks exit 0 let go on. Exit 0 (Ark's L2) stays on the CPU worker.
use std::path::Path;

use patronus_ark_core::wolf::{
    wolf_triton_model, TritonClient, TritonInput, WolfConfig, TRITON_MAX_ROWS,
    TRITON_MAX_TIMEOUT_MS,
};
use patronus_ark_core::ScanControl;

use super::cut::engine_graph::{ExitGraphs, ENGINE_EXIT_LAYER, ENGINE_LOGITS, ENGINE_THRESHOLDS};
use super::encoder::{SegmentedEncoder, TokenBatch};
use super::engine::ChunkLogits;
use super::manifest::LayeredExitManifest;
use crate::ml::ntdb_executor::{ntdb_error, NtdbResult};

/// The build of the engine model: the graph [`engine_graph`] builds and its Triton config
/// ([`engine_model_config`]). Raise it with every change of either, so the new model gets a new
/// name and a server that still serves the old one is refused. The test
/// `the_engine_model_builder_has_its_version` fails until it is raised.
const ENGINE_MODEL_VERSION: u32 = 2;

/// The Triton model name of the engine graph of the package in `package_dir` (`manifest`) on
/// the Wolf model and export of `wolf`: the Wolf model's id and a digest of everything the model
/// is built from, without building it: [`ENGINE_MODEL_VERSION`], Wolf's Triton model (its id,
/// pinned revision and export, as Wolf alone names it on Triton; the export tool builds only
/// from a bundle at that revision), the package's manifest as parsed (a copy that differs only
/// in its formatting keeps the name) and its model files. A server that serves another package,
/// export or build of the model is refused.
pub fn engine_model_name(
    package_dir: &Path,
    manifest: &LayeredExitManifest,
    wolf: &WolfConfig,
) -> NtdbResult<String> {
    let spec = wolf.model.spec();
    let mut digest = blake3::Hasher::new();
    digest.update(&ENGINE_MODEL_VERSION.to_le_bytes());
    digest.update(wolf_triton_model(spec, wolf.precision.resolve()?.as_str()).as_bytes());
    let parsed = serde_json::to_vec(manifest)
        .map_err(|error| ntdb_error(format!("failed to encode the package manifest: {error}")))?;
    let mut part = |name: &str, bytes: &[u8]| {
        for part in [name.as_bytes(), &(bytes.len() as u64).to_le_bytes(), bytes] {
            digest.update(part);
        }
    };
    part("manifest.json", &parsed);
    for file in manifest.files() {
        part(file, &package_file(package_dir, file)?);
    }
    Ok(format!(
        "ntdb_engine_{}_{}",
        spec.id.replace('-', "_"),
        &digest.finalize().to_hex()[..16]
    ))
}

/// The Triton config of the engine model `name` of the package `manifest`, on instances of
/// `kind` (`KIND_GPU` or `KIND_CPU`): up to [`TRITON_MAX_ROWS`] rows per request, and a request
/// waits in the queue as long as a client may wait for it ([`TRITON_MAX_TIMEOUT_MS`]).
pub fn engine_model_config(name: &str, manifest: &LayeredExitManifest, kind: &str) -> String {
    let exits = manifest.exits.len();
    let queue_timeout = TRITON_MAX_TIMEOUT_MS * 1000;
    format!(
        r#"name: "{name}"
backend: "onnxruntime"
max_batch_size: {TRITON_MAX_ROWS}
version_policy {{ specific {{ versions: [1] }} }}
input [
  {{ name: "input_ids" data_type: TYPE_INT64 dims: [-1] }},
  {{ name: "attention_mask" data_type: TYPE_INT64 dims: [-1] }},
  {{ name: "{ENGINE_THRESHOLDS}" data_type: TYPE_FP32 dims: [{exits}] }}
]
output [
  {{ name: "{ENGINE_EXIT_LAYER}" data_type: TYPE_INT64 dims: [1] }},
  {{ name: "{ENGINE_LOGITS}" data_type: TYPE_FP32 dims: [2] }}
]
dynamic_batching {{
  max_queue_delay_microseconds: 5000
  default_queue_policy {{
    max_queue_size: 256
    timeout_action: REJECT
    default_timeout_microseconds: {queue_timeout}
  }}
}}
instance_group [{{ count: 1 kind: {kind} }}]
"#
    )
}

/// The package file `file` of the package in `package_dir`.
fn package_file(package_dir: &Path, file: &str) -> NtdbResult<Vec<u8>> {
    let path = package_dir.join(file);
    std::fs::read(&path)
        .map_err(|error| ntdb_error(format!("failed to read {}: {error}", path.display())))
}

/// The engine graph of the package in `package_dir` (`manifest`) on the L3 model file `model`.
fn engine_graph(
    package_dir: &Path,
    manifest: &LayeredExitManifest,
    model: &Path,
) -> NtdbResult<Vec<u8>> {
    let layers = manifest.exit_layers();
    // The probe batches tell which shared tensors are batched, as for the local encoder.
    let batched = SegmentedEncoder::load(model, &layers, Default::default(), None, None)?
        .batched_side_tensors();
    let bytes = super::cut::model_bytes(model)
        .map_err(|error| ntdb_error(format!("failed to read {}: {error}", model.display())))?;
    let read = |file: &str| package_file(package_dir, file);
    let exits = manifest
        .exits
        .iter()
        .map(|exit| {
            Ok(ExitGraphs {
                layer: exit.layer,
                heads: exit
                    .heads
                    .iter()
                    .map(|head| read(head))
                    .collect::<NtdbResult<_>>()?,
                probe: exit.probe.as_deref().map(read).transpose()?,
                promoter: read(&exit.promoter)?,
            })
        })
        .collect::<NtdbResult<Vec<_>>>()?;
    super::cut::cut(&bytes, &layers, super::cut::SharedTensors::Passed)
        .and_then(|cut| cut.engine(&exits, &batched))
        .map_err(|error| {
            ntdb_error(format!(
                "failed to build the engine graph of {}: {error}",
                model.display()
            ))
        })
}

/// Writes the engine graph of the package in `package_dir` (`manifest`) on the L3 model file
/// `model` to `path`, with the external data files of `model` it references. The graph keeps
/// Wolf's weights as Wolf's graph holds them: in Core's model cache they sit in an external data
/// file next to the graph (`model.onnx.data`), which must lie next to the engine graph too.
pub fn write_engine_model(
    package_dir: &Path,
    manifest: &LayeredExitManifest,
    model: &Path,
    path: &Path,
) -> NtdbResult<()> {
    let graph = engine_graph(package_dir, manifest, model)?;
    let failed =
        |error: std::io::Error| ntdb_error(format!("failed to write {}: {error}", path.display()));
    // Wolf's graph with its data files, then the engine graph in its place.
    patronus_ark_core::onnx::copy_graph(model, path).map_err(failed)?;
    std::fs::write(path, graph).map_err(failed)
}

/// The float32 threshold the engine graph compares a promoter score with: the smallest float32
/// not below `threshold`, so `score < engine_threshold(threshold)` holds exactly when the
/// in-process engine's `f64::from(score) < threshold` does.
fn engine_threshold(threshold: f64) -> f32 {
    let rounded = threshold as f32;
    if f64::from(rounded) < threshold {
        rounded.next_up()
    } else {
        rounded
    }
}

/// Per row of a batch of `rows` and package exit, the engine graph's threshold at
/// `operating_point` of `manifest`.
fn engine_thresholds(
    manifest: &LayeredExitManifest,
    operating_point: &str,
    rows: usize,
) -> NtdbResult<Vec<f32>> {
    let point = manifest
        .exits
        .iter()
        .map(|exit| {
            exit.thresholds
                .get(operating_point)
                .map(|threshold| engine_threshold(*threshold))
                .ok_or_else(|| {
                    ntdb_error(format!(
                        "layered NTDB package has no operating point {operating_point}"
                    ))
                })
        })
        .collect::<NtdbResult<Vec<_>>>()?;
    Ok(point.repeat(rows))
}

/// The engine graph of a package on Triton.
pub struct TritonEngine {
    client: TritonClient,
    model: String,
}

impl TritonEngine {
    /// The engine of the package in `package_dir` (`manifest`) on the Wolf model of `wolf`,
    /// served by `client`; its model ([`engine_model_name`]) must report ready. Nothing of the
    /// graph is built or loaded here.
    pub fn connect(
        package_dir: &Path,
        manifest: &LayeredExitManifest,
        wolf: &WolfConfig,
        client: TritonClient,
    ) -> NtdbResult<Self> {
        let model = engine_model_name(package_dir, manifest, wolf)?;
        client.ready(&model)?;
        Ok(Self { client, model })
    }

    /// Each row of `batch` (one chunk exit 0 kept) decided at `operating_point` of the package
    /// `manifest` from layer 1 on, in one call; a cancelled or timed-out `control` stops waiting
    /// for it.
    pub fn chunks(
        &self,
        manifest: &LayeredExitManifest,
        batch: &TokenBatch,
        operating_point: &str,
        control: &ScanControl,
    ) -> NtdbResult<Vec<ChunkLogits>> {
        let thresholds = engine_thresholds(manifest, operating_point, batch.rows)?;
        let mut outputs = self.client.infer(
            &self.model,
            batch.rows,
            &[
                TritonInput::Int64("input_ids", &batch.input_ids),
                TritonInput::Int64("attention_mask", &batch.attention_mask),
                TritonInput::Fp32(ENGINE_THRESHOLDS, &thresholds),
            ],
            &[(ENGINE_EXIT_LAYER, 1), (ENGINE_LOGITS, 2)],
            control,
        )?;
        let (layers, logits) = (
            outputs.int64(ENGINE_EXIT_LAYER)?,
            outputs.fp32(ENGINE_LOGITS)?,
        );
        let decided = manifest.exit_layers()[1..]
            .iter()
            .copied()
            .chain([manifest.l3_model.layers])
            .collect::<Vec<_>>();
        layers
            .iter()
            .zip(logits.as_chunks::<2>().0)
            .map(|(layer, [benign, attack])| {
                let layer = usize::try_from(*layer)
                    .ok()
                    .filter(|layer| decided.contains(layer))
                    .ok_or_else(|| {
                        ntdb_error(format!(
                            "the engine on Triton decided a chunk after layer {layer}, not an exit"
                        ))
                    })?;
                Ok(ChunkLogits {
                    layer,
                    logits: [f64::from(*benign), f64::from(*attack)],
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml::layered::engine::{read_manifest, LayeredExitEngine};
    use crate::pipeline::layered_test_slot::layered_wolf_slot;
    use ort::session::{Session, SessionInputValue};
    use ort::value::{DynValue, Tensor};
    use patronus_ark_core::wolf::WolfPrecision;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    /// The fixture's Wolf: its fp16 export.
    fn fp16() -> WolfConfig {
        WolfConfig {
            precision: WolfPrecision::Fp16,
            ..Default::default()
        }
    }

    /// The Core config of the Wolf slot of `layered_wolf_slot` in `dir`.
    fn fixture_wolf(dir: &Path) -> WolfConfig {
        WolfConfig {
            bundle_dir: Some(dir.to_path_buf()),
            ..fp16()
        }
    }

    fn session(model: &[u8]) -> Session {
        crate::ml::onnx::new_session_builder()
            .unwrap()
            .commit_from_memory(model)
            .unwrap()
    }

    /// The values of an output as Triton's JSON gives them: its datatype, shape and data (an
    /// fp16 output widened to FP32, as the deployed export casts it).
    fn json_output(name: &str, value: &DynValue) -> serde_json::Value {
        let (datatype, shape, data): (&str, Vec<i64>, Vec<serde_json::Value>) =
            if let Ok((shape, values)) = value.try_extract_tensor::<i64>() {
                (
                    "INT64",
                    shape.to_vec(),
                    values.iter().map(|v| (*v).into()).collect(),
                )
            } else if let Ok((shape, values)) = value.try_extract_tensor::<f32>() {
                (
                    "FP32",
                    shape.to_vec(),
                    values.iter().map(|v| (*v).into()).collect(),
                )
            } else {
                let (shape, values) = value.try_extract_tensor::<half::f16>().unwrap();
                let values = values.iter().map(|v| v.to_f32().into()).collect();
                ("FP32", shape.to_vec(), values)
            };
        serde_json::json!({"name": name, "datatype": datatype, "shape": shape, "data": data})
    }

    /// The in-test Triton server of [`triton`].
    struct TestTriton {
        origin: String,
        /// The infer requests per model name.
        counts: Arc<Mutex<HashMap<String, usize>>>,
        /// While on, every model is not ready, as while Triton restarts.
        restarting: Arc<AtomicBool>,
    }

    /// A Triton HTTP V2 server for the tests, on ONNX Runtime in process: the model `engine`
    /// (name, ONNX bytes) under its name and `wolf` under every other name.
    fn triton(engine: (String, Vec<u8>), wolf: Vec<u8>) -> TestTriton {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let counts = Arc::new(Mutex::new(HashMap::new()));
        let seen = Arc::clone(&counts);
        let restarting = Arc::new(AtomicBool::new(false));
        let not_ready = Arc::clone(&restarting);
        let (engine, engine_session) = (engine.0, session(&engine.1));
        let mut sessions = [engine_session, session(&wolf)];
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                let mut reader = BufReader::new(socket.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let (method, path) = {
                    let mut parts = line.split_whitespace();
                    (
                        parts.next().unwrap().to_string(),
                        parts.next().unwrap().to_string(),
                    )
                };
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header == "\r\n" {
                        break;
                    }
                    if let Some(value) = header.to_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let model = path
                    .strip_prefix("/v2/models/")
                    .and_then(|rest| rest.split('/').next())
                    .unwrap_or_default()
                    .to_string();
                let session = &mut sessions[usize::from(model != engine)];
                let (status, reply) = match method.as_str() {
                    _ if not_ready.load(Ordering::SeqCst) => (
                        "503 Service Unavailable",
                        serde_json::json!({"error": format!("model {model} is not ready")}),
                    ),
                    "GET" => ("200 OK", serde_json::json!({})),
                    _ => {
                        *seen.lock().unwrap().entry(model.clone()).or_insert(0) += 1;
                        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let inputs: Vec<(std::borrow::Cow<str>, SessionInputValue)> = request
                            ["inputs"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|input| {
                                let shape: Vec<usize> =
                                    serde_json::from_value(input["shape"].clone()).unwrap();
                                let name = input["name"].as_str().unwrap().to_string();
                                let value: SessionInputValue = if input["datatype"] == "INT64" {
                                    let data: Vec<i64> =
                                        serde_json::from_value(input["data"].clone()).unwrap();
                                    Tensor::from_array((shape, data)).unwrap().into()
                                } else {
                                    let data: Vec<f32> =
                                        serde_json::from_value(input["data"].clone()).unwrap();
                                    Tensor::from_array((shape, data)).unwrap().into()
                                };
                                (name.into(), value)
                            })
                            .collect();
                        let outputs = session.run(inputs).unwrap();
                        let outputs: Vec<serde_json::Value> = request["outputs"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|output| {
                                let name = output["name"].as_str().unwrap();
                                json_output(name, &outputs[name])
                            })
                            .collect();
                        (
                            "200 OK",
                            serde_json::json!({"model_name": model, "model_version": "1", "outputs": outputs}),
                        )
                    }
                };
                let reply = reply.to_string();
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        TestTriton {
            origin,
            counts,
            restarting,
        }
    }

    fn assert_same(actual: &[ChunkLogits], expected: &[ChunkLogits], what: &str) {
        assert_eq!(actual.len(), expected.len(), "{what}");
        for (actual, expected) in actual.iter().zip(expected) {
            assert_eq!(actual.layer, expected.layer, "{what}");
            // float32 graphs in another node order: relative float32 rounding.
            for (a, e) in actual.logits.iter().zip(expected.logits) {
                assert!(
                    (a - e).abs() <= 1e-5 * e.abs().max(1.0),
                    "{what}: {a} versus {e}"
                );
            }
        }
    }

    /// Five chunks of up to 7 tokens of the wide test encoder's vocabulary, two of them padded.
    fn wide_batch() -> TokenBatch {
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

    /// The engine graph decides every row of a batch as the in-process engine does, on the wide
    /// test encoder: exits after layers 0, 3, 5 and 7 of 9, probes from the second exit on, so
    /// the later promoters read the earlier exits' decisions and probes. Each row has its own
    /// thresholds: one batch mixes rows that leave at each later exit with rows that run the
    /// whole model, and thresholds across the promoters' range let rows leave by their scores.
    #[test]
    fn the_engine_graph_decides_every_row_as_the_local_engine() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l3_early_exit_wide");
        let dir = std::env::temp_dir().join(format!("ark-engine-graph-{}", std::process::id()));
        let package = dir.join("package");
        for exit in std::fs::read_dir(fixture.join("package")).unwrap() {
            let exit = exit.unwrap().path();
            if exit.is_dir() {
                let target = package.join(exit.file_name().unwrap());
                std::fs::create_dir_all(&target).unwrap();
                for file in std::fs::read_dir(&exit).unwrap() {
                    let file = file.unwrap().path();
                    std::fs::copy(&file, target.join(file.file_name().unwrap())).unwrap();
                }
            }
        }
        // Points `grid_<i>`: every exit's threshold at one value of the promoters' range
        // (-0.5, 1).
        let grid: Vec<f64> = (0..=150)
            .map(|step| -0.5 + f64::from(step) * 0.01)
            .collect();
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.join("package/manifest.json")).unwrap())
                .unwrap();
        for (index, threshold) in grid.iter().enumerate() {
            let point = format!("grid_{index}");
            for exit in manifest["exits"].as_array_mut().unwrap() {
                exit["thresholds"][&point] = (*threshold).into();
            }
            manifest["document"]["thresholds"][&point] = 0.5.into();
        }
        std::fs::write(
            package.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let model = fixture.join("model.onnx");
        let manifest = read_manifest(&package).unwrap();
        let mut graph = session(&engine_graph(&package, &manifest, &model).unwrap());
        let mut engine =
            LayeredExitEngine::load(&package, &model, Default::default(), None, None).unwrap();
        let batch = wide_batch();
        let control = ScanControl::default();
        let shape = [batch.rows, batch.sequence];
        let mut run = |points: &[&str]| -> Vec<ChunkLogits> {
            let thresholds: Vec<f32> = points
                .iter()
                .flat_map(|point| engine_thresholds(&manifest, point, 1).unwrap())
                .collect();
            let outputs = graph
                .run(ort::inputs![
                    "input_ids" => Tensor::from_array((shape, batch.input_ids.clone())).unwrap(),
                    "attention_mask" => Tensor::from_array((shape, batch.attention_mask.clone())).unwrap(),
                    ENGINE_THRESHOLDS => Tensor::from_array(([batch.rows, manifest.exits.len()], thresholds)).unwrap(),
                ])
                .unwrap();
            let (_, layers) = outputs[ENGINE_EXIT_LAYER]
                .try_extract_tensor::<i64>()
                .unwrap();
            let (_, logits) = outputs[ENGINE_LOGITS].try_extract_tensor::<f32>().unwrap();
            layers
                .iter()
                .zip(logits.as_chunks::<2>().0)
                .map(|(layer, [benign, attack])| ChunkLogits {
                    layer: *layer as usize,
                    logits: [f64::from(*benign), f64::from(*attack)],
                })
                .collect()
        };
        let mut local = |point: &str| engine.chunks(&batch, point, &control).unwrap();

        let points = [
            "exit_at_3",
            "exit_at_5",
            "exit_at_7",
            "continue",
            "exit_at_5",
        ];
        let expected: Vec<ChunkLogits> = points
            .iter()
            .enumerate()
            .map(|(row, point)| local(point).swap_remove(row))
            .collect();
        assert_eq!(
            expected.iter().map(|row| row.layer).collect::<Vec<_>>(),
            [3, 5, 7, 9, 5]
        );
        assert_same(&run(&points), &expected, "rows leave at every exit");

        let mut split = 0;
        for index in 0..grid.len() {
            let point = format!("grid_{index}");
            let expected = local(&point);
            split += usize::from(expected.iter().any(|row| row.layer != expected[0].layer));
            assert_same(&run(&[point.as_str(); 5]), &expected, &point);
        }
        assert!(split > 0, "no threshold of the grid splits the batch");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Regression: the engine model was written without the external data file of Wolf's graph,
    /// where Core's model cache keeps Wolf's weights (`model.onnx.data`); Triton refused the
    /// model ("External data path does not exist"). The file comes along now.
    #[test]
    fn the_engine_model_brings_wolfs_external_weights() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l3_early_exit_wide");
        let package = fixture.join("package");
        let dir = std::env::temp_dir().join(format!("ark-engine-model-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("wolf")).unwrap();
        std::fs::create_dir_all(dir.join("engine")).unwrap();
        let model = dir.join("wolf/model.onnx");
        std::fs::copy(fixture.join("model.onnx"), &model).unwrap();
        assert!(patronus_ark_core::onnx::externalize_weights(&model).unwrap());
        let engine = dir.join("engine/model.onnx");
        write_engine_model(&package, &read_manifest(&package).unwrap(), &model, &engine).unwrap();
        // Loads on its own, as Triton loads it, and is the graph the builder builds.
        crate::ml::onnx::new_session_builder()
            .unwrap()
            .commit_from_file(&engine)
            .unwrap();
        assert_eq!(
            std::fs::read(&engine).unwrap(),
            engine_graph(&package, &read_manifest(&package).unwrap(), &model).unwrap()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Each build of the engine model and its digest. Version 1 digested the engine graph of the
    /// wide test encoder's package; from version 2 on the digest covers the engine graphs of
    /// both test packages and the model's Triton config. A change of the graph builder or the
    /// config changes the digest: add a line with the next version and the new digest, and
    /// raise [`ENGINE_MODEL_VERSION`] to it, so the new model gets a new name.
    const ENGINE_MODEL_BUILDS: &[(u32, &str)] = &[
        (
            1,
            "465e614f2c39b4e37444b7771f6b505f1119341a7993419a39d14079e9e5bb94",
        ),
        (
            2,
            "41e020c4b5a7b24b1f15e76b7cdb1919ff40a7c7d976d282f039b6c340b38ad4",
        ),
    ];

    /// The engine model builder's output is the one its version names, on two test packages:
    /// the wide test encoder's (exits after layers 0, 3, 5 and 7 of 9, so the later promoters
    /// read the deltas of three probes) and the tiny Wolf fixture's (Wolf's graph with its shared
    /// tensors, exits after layers 0 and 2 of 4: one probe, no deltas).
    #[test]
    fn the_engine_model_builder_has_its_version() {
        let mut digest = blake3::Hasher::new();
        for fixture in ["l3_early_exit_wide", "l3_early_exit_wolf"] {
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(fixture);
            let package = fixture.join("package");
            let manifest = read_manifest(&package).unwrap();
            digest.update(&engine_graph(&package, &manifest, &fixture.join("model.onnx")).unwrap());
            digest.update(engine_model_config("engine", &manifest, "KIND_GPU").as_bytes());
        }
        let digest = digest.finalize().to_hex().to_string();
        let (version, expected) = ENGINE_MODEL_BUILDS.last().unwrap();
        assert_eq!(
            (*version, *expected),
            (ENGINE_MODEL_VERSION, digest.as_str()),
            "the engine model changed: add ({}, \"{digest}\") to ENGINE_MODEL_BUILDS and raise \
             ENGINE_MODEL_VERSION to it",
            ENGINE_MODEL_VERSION + 1
        );
        for (index, (version, digest)) in ENGINE_MODEL_BUILDS.iter().enumerate() {
            assert!(
                ENGINE_MODEL_BUILDS[..index]
                    .iter()
                    .all(|(old, old_digest)| old < version && old_digest != digest),
                "every build has a higher version and its own digest"
            );
        }
    }

    /// Regression: Lion's Triton model rejected a request after 250 ms in its queue, Wolf's and
    /// the engine's after 10 s, while a client may wait up to 30 s. Every model that queues
    /// requests now holds one as long as a client may wait; GLiNER's does not queue.
    #[test]
    fn every_triton_model_holds_a_request_as_long_as_a_client_may_wait() {
        let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ark-api/deploy/l3-triton");
        let package =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l3_early_exit_wide/package");
        let mut configs = vec![(
            "engine".to_string(),
            engine_model_config("engine", &read_manifest(&package).unwrap(), "KIND_GPU"),
        )];
        for entry in std::fs::read_dir(&deploy).unwrap() {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_some_and(|extension| extension == "pbtxt")
            {
                configs.push((
                    path.display().to_string(),
                    std::fs::read_to_string(&path).unwrap(),
                ));
            }
        }
        let bound = format!(
            "default_timeout_microseconds: {}\n",
            TRITON_MAX_TIMEOUT_MS * 1000
        );
        let queued: Vec<&str> = configs
            .iter()
            .filter(|(_, config)| config.contains("default_queue_policy"))
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            queued.len(),
            3,
            "Lion, Wolf and the engine queue: {queued:?}"
        );
        for (name, config) in &configs {
            assert_eq!(
                config.contains("default_queue_policy"),
                config.contains(&bound),
                "{name}: {config}"
            );
        }
    }

    /// Regression: a worker built the whole engine graph (Wolf's graph read and cut, probe
    /// sessions) only to name the model, on every load. The name comes from what the graph is
    /// built from now, without reading Wolf's graph, and changes with each of those inputs.
    #[test]
    fn the_engine_model_is_named_without_building_its_graph() {
        let (dir, _) = layered_wolf_slot("ark-engine-name");
        let package = dir.path().join("package");
        let wolf = fixture_wolf(dir.path());
        let name = |wolf: &WolfConfig| {
            engine_model_name(&package, &read_manifest(&package).unwrap(), wolf).unwrap()
        };
        let named = name(&wolf);
        assert!(
            named.starts_with("ntdb_engine_wolf_defender_small_"),
            "{named}"
        );
        // Wolf's graph is never read.
        std::fs::write(wolf.model_path().unwrap(), b"not an ONNX graph").unwrap();
        assert_eq!(name(&wolf), named);
        // Another export of Wolf, another name.
        let fp32 = WolfConfig {
            precision: WolfPrecision::Fp32,
            ..wolf.clone()
        };
        assert_ne!(name(&fp32), named);
        // Another file of the package, another name.
        let manifest = read_manifest(&package).unwrap();
        let promoter = package.join(&manifest.exits.last().unwrap().promoter);
        let mut bytes = std::fs::read(&promoter).unwrap();
        bytes.push(0);
        std::fs::write(&promoter, bytes).unwrap();
        assert_ne!(name(&wolf), named);
    }

    /// Regression: two copies of one package whose `manifest.json` differed only by a trailing
    /// newline gave the engine two names, so a worker refused the model exported from the other
    /// copy. The name digests the manifest as parsed now; a change of its content still renames.
    #[test]
    fn a_package_copy_that_differs_only_in_formatting_keeps_its_engine_name() {
        let (dir, _) = layered_wolf_slot("ark-engine-format");
        let package = dir.path().join("package");
        let wolf = fixture_wolf(dir.path());
        let name = || engine_model_name(&package, &read_manifest(&package).unwrap(), &wolf);
        let named = name().unwrap();
        let path = package.join("manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let pretty = format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap());
        std::fs::write(&path, pretty).unwrap();
        assert_eq!(name().unwrap(), named);
        let mut changed = manifest;
        changed["exits"][1]["thresholds"]["best_f1"] = 0.123.into();
        std::fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_ne!(name().unwrap(), named);
    }

    /// Regression: the engine graph compared a promoter score with the threshold rounded to the
    /// nearest float32, the in-process engine with the float64 threshold, so a score between
    /// the two went on in one and left in the other. Both decide alike now.
    #[test]
    fn the_engine_graph_compares_scores_as_the_local_engine() {
        for threshold in [0.7, 0.1, -0.3, 1.0 / 3.0, 0.25, 1e-9, -10.0, 10.0] {
            let nearest = threshold as f32;
            for score in [nearest.next_down(), nearest, nearest.next_up()] {
                assert_eq!(
                    score < engine_threshold(threshold),
                    f64::from(score) < threshold,
                    "{score} against {threshold}"
                );
            }
        }
    }

    /// Regression: with `PATRONUS_WOLF_TRITON_URL` the layered L3 and Wolf alone ran on the local
    /// CPU (Wolf's runner on the local engine's encoder never asked Triton). Both run on Triton
    /// now, with the answers of the local run: the engine graph, and Wolf's model at the
    /// configured precision, whatever bundle revision the worker holds.
    #[test]
    fn with_triton_the_layered_l3_and_wolf_alone_run_there() {
        if std::env::var_os("PATRONUS_TEST_LAYERED_TRITON").is_none() {
            // The Triton URL is process-wide: the test runs alone in a child process.
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .env("PATRONUS_TEST_LAYERED_TRITON", "1")
                .env_remove("PATRONUS_WOLF_TRITON_URL")
                .args([
                    "--exact",
                    "ml::layered::remote::tests::with_triton_the_layered_l3_and_wolf_alone_run_there",
                    "--test-threads=1",
                ])
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let backend = patronus_ark_core::ExecutionBackend::Cpu;
        let (dir, slot) = layered_wolf_slot("ark-layered-triton");
        let mut local = slot.with_wolf(fp16());
        let mut remote = local.metadata_clone();
        // Two windows that exit 0 keeps.
        let text = " a".repeat(2100);
        let control = ScanControl::default();
        let signal = local
            .layered_exit_0(Default::default(), Default::default())
            .unwrap()
            .run(&text, "best_f1", 1, &control)
            .unwrap()
            .escalation()
            .unwrap();
        let runs = |slot: &mut crate::ml::onnx::LazyOnnxTextClassifier| {
            let mut answers = Vec::new();
            for point in ["best_f1", "continue"] {
                slot.ensure_layered_loaded(point, backend, Default::default(), Default::default())
                    .unwrap();
                let run = slot
                    .infer_layered_l3(&signal, point, &control, None)
                    .unwrap();
                answers.push(
                    run.chunks
                        .into_iter()
                        .map(|chunk| chunk.decided)
                        .collect::<Vec<_>>(),
                );
            }
            let wolf = slot
                .infer_wolf_document_with_progress(
                    &text,
                    backend,
                    Default::default(),
                    Default::default(),
                    None,
                )
                .unwrap();
            (answers, wolf.document_logit)
        };
        let expected = runs(&mut local);

        let config = fixture_wolf(dir.path());
        let package = dir.path().join("package");
        let manifest = read_manifest(&package).unwrap();
        let engine = engine_model_name(&package, &manifest, &config).unwrap();
        let graph = engine_graph(&package, &manifest, &config.model_path().unwrap()).unwrap();
        let wolf = std::fs::read(config.model_path().unwrap()).unwrap();
        let TestTriton {
            origin,
            counts,
            restarting,
        } = triton((engine.clone(), graph), wolf);
        let mut fresh = remote.metadata_clone();
        std::env::set_var("PATRONUS_WOLF_TRITON_URL", origin);
        std::env::set_var("PATRONUS_WOLF_TRITON_TIMEOUT_MS", "30000");
        let actual = runs(&mut remote);

        // The engine and Wolf, at the configured precision, got requests.
        let counts = counts.lock().unwrap().clone();
        assert!(
            counts.get(&engine).is_some_and(|count| *count > 0),
            "{counts:?}"
        );
        assert!(
            counts
                .iter()
                .any(|(model, count)| model.ends_with("_fp16_2048") && *count > 0),
            "{counts:?}"
        );
        let same = |actual: &(Vec<Vec<ChunkLogits>>, f64)| {
            for (actual, expected) in actual.0.iter().zip(&expected.0) {
                assert_same(actual, expected, "layered L3");
            }
            assert!(
                (actual.1 - expected.1).abs() <= 1e-5 * expected.1.abs().max(1.0),
                "{actual:?} versus {expected:?}"
            );
        };
        same(&actual);

        // Regression: a package for a model of another layer count loaded on Triton (taking its
        // manifest's layers for the model's) and failed or misreported later. It is refused at
        // load now, before Triton is asked, on the shape of Wolf's model file on this worker:
        // Triton reports no layer count or width.
        let deeper = dir.path().join("deeper");
        for exit in ["exit_00", "exit_02"] {
            std::fs::create_dir_all(deeper.join(exit)).unwrap();
            for file in std::fs::read_dir(package.join(exit)).unwrap() {
                let file = file.unwrap().path();
                std::fs::copy(&file, deeper.join(exit).join(file.file_name().unwrap())).unwrap();
            }
        }
        let mut edited: serde_json::Value =
            serde_json::from_slice(&std::fs::read(package.join("manifest.json")).unwrap()).unwrap();
        edited["l3_model"]["layers"] = 5.into();
        std::fs::write(
            deeper.join("manifest.json"),
            serde_json::to_vec(&edited).unwrap(),
        )
        .unwrap();
        let client = TritonClient::new(&config.triton).unwrap().unwrap();
        let error = LayeredExitEngine::on_triton(&deeper, &config, client, None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.ends_with(
                "the package expects 5 layers and hidden width 8, the model has 4 layers and \
                 hidden width 8"
            ),
            "{error}"
        );

        // A Triton restart: while the models are not ready, scans on the loaded slot and a new
        // slot's load fail ...
        restarting.store(true, Ordering::SeqCst);
        assert!(remote
            .infer_layered_l3(&signal, "best_f1", &control, None)
            .is_err());
        assert!(remote
            .infer_wolf_document_with_progress(
                &text,
                backend,
                Default::default(),
                Default::default(),
                None
            )
            .is_err());
        assert!(fresh
            .ensure_layered_loaded("best_f1", backend, Default::default(), Default::default())
            .is_err());
        // ... and both answer again on their own once Triton serves the models.
        restarting.store(false, Ordering::SeqCst);
        same(&runs(&mut remote));
        same(&runs(&mut fresh));
    }
}
