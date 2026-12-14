// SPDX-License-Identifier: AGPL-3.0-only
//! L3 of the layered NTDB engine on Triton (`PATRONUS_WOLF_TRITON_URL`): the engine graph
//! ([`super::cut::engine_graph`]) of a package and its Wolf model, one call per batch of the
//! chunks exit 0 let go on. Exit 0 (Ark's L2) stays on the CPU worker.
use std::path::Path;

use patronus_ark_core::wolf::{
    TritonClient, TritonData, TritonDatatype, TritonInput, TritonOutput, WolfConfig,
};
use patronus_ark_core::ScanControl;

use super::cut::engine_graph::{ExitGraphs, ENGINE_EXIT_LAYER, ENGINE_LOGITS, ENGINE_THRESHOLDS};
use super::encoder::{SegmentedEncoder, TokenBatch};
use super::engine::ChunkLogits;
use super::manifest::LayeredExitManifest;
use crate::ml::ntdb_executor::{ntdb_error, NtdbResult};

/// The engine graph of the package in `package_dir` on the Wolf model of `wolf` (its graph
/// file, any precision) and its Triton model name: the Wolf model's id and a digest of the
/// graph, so a server that serves another package, export or build of the graph is refused.
pub fn engine_model(package_dir: &Path, wolf: &WolfConfig) -> NtdbResult<(String, Vec<u8>)> {
    let graph = engine_graph(package_dir, &wolf.model_path()?)?;
    let name = format!(
        "ntdb_engine_{}_{}",
        wolf.model.spec().id.replace('-', "_"),
        &blake3::hash(&graph).to_hex()[..16]
    );
    Ok((name, graph))
}

/// The engine graph of the package in `package_dir` on the L3 model file `model`.
fn engine_graph(package_dir: &Path, model: &Path) -> NtdbResult<Vec<u8>> {
    let manifest = super::engine::read_manifest(package_dir)?;
    let layers = manifest.exit_layers();
    // The probe batches tell which shared tensors are batched, as for the local encoder.
    let batched = SegmentedEncoder::load(model, &layers, Default::default(), None, None)?
        .batched_side_tensors();
    let bytes = super::cut::model_bytes(model)
        .map_err(|error| ntdb_error(format!("failed to read {}: {error}", model.display())))?;
    let read = |file: &str| {
        let path = package_dir.join(file);
        std::fs::read(&path)
            .map_err(|error| ntdb_error(format!("failed to read {}: {error}", path.display())))
    };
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
    super::cut::cut(&bytes, &layers)
        .and_then(|cut| cut.engine(&exits, &batched))
        .map_err(|error| {
            ntdb_error(format!(
                "failed to build the engine graph of {}: {error}",
                model.display()
            ))
        })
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
    /// The engine of the package in `package_dir` on the Wolf model of `wolf`, served by
    /// `client`; its model ([`engine_model`], built here to name it) must report ready.
    pub fn connect(
        package_dir: &Path,
        wolf: &WolfConfig,
        client: TritonClient,
    ) -> NtdbResult<Self> {
        let (model, _) = engine_model(package_dir, wolf)?;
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
        let outputs = self.client.infer(
            &self.model,
            batch.rows,
            &[
                TritonInput::Int64("input_ids", &batch.input_ids),
                TritonInput::Int64("attention_mask", &batch.attention_mask),
                TritonInput::Fp32(ENGINE_THRESHOLDS, &thresholds),
            ],
            &[
                TritonOutput {
                    name: ENGINE_EXIT_LAYER,
                    datatype: TritonDatatype::Int64,
                    width: 1,
                },
                TritonOutput {
                    name: ENGINE_LOGITS,
                    datatype: TritonDatatype::Fp32,
                    width: 2,
                },
            ],
            control,
        )?;
        let [TritonData::Int64(layers), TritonData::Fp32(logits)] = outputs.as_slice() else {
            unreachable!("validated as INT64 layers and FP32 logits");
        };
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
                    logits: [*benign, *attack],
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
        Session::builder()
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

    /// A Triton HTTP V2 server for the tests, on ONNX Runtime in process: the model `engine`
    /// (name, ONNX bytes) under its name and `wolf` under every other name. Returns its origin
    /// and the infer requests per model name.
    fn triton(
        engine: (String, Vec<u8>),
        wolf: Vec<u8>,
    ) -> (String, Arc<Mutex<HashMap<String, usize>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let counts = Arc::new(Mutex::new(HashMap::new()));
        let seen = Arc::clone(&counts);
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
        (origin, counts)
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
        let mut graph = session(&engine_graph(&package, &model).unwrap());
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

    /// Regression: the model name hashed the files the engine graph is built from, so a change
    /// of the graph's builder kept the name and a server kept serving the old graph. The name
    /// is the digest of the graph now.
    #[test]
    fn the_engine_model_is_named_by_its_graph() {
        let (dir, _) = layered_wolf_slot("ark-engine-name");
        let (name, graph) =
            engine_model(&dir.path().join("package"), &fixture_wolf(dir.path())).unwrap();
        assert_eq!(
            name,
            format!(
                "ntdb_engine_wolf_defender_small_{}",
                &blake3::hash(&graph).to_hex()[..16]
            )
        );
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
            .layered_exit_0(Default::default())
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
                    .infer_layered_l3(&text, &signal, point, &control, None)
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
        let (engine, graph) = engine_model(&dir.path().join("package"), &config).unwrap();
        let wolf = std::fs::read(config.model_path().unwrap()).unwrap();
        let (origin, counts) = triton((engine.clone(), graph), wolf);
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
        for (actual, expected) in actual.0.iter().zip(&expected.0) {
            assert_same(actual, expected, "layered L3");
        }
        assert!(
            (actual.1 - expected.1).abs() <= 1e-5 * expected.1.abs().max(1.0),
            "{actual:?} versus {expected:?}"
        );
    }
}
