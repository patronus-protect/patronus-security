//! Writes the Triton model of a layered NTDB package's engine (the published Wolf graph with the
//! package's heads, probes and promoters, one call per batch) into a model repository:
//! `<repository>/<model name>/1/model.onnx` (with the external data file of Wolf's graph when it
//! has one, as in Core's model cache) and its `config.pbtxt`. The model name is the one Ark
//! asks Triton for (`patronus_ark::ml::layered::remote::engine_model_name`).
//!
//! Usage: layered_triton_export <wolf-bundle-dir> <precision> <package-dir> <repository> [gpu|cpu]
use patronus_ark::ml::layered::cut::engine_graph::{
    ENGINE_EXIT_LAYER, ENGINE_LOGITS, ENGINE_THRESHOLDS,
};
use patronus_ark::ml::layered::engine::read_manifest;
use patronus_ark::ml::layered::remote::{engine_model_name, write_engine_model};
use patronus_ark_core::wolf::{
    WolfConfig, WolfPrecision, TRITON_DEFAULT_TIMEOUT_MS, TRITON_MAX_ROWS,
};
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [bundle, precision, package, repository, rest @ ..] = args.as_slice() else {
        return Err(
            "usage: layered_triton_export <wolf-bundle-dir> <precision> <package-dir> \
                    <repository> [gpu|cpu]"
                .into(),
        );
    };
    let kind = match rest.first().map(String::as_str) {
        None | Some("gpu") => "KIND_GPU",
        Some("cpu") => "KIND_CPU",
        Some(other) => return Err(format!("instance kind gpu or cpu, not {other}").into()),
    };
    let wolf = WolfConfig {
        bundle_dir: Some(PathBuf::from(bundle)),
        precision: WolfPrecision::parse(precision).ok_or("unknown Wolf precision")?,
        ..Default::default()
    };
    let package = Path::new(package);
    let manifest = read_manifest(package).map_err(|e| e.to_string())?;
    let exits = manifest.exits.len();
    let name = engine_model_name(package, &manifest, &wolf).map_err(|e| e.to_string())?;
    // Triton holds a request as long as the client waits for it by default.
    let queue_timeout = TRITON_DEFAULT_TIMEOUT_MS * 1000;
    let dir = Path::new(repository).join(&name);
    std::fs::create_dir_all(dir.join("1"))?;
    write_engine_model(
        package,
        &manifest,
        &wolf.model_path()?,
        &dir.join("1/model.onnx"),
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("config.pbtxt"),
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
        ),
    )?;
    println!("{}", dir.display());
    Ok(())
}
