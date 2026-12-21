//! Writes the Triton model of a layered NTDB package's engine (the published Wolf graph with the
//! package's exit models, probes and promoters, one call per batch) into a model repository:
//! `<repository>/<model name>/1/model.onnx` (with the external data file of Wolf's graph when it
//! has one, as in Core's model cache) and its `config.pbtxt`. The model name is the one Ark
//! asks Triton for (`patronus_ark::ml::layered::remote::engine_model_name`); it names Wolf's
//! pinned revision, so the Wolf bundle must hold that revision (Core's
//! `WolfConfig::pinned_model_path`).
//!
//! Usage: layered_triton_export <wolf-bundle-dir> <precision> <package-dir> <repository> [gpu|cpu]
use patronus_ark::ml::layered::engine::read_manifest;
use patronus_ark::ml::layered::remote::{
    engine_model_config, engine_model_name, write_engine_model,
};
use patronus_ark_core::wolf::{WolfConfig, WolfPrecision};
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
    let model = wolf.pinned_model_path()?;
    let package = Path::new(package);
    let manifest = read_manifest(package).map_err(|e| e.to_string())?;
    let name = engine_model_name(package, &manifest, &wolf).map_err(|e| e.to_string())?;
    let dir = Path::new(repository).join(&name);
    std::fs::create_dir_all(dir.join("1"))?;
    write_engine_model(package, &manifest, &model, &dir.join("1/model.onnx"))
        .map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("config.pbtxt"),
        engine_model_config(&name, &manifest, kind),
    )?;
    println!("{}", dir.display());
    Ok(())
}
