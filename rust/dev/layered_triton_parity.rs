//! Parity of the layered NTDB engine on Triton (`PATRONUS_WOLF_TRITON_URL`, the model
//! `layered_triton_export` wrote) with the in-process CPU engine, on the texts of a file (one
//! JSON string or object with a `text` field per line, or plain lines). For each text exit 0
//! (Ark's L2) runs once on the CPU; the chunks it keeps run L3 in process and on Triton. It
//! prints one JSON summary: per chunk the same exit layer or not, the largest difference of the
//! class values, documents with the same verdict, and the documents whose verdict flips.
//!
//! Usage: layered_triton_parity <wolf-bundle-dir> <precision> <package-dir> <texts> [point]
use patronus_ark::ml::layered::engine::{LayeredExit0, LayeredExitEngine};
use patronus_ark_core::wolf::{TritonClient, WolfConfig, WolfPrecision, WolfWindowing};
use patronus_ark_core::{OnnxRuntimeOptions, ScanControl};
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [bundle, precision, package, texts, rest @ ..] = args.as_slice() else {
        return Err(
            "usage: layered_triton_parity <wolf-bundle-dir> <precision> <package-dir> \
                    <texts> [point]"
                .into(),
        );
    };
    let point = rest.first().map_or("best_f1", String::as_str);
    let wolf = WolfConfig {
        bundle_dir: Some(PathBuf::from(bundle)),
        precision: WolfPrecision::parse(precision).ok_or("unknown Wolf precision")?,
        ..Default::default()
    };
    let package = Path::new(package);
    let options = OnnxRuntimeOptions::default();
    let error = |e: Box<dyn std::error::Error + Send + Sync>| e.to_string();
    let exit_0 = LayeredExit0::load(package, &wolf, options).map_err(error)?;
    let mut local = LayeredExitEngine::load(package, &wolf.model_path()?, options, None, None)
        .map_err(error)?;
    let client = TritonClient::new(&wolf.triton)?.ok_or("set PATRONUS_WOLF_TRITON_URL")?;
    let mut remote =
        LayeredExitEngine::on_triton(package, &wolf, client, Some(&exit_0.embeddings()))
            .map_err(error)?;
    let windowing = WolfWindowing::load(&wolf)?;
    let control = ScanControl::default();
    let (mut documents, mut escalated, mut chunks, mut same_layer) = (0, 0, 0, 0);
    let (mut same_verdict, mut max_logit_diff, mut max_probability_diff) = (0, 0.0_f64, 0.0_f64);
    let mut layers = std::collections::BTreeMap::<usize, usize>::new();
    let mut flips = Vec::new();
    for line in std::fs::read_to_string(texts)?
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let text = match serde_json::from_str::<serde_json::Value>(line) {
            Ok(serde_json::Value::String(text)) => text,
            Ok(value) if value["text"].is_string() => value["text"].as_str().unwrap_or("").into(),
            _ => line.to_string(),
        };
        documents += 1;
        let Some(signal) = exit_0
            .run(&text, point, 1, &control)
            .map_err(error)?
            .escalation()
        else {
            continue;
        };
        escalated += 1;
        let expected = local
            .run_l3(&windowing, &signal, point, &control, None)
            .map_err(error)?;
        let actual = remote
            .run_l3(&windowing, &signal, point, &control, None)
            .map_err(error)?;
        for (a, e) in actual.chunks.iter().zip(&expected.chunks) {
            chunks += 1;
            *layers.entry(e.decided.layer).or_default() += 1;
            if a.decided.layer == e.decided.layer {
                same_layer += 1;
                for (x, y) in a.decided.logits.iter().zip(e.decided.logits) {
                    max_logit_diff = max_logit_diff.max((x - y).abs());
                }
            }
        }
        max_probability_diff = max_probability_diff
            .max((actual.document.probability - expected.document.probability).abs());
        if actual.document.matched == expected.document.matched {
            same_verdict += 1;
        } else {
            flips.push(serde_json::json!({
                "document": documents,
                "probability": [expected.document.probability, actual.document.probability],
                "threshold": expected.document.threshold,
            }));
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "point": point,
            "documents": documents,
            "escalated_documents": escalated,
            "l3_chunks": chunks,
            "same_exit_layer": same_layer,
            "local_exit_layers": layers,
            "max_class_value_diff_same_layer": max_logit_diff,
            "max_document_probability_diff": max_probability_diff,
            "same_verdict": same_verdict,
            "verdict_flips": flips,
        })
    );
    Ok(())
}
