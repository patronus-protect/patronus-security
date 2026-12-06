//! Score JSONL rows with the Wolf Defender Threat package (`NTDB_THREAT`) and
//! write its `harmful_behavior` and `toxic_or_harmful` class scores as a
//! reference for the `harmful_content` and `toxic_language` categories.
//!
//! Input rows: `{"id", "text"}`; output rows:
//! `{"id", "scores": {"harmful_content": p, "toxic_language": p}}`, in input
//! order. The package is prepared at its pin below the model cache root
//! (downloaded when missing).
//!
//! Run: `cargo run --release --example ntdb_threat_reference -- ROWS.jsonl OUT.jsonl [THREADS]`.

use patronus_ark::assets::prepare_ntdb_l2_package;
use patronus_ark::ml::ntdb_executor::NtdbExecutor;
use patronus_ark_core::{
    model_assets::NTDB_THREAT, warmup::model_cache_root, DownloadPolicy, NtdbOperatingPoint,
    SecurityCategory,
};
use serde::Deserialize;
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::Path,
};

/// Threat label -> the category it is the reference of.
const REFERENCE_LABELS: [(&str, &str); 2] = [
    ("harmful_behavior", "harmful_content"),
    ("toxic_or_harmful", "toxic_language"),
];

#[derive(Deserialize)]
struct Row {
    id: String,
    text: String,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn score(package: &Path, rows: &[Row]) -> Result<Vec<String>, BoxError> {
    let mut executor = NtdbExecutor::load([("threat".to_string(), package.to_path_buf())])?;
    rows.iter()
        .map(|row| {
            let decision = executor
                .score_models(["threat"], &row.text, NtdbOperatingPoint::BestF1)?
                .remove(0);
            let mut scores = serde_json::Map::new();
            for (label, category) in REFERENCE_LABELS {
                let index = decision
                    .labels
                    .iter()
                    .position(|candidate| candidate == label)
                    .ok_or_else(|| format!("the threat package has no label {label}"))?;
                scores.insert(category.into(), decision.class_scores[index].into());
            }
            Ok(serde_json::json!({"id": row.id, "scores": scores}).to_string())
        })
        .collect()
}

fn main() -> Result<(), BoxError> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: ntdb_threat_reference ROWS.jsonl OUT.jsonl [THREADS]";
    let rows_path = args.next().ok_or(usage)?;
    let out_path = args.next().ok_or(usage)?;
    let threads = args.next().map_or(Ok(1), |n| n.parse::<usize>())?.max(1);
    let package = prepare_ntdb_l2_package(
        &NTDB_THREAT,
        SecurityCategory::UnsafeAction,
        &model_cache_root(None)?,
        DownloadPolicy::Missing,
        None,
    )?;
    let rows = BufReader::new(File::open(rows_path)?)
        .lines()
        .map(|line| Ok(serde_json::from_str::<Row>(&line?)?))
        .collect::<Result<Vec<_>, BoxError>>()?;
    let chunk = rows.len().div_ceil(threads).max(1);
    let scored = std::thread::scope(|scope| {
        let workers = rows
            .chunks(chunk)
            .map(|part| scope.spawn(|| score(&package, part)))
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .map_err(|_| BoxError::from("worker panicked"))?
            })
            .collect::<Result<Vec<_>, BoxError>>()
    })?;
    let mut out = BufWriter::new(File::create(out_path)?);
    for line in scored.into_iter().flatten() {
        writeln!(out, "{line}")?;
    }
    out.flush()?;
    Ok(())
}
