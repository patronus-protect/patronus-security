// SPDX-License-Identifier: MIT OR Apache-2.0
//! Score every row with each configured L3 model, whatever L1 decides: reads
//! rows with `id` and `text` on stdin and writes `{"id", "wolf",
//! "tiger_guard", "ms"}` per row to stdout (a model the config does not set is
//! left out). `scripts/l1_threat/operating_point.py` caches these scores by
//! row key and searches the cascade's L1 detect cut, L1 clear cut and L3
//! threshold together on them.
//!
//! CONFIG is a JSON file whose `scanner` key is a `ScannerConfig`; only its
//! `wolf`, `tiger_guard`, `execution_backend` and `onnx_runtime` keys are used,
//! and missing model files are fetched as its `download` key allows.
//!
//! Run: `cargo run --release -q -p patronus-ark-core --features wolf --example l3_scores -- CONFIG.json < rows.jsonl > scores.jsonl`

use std::io::{self, BufRead, BufWriter, Write};
use std::time::Instant;

use patronus_ark_core::{warmup, wolf::WolfRunner, ScannerConfig};
use serde_json::{json, Map, Value};

/// One model's probability and wall clock on `text`.
fn score(runner: &mut WolfRunner, text: &str) -> Result<(f64, f64), String> {
    let started = Instant::now();
    let result = runner.scan(text).map_err(|error| error.to_string())?;
    Ok((
        result.attack_probability,
        started.elapsed().as_secs_f64() * 1000.0,
    ))
}

/// The scanner config in `document` with its model files in place, resolved
/// so the runners look for the bundles where warmup put them.
fn scoring_config(document: Value) -> Result<ScannerConfig, Box<dyn std::error::Error>> {
    let config: ScannerConfig =
        serde_json::from_value(document.get("scanner").cloned().unwrap_or(document))?;
    warmup::prepare_assets(&config)?;
    Ok(config.resolved()?)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: l3_scores CONFIG.json")?;
    let config = scoring_config(serde_json::from_str(&std::fs::read_to_string(path)?)?)?;
    let mut models: Vec<(&str, WolfRunner)> = Vec::new();
    if let Some(wolf) = &config.wolf {
        models.push((
            "wolf",
            WolfRunner::new(wolf, config.execution_backend, config.onnx_runtime)?,
        ));
    }
    if let Some(tiger) = &config.tiger_guard {
        models.push((
            "tiger_guard",
            tiger.runner(config.execution_backend, config.onnx_runtime)?,
        ));
    }
    let mut out = BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(&line)?;
        let id = row.get("id").cloned().unwrap_or(Value::Null);
        let text = row
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("row {id}: no text"))?;
        let mut prediction = Map::from_iter([("id".to_string(), id.clone())]);
        let mut ms = Map::new();
        for (name, runner) in &mut models {
            let (probability, elapsed) =
                score(runner, text).map_err(|error| format!("row {id}: {error}"))?;
            prediction.insert((*name).into(), json!(probability));
            ms.insert((*name).into(), json!(elapsed));
        }
        prediction.insert("ms".into(), Value::Object(ms));
        serde_json::to_writer(&mut out, &prediction)?;
        out.write_all(b"\n")?;
        // A stopped run keeps every row it scored (the cache resumes from them).
        out.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_runners_look_for_bundles_below_the_configured_cache_root() {
        // L1 only: warmup skips Tiger Guard, so the empty cache root is fine.
        let root = std::env::temp_dir().join(format!("ark-l3-scores-{}", std::process::id()));
        let config = scoring_config(json!({"scanner": {
            "categories": ["toxic_language"], "max_level": "l1", "tiger_guard": {},
            "cascade": {"modules": {}}, "cache_root": root}}))
        .unwrap();
        let bundle = config.tiger_guard.unwrap().bundle_dir.unwrap();
        assert!(bundle.starts_with(&root));
    }
}
