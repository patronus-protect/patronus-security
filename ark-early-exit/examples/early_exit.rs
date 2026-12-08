//! Command-line driver for parity checks, head fitting and latency measurement.
//!
//! ```text
//! early_exit logits MODEL_DIR INPUT.jsonl            # full-model logits per row
//! early_exit pooled MODEL_DIR INPUT.jsonl 4,7,10     # pooled exit states per row
//! early_exit run    MODEL_DIR INPUT.jsonl HEADS.json # early-exit outcome per row
//! early_exit bench  MODEL_DIR INPUT.jsonl REPEATS    # full-model latency per row (ms)
//! early_exit convert-onnx CONFIG.json MODEL.onnx OUT.safetensors
//! ```
//!
//! `EARLY_EXIT_THREADS` sets the worker threads (default 1).
//!
//! Each input row is `{"id": "...", "ids": [token ids incl. specials]}`; output is one JSON
//! object per row on stdout.

use ark_early_exit::{onnx_to_safetensors, Config, ExitHead, Model, Outcome};
use serde::Deserialize;
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Deserialize)]
struct Row {
    id: String,
    ids: Vec<u32>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 5 && args[1] == "convert-onnx" {
        let config = Config::from_file(Path::new(&args[2]))?;
        onnx_to_safetensors(&config, Path::new(&args[3]), Path::new(&args[4]))?;
        return Ok(());
    }
    if args.len() < 4 {
        return Err("usage: early_exit logits|pooled|run|bench MODEL_DIR INPUT.jsonl [ARG]".into());
    }
    let mut model = Model::load(Path::new(&args[2]))?;
    if let Ok(threads) = std::env::var("EARLY_EXIT_THREADS") {
        model.set_threads(threads.parse()?);
    }
    let rows: Vec<Row> = BufReader::new(std::fs::File::open(&args[3])?)
        .lines()
        .map(|line| Ok(serde_json::from_str(&line?)?))
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    let extra = args.get(4).map(String::as_str);
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    match args[1].as_str() {
        "logits" => {
            for row in &rows {
                writeln!(
                    out,
                    "{}",
                    json!({"id": row.id, "logits": model.logits(&row.ids)?})
                )?;
            }
        }
        "pooled" => {
            let layers: Vec<usize> = match extra {
                Some(list) => list.split(',').map(str::parse).collect::<Result<_, _>>()?,
                None => model.config().default_exit_layers(),
            };
            for row in &rows {
                let states = model.pooled_states(&row.ids, &layers)?;
                writeln!(
                    out,
                    "{}",
                    json!({"id": row.id, "layers": layers, "pooled": states})
                )?;
            }
        }
        "run" => {
            let heads = ExitHead::load_all(Path::new(extra.ok_or("HEADS.json missing")?))?;
            for row in &rows {
                let started = Instant::now();
                let outcome = model.run(&row.ids, &heads)?;
                let ms = started.elapsed().as_secs_f64() * 1e3;
                let value = match outcome {
                    Outcome::Exited { layer, decision } => json!({
                        "id": row.id, "exit_layer": layer, "positive": decision.positive,
                        "score": decision.score, "ms": ms,
                    }),
                    Outcome::Full { logits } => json!({"id": row.id, "logits": logits, "ms": ms}),
                };
                writeln!(out, "{value}")?;
            }
        }
        "bench" => {
            let repeats: usize = extra.unwrap_or("5").parse()?;
            for row in &rows {
                model.logits(&row.ids)?;
                let mut times: Vec<f64> = (0..repeats)
                    .map(|_| {
                        let started = Instant::now();
                        model
                            .logits(&row.ids)
                            .map(|_| started.elapsed().as_secs_f64() * 1e3)
                    })
                    .collect::<Result<_, _>>()?;
                times.sort_by(f64::total_cmp);
                writeln!(
                    out,
                    "{}",
                    json!({"id": row.id, "tokens": row.ids.len(), "median_ms": times[times.len() / 2]})
                )?;
            }
        }
        other => return Err(format!("unknown mode {other}").into()),
    }
    Ok(())
}
