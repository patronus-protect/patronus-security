// SPDX-License-Identifier: AGPL-3.0-only
//! Latency of the segmented L3 encoder with early exits against the monolithic ONNX session.
//!
//! cargo run --release --features l3-early-exit --example l3_early_exit_benchmark -- \
//!     bench MODEL.onnx SEGMENTS_DIR NTDB_PACKAGE_DIR THREADS LENGTHS BATCHES RATES TEXTS ROUNDS \
//!     SEGMENTED_FROM_TOKENS DEVICE
//! cargo run --release --features l3-early-exit --example l3_early_exit_benchmark -- \
//!     head NTDB_PACKAGE_DIR THREADS ROWS
//!
//! The exit heads are the NTDB L2 head of the package, fed with the pooled representation of each
//! exit layer. A forced exit rate `r` lets `r / exits` of the texts leave at every exit layer: a
//! calibration pass records the head's promote scores and sets one threshold override per exit
//! layer; the timed runs use those thresholds. Rate 0 runs with the heads scoring (never firing)
//! and with the exits off. The reference is the encoder's own monolithic session, the one it runs
//! for windows below SEGMENTED_FROM_TOKENS. After a warm-up round, each of ROUNDS rounds runs
//! every batch on the monolithic session and on every segmented setting back to back, in an
//! order that rotates from batch to batch. DEVICE `host` runs the CPU path (one shared CPU arena);
//! `cpu`, `cuda`, `rocm`, `directml` or `coreml` load every session (monolithic reference included)
//! on that execution provider and run the segments with IO binding, the hidden state on the device
//! (a GPU provider needs its `onnx-*` feature). Lists are comma-separated; times are per text,
//! throughput is texts per second over the whole run. The last line is the process's peak
//! resident memory. `scripts/l3_early_exit/device_benchmark.py` runs the matrix per provider.
use std::path::Path;
use std::time::Instant;

use ort::environment::GlobalThreadPoolOptions;
use patronus_ark::ml::l3_early_exit::{
    ExitDecision, ExitOutcome, NtdbExitHead, SegmentDevice, SegmentedEncoder, TokenBatch,
};
use patronus_ark::ml::ntdb_executor::{NtdbExecutor, NtdbResult};
use patronus_ark_core::NtdbOperatingPoint;

const OPERATING_POINT: NtdbOperatingPoint = NtdbOperatingPoint::BestPromote;

fn main() -> NtdbResult<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        Some("bench") if args.len() == 12 => bench(&args[1..]),
        Some("head") if args.len() == 4 => head(&args[1..]),
        _ => Err("usage: see the header of rust/dev/l3_early_exit_benchmark.rs".into()),
    }
}

fn list(value: &str) -> Vec<usize> {
    value
        .split(',')
        .map(|item| item.parse().expect("number"))
        .collect()
}

/// `count` texts of `length` tokens (CLS, pseudo-random ids, SEP), deterministic.
fn texts(count: usize, length: usize) -> Vec<Vec<i64>> {
    let mut state = 0x2545_f491_4f6c_dd1d_u64 ^ length as u64;
    (0..count)
        .map(|_| {
            let mut ids = vec![1_i64];
            ids.extend((2..length).map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                // Inside the vocabulary of Wolf small (256k) and Wolf edge (128k).
                (5 + state % 120_000) as i64
            }));
            ids.push(1);
            ids
        })
        .collect()
}

fn token_batch(texts: &[Vec<i64>]) -> TokenBatch {
    let sequence = texts.iter().map(Vec::len).max().unwrap_or(0);
    let mut input_ids = Vec::with_capacity(texts.len() * sequence);
    let mut attention_mask = Vec::with_capacity(texts.len() * sequence);
    for text in texts {
        input_ids.extend(text);
        input_ids.extend(std::iter::repeat_n(0, sequence - text.len()));
        attention_mask.extend(std::iter::repeat_n(1, text.len()));
        attention_mask.extend(std::iter::repeat_n(0, sequence - text.len()));
    }
    TokenBatch {
        input_ids,
        attention_mask,
        rows: texts.len(),
        sequence,
    }
}

/// Promote scores of every text at every exit layer (`[exit][text]`), the exits not firing.
/// Runs batch by batch, so it needs no more memory than the timed runs.
fn exit_scores(
    encoder: &mut SegmentedEncoder,
    executor: &mut NtdbExecutor,
    batches: &[TokenBatch],
) -> NtdbResult<Vec<Vec<f32>>> {
    let exit_layers = encoder.exit_layers().to_vec();
    let mut scores = vec![Vec::new(); exit_layers.len()];
    for batch in batches {
        let mut decider =
            |layer: usize, pooled: Vec<f32>, rows: &[usize]| -> NtdbResult<Vec<ExitDecision>> {
                let exit = exit_layers
                    .iter()
                    .position(|exit| *exit == layer)
                    .expect("exit");
                scores[exit].extend(
                    executor
                        .promote_scores("injection", pooled, rows.len(), OPERATING_POINT)?
                        .into_iter()
                        .map(|(score, _)| score),
                );
                Ok(vec![None; rows.len()])
            };
        encoder.run(batch, &vec![None; batch.rows], &mut decider)?;
    }
    Ok(scores)
}

/// Thresholds per exit layer that let `rate_percent / exits` of all texts leave at each exit
/// (rounded so that the exits together take `rate_percent` of the texts). A row's score at a
/// layer does not depend on the other rows, so the scores of one pass without exits suffice.
fn calibrate(exit_layers: &[usize], scores: &[Vec<f32>], rate_percent: usize) -> Vec<(usize, f32)> {
    let exits = exit_layers.len();
    let texts = scores.first().map_or(0, Vec::len);
    let total = (texts * rate_percent + 50) / 100;
    let mut remaining = (0..texts).collect::<Vec<_>>();
    let mut thresholds = Vec::new();
    for (index, layer) in exit_layers.iter().enumerate() {
        let per_exit = total * (index + 1) / exits - total * index / exits;
        let mut sorted = remaining
            .iter()
            .map(|text| scores[index][*text])
            .collect::<Vec<_>>();
        sorted.sort_by(f32::total_cmp);
        let threshold = if per_exit == 0 {
            f32::NEG_INFINITY
        } else if per_exit >= sorted.len() {
            f32::INFINITY
        } else {
            // Midway between the last row that leaves and the first that stays.
            (sorted[per_exit - 1] + sorted[per_exit]) / 2.0
        };
        remaining.retain(|text| scores[index][*text] >= threshold);
        thresholds.push((*layer, threshold));
    }
    thresholds
}

fn percentile(values: &mut [f64], quantile: f64) -> f64 {
    values.sort_by(f64::total_cmp);
    let rank = ((values.len() as f64 - 1.0) * quantile).round() as usize;
    values[rank]
}

/// One global ONNX Runtime thread pool without spinning, as Ark configures it; every session
/// (monolithic, segments, NTDB head) shares it.
fn init_runtime(threads: usize) -> NtdbResult<()> {
    let pool = GlobalThreadPoolOptions::default()
        .with_intra_threads(threads)?
        .with_spin_control(false)?;
    let _ = ort::init().with_global_thread_pool(pool).commit();
    Ok(())
}

/// Mean, p50 and p95 of per-text timings.
fn summary(timings: &mut [f64]) -> (f64, f64, f64) {
    let mean = timings.iter().sum::<f64>() / timings.len() as f64;
    (mean, percentile(timings, 0.5), percentile(timings, 0.95))
}

fn bench(args: &[String]) -> NtdbResult<()> {
    let threads = args[3].parse::<usize>()?;
    init_runtime(threads)?;
    let (model, segments) = (Path::new(&args[0]), Path::new(&args[1]));
    let from_tokens = args[9].parse()?;
    let device = &args[10];
    let mut encoder = match device.as_str() {
        "host" => SegmentedEncoder::load(model, segments, threads, from_tokens)?,
        name => {
            let device = SegmentDevice::parse(name).ok_or(format!("unknown device {name}"))?;
            SegmentedEncoder::load_on_device(model, segments, threads, from_tokens, device)?
        }
    };
    let mut executor = NtdbExecutor::load([("injection".to_string(), args[2].clone())])?;
    let text_count = args[7].parse::<usize>()?;
    let rounds = args[8].parse::<usize>()?;
    for length in list(&args[4]) {
        for batch_size in list(&args[5]) {
            let count = text_count.max(batch_size).div_ceil(batch_size) * batch_size;
            let all = texts(count, length);
            let batches = all.chunks(batch_size).map(token_batch).collect::<Vec<_>>();
            let scores = exit_scores(&mut encoder, &mut executor, &batches)?;
            // Rate 0 runs twice: exits off (threshold -inf) and heads scoring without firing.
            let mut runs = Vec::new();
            for rate in list(&args[6]) {
                for heads_on in [true].into_iter().chain((rate == 0).then_some(false)) {
                    let mut thresholds = calibrate(encoder.exit_layers(), &scores, rate);
                    if rate == 0 && heads_on {
                        for (_, threshold) in &mut thresholds {
                            *threshold = f32::MIN;
                        }
                    }
                    runs.push((rate, heads_on, thresholds));
                }
            }
            // Warm-up, then every round times each batch on every system back to back, so
            // drift of the machine hits all systems alike.
            let mut mono_timings = Vec::new();
            let mut run_timings = vec![Vec::new(); runs.len()];
            let mut exited = vec![0_usize; runs.len()];
            for round in 0..=rounds {
                for (batch_index, batch) in batches.iter().enumerate() {
                    // System 0 is the monolithic session; the order rotates every batch, so no
                    // system always runs first (cold caches) or last.
                    let systems = runs.len() + 1;
                    for step in 0..systems {
                        let system = (step + round + batch_index) % systems;
                        if system == 0 {
                            let start = Instant::now();
                            let logits = encoder.monolithic_logits(batch)?;
                            let per_text =
                                start.elapsed().as_secs_f64() * 1000.0 / batch.rows as f64;
                            assert_eq!(logits.len(), batch.rows);
                            if round > 0 {
                                mono_timings.extend(std::iter::repeat_n(per_text, batch.rows));
                            }
                            continue;
                        }
                        let index = system - 1;
                        let mut head = NtdbExitHead {
                            executor: &mut executor,
                            model_id: "injection".to_string(),
                            operating_point: OPERATING_POINT,
                            thresholds: runs[index].2.clone(),
                        };
                        let start = Instant::now();
                        let outcomes = encoder.run(batch, &vec![None; batch.rows], &mut head)?;
                        let per_text = start.elapsed().as_secs_f64() * 1000.0 / batch.rows as f64;
                        if round > 0 {
                            run_timings[index].extend(std::iter::repeat_n(per_text, batch.rows));
                            exited[index] += outcomes
                                .iter()
                                .filter(|outcome| matches!(outcome, ExitOutcome::Exited { .. }))
                                .count();
                        }
                    }
                }
            }
            let measured = count * rounds;
            let (mono_mean, mono_p50, mono_p95) = summary(&mut mono_timings);
            println!(
                "{{\"system\":\"monolithic\",\"device\":\"{device}\",\"tokens\":{length},\"batch\":{batch_size},\"texts\":{measured},\"mean_ms\":{mono_mean:.3},\"p50_ms\":{mono_p50:.3},\"p95_ms\":{mono_p95:.3},\"throughput_per_s\":{:.2}}}",
                1000.0 / mono_mean
            );
            for (index, (rate, heads_on, _)) in runs.iter().enumerate() {
                let (mean, p50, p95) = summary(&mut run_timings[index]);
                println!(
                    "{{\"system\":\"segmented\",\"device\":\"{device}\",\"tokens\":{length},\"batch\":{batch_size},\"texts\":{measured},\"forced_exit_rate\":{rate},\"heads\":\"{}\",\"observed_exit_rate\":{:.3},\"mean_ms\":{mean:.3},\"mean_vs_monolithic\":{:.3},\"p50_ms\":{p50:.3},\"p95_ms\":{p95:.3},\"p50_vs_monolithic\":{:.3},\"p95_vs_monolithic\":{:.3},\"throughput_per_s\":{:.2},\"throughput_vs_monolithic\":{:.3}}}",
                    if *heads_on { "on" } else { "off" },
                    exited[index] as f64 / measured as f64,
                    mean / mono_mean,
                    p50 / mono_p50,
                    p95 / mono_p95,
                    1000.0 / mean,
                    mono_mean / mean,
                );
            }
        }
    }
    let status = std::fs::read_to_string("/proc/self/status")?;
    let peak = status
        .lines()
        .find(|line| line.starts_with("VmHWM"))
        .unwrap_or("VmHWM: unknown");
    println!("{{\"peak_rss\":\"{}\"}}", peak[6..].trim());
    Ok(())
}

/// Mean time of one exit-head call on `ROWS` pooled rows: head PACKAGE THREADS ROWS.
fn head(args: &[String]) -> NtdbResult<()> {
    init_runtime(args[1].parse()?)?;
    let rows = args[2].parse::<usize>()?;
    let mut executor = NtdbExecutor::load([("injection".to_string(), args[0].clone())])?;
    let pooled = (0..rows * 384)
        .map(|index| (index % 17) as f32 / 17.0)
        .collect::<Vec<_>>();
    for _ in 0..20 {
        executor.promote_scores("injection", pooled.clone(), rows, OPERATING_POINT)?;
    }
    let calls = 300;
    let start = Instant::now();
    for _ in 0..calls {
        executor.promote_scores("injection", pooled.clone(), rows, OPERATING_POINT)?;
    }
    println!(
        "{{\"rows\":{rows},\"ms_per_call\":{:.3}}}",
        start.elapsed().as_secs_f64() * 1000.0 / calls as f64
    );
    Ok(())
}
