// SPDX-License-Identifier: MIT OR Apache-2.0
//! Orca Sonar Commander against its release goldens: `fixtures/orca_goldens.jsonl`
//! is the `goldens.jsonl` of `patronus-studio/orca-sonar-commander` at
//! revision `b2b711437a70ef9fef41954a5d81d4b227e0f6b3` (Apache-2.0), written by
//! the block's own `block.py`. `PATRONUS_ORCA_BLOCK_DIR=<dir>` holds that
//! release's `block.safetensors`.

use std::path::PathBuf;

use patronus_ark_core::detectors::facts_common::block::BlockFile;
use patronus_ark_core::detectors::orca::{OrcaBlock, RoutingConfig};
use patronus_ark_core::warmup::ORCA_BLOCK_SHA256;
use patronus_ark_core::{Scanner, ScannerConfig};
use serde_json::Value;

fn block_path() -> PathBuf {
    let dir = std::env::var("PATRONUS_ORCA_BLOCK_DIR")
        .expect("PATRONUS_ORCA_BLOCK_DIR: the directory of Orca's block.safetensors");
    PathBuf::from(dir).join("block.safetensors")
}

fn goldens() -> Vec<Value> {
    include_str!("fixtures/orca_goldens.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Labels equal and every probability within 1e-4 of the goldens' values,
/// which `block.py` rounds to 4 decimals.
#[test]
#[ignore = "needs the Orca block (private until published; then the nightly model job runs it)"]
fn orca_block_matches_its_goldens() {
    let orca =
        OrcaBlock::read(&BlockFile::open(&block_path(), Some(ORCA_BLOCK_SHA256)).unwrap()).unwrap();
    let close = |actual: &Value, expected: &Value, what: &str| {
        let (a, e) = (actual.as_f64().unwrap(), expected.as_f64().unwrap());
        assert!((a - e).abs() <= 1e-4, "{what}: {a} != {e}");
    };
    let goldens = goldens();
    assert_eq!(goldens.len(), 18);
    for golden in goldens {
        let text = golden["text"].as_str().unwrap();
        let routing = serde_json::to_value(orca.assess(text, 0.0).0).unwrap();
        assert_eq!(routing["labels"], golden["labels"], "{text:?}");
        for key in ["form", "contains_document"] {
            close(&routing["p"][key], &golden["p"][key], key);
        }
        for key in ["topics", "format", "surface"] {
            let want = golden["p"][key].as_object().unwrap();
            assert_eq!(routing["p"][key].as_object().unwrap().len(), want.len());
            for (class, expected) in want {
                close(
                    &routing["p"][key][class],
                    expected,
                    &format!("{key}.{class}"),
                );
            }
        }
    }
}

/// Through the scanner: `routing` on puts Orca's labels into the report and
/// leaves the rule answers as they are with routing off.
#[test]
#[ignore = "needs the Orca block (private until published; then the nightly model job runs it)"]
fn scanner_reports_orca_and_keeps_the_rules() {
    let on = ScannerConfig {
        routing: RoutingConfig {
            enabled: true,
            block_path: Some(block_path()),
            ..RoutingConfig::default()
        },
        ..ScannerConfig::default()
    };
    let mut routed = Scanner::new(on).unwrap();
    let mut plain = Scanner::new(ScannerConfig::default()).unwrap();
    for golden in goldens() {
        let text = golden["text"].as_str().unwrap();
        let report = routed.scan(text).unwrap();
        let labels = serde_json::to_value(&report.routing.as_ref().unwrap().labels).unwrap();
        assert_eq!(labels, golden["labels"], "{text:?}");
        let before = plain.scan(text).unwrap();
        assert_eq!(report.native.len(), before.native.len());
        for (a, b) in report.native.iter().zip(&before.native) {
            assert_eq!(
                (&a.category, &a.class_name, a.confidence, &a.evidence_spans),
                (&b.category, &b.class_name, b.confidence, &b.evidence_spans)
            );
        }
        assert_eq!(
            serde_json::to_value(&report.decision).unwrap(),
            serde_json::to_value(&before.decision).unwrap()
        );
    }
}

/// `sensitive_document` through the scanner: its class is one of the
/// goldens' topics (each accepted topic is among Orca's `topics`), or
/// `other` when no topic reaches its threshold.
#[test]
#[ignore = "needs the Orca block (private until published; then the nightly model job runs it)"]
fn sensitive_document_is_one_of_orcas_topics() {
    let config: ScannerConfig = serde_json::from_value(serde_json::json!({
        "categories": ["sensitive_document"],
        "routing": {"enabled": true, "block_path": block_path()},
    }))
    .unwrap();
    let mut scanner = Scanner::new(config).unwrap();
    for golden in goldens() {
        let text = golden["text"].as_str().unwrap();
        let report = scanner.scan(text).unwrap();
        assert_eq!(report.native.len(), 1, "{text:?}");
        let result = &report.native[0];
        assert_eq!(result.category, "sensitive_document");
        let topics = golden["labels"]["topics"].as_array().unwrap();
        let accepted = result.label_scores.iter().filter(|score| score.matched);
        for score in accepted {
            assert!(
                topics.contains(&Value::from(score.label.as_str())),
                "{text:?}"
            );
        }
        assert!(
            topics.contains(&Value::from(result.class_name.as_str()))
                || result.class_name == "other",
            "{text:?}: {}",
            result.class_name
        );
        assert_eq!(result.label_scores.len(), 12);
    }
}
