// SPDX-License-Identifier: AGPL-3.0-only
//! The binding contract: each row of `tests/fixtures/binding_parity.jsonl`
//! holds a config, a text and the `expect`ed L1 report, projected to its
//! `decision` (module, outcome, deciding stage), its `categories` (category,
//! class name) and its evidence `spans` (category, label, character range).
//! Ark's `SecurityGateway` and Ark Core's `Scanner` must give that projection
//! here, and the Python bindings of both give it in `python/tests` and
//! `ark-core/python/tests`, from the same file.

use patronus_ark::{GatewayConfig, SecurityGateway};
use patronus_ark_core::{ScanControl, Scanner, ScannerConfig};
use serde_json::{json, Value};

fn rows() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/fixtures/binding_parity.jsonl"
    );
    std::fs::read_to_string(path)
        .expect("binding parity file")
        .lines()
        .map(|line| serde_json::from_str(line).expect("binding parity row"))
        .collect()
}

/// The report's contract part, as the Python tests project it.
fn project(report: &Value) -> Value {
    let native = report["native"].as_array().expect("native results");
    let decision: Vec<Value> = report["decision"]
        .as_array()
        .expect("module decisions")
        .iter()
        .map(|d| json!({"module": d["module"], "outcome": d["outcome"], "decided_by": d["decided_by"]}))
        .collect();
    let categories: Vec<Value> = native
        .iter()
        .map(|r| json!({"category": r["category"], "class_name": r["class_name"]}))
        .collect();
    let spans: Vec<Value> = native
        .iter()
        .flat_map(|r| {
            r["evidence_spans"]
                .as_array()
                .expect("evidence spans")
                .iter()
                .map(|s| {
                    json!({
                        "category": r["category"],
                        "label": s["label"],
                        "start_char": s["start_char"],
                        "end_char": s["end_char"],
                    })
                })
        })
        .collect();
    json!({"decision": decision, "categories": categories, "spans": spans})
}

#[test]
fn ark_gateway_and_core_scanner_match_the_binding_parity_file() {
    let rows = rows();
    assert!(rows.len() >= 10, "the parity file lost rows");
    for row in rows {
        let id = row["id"].as_str().expect("row id");
        let text = row["text"].as_str().expect("row text");
        let gateway_config: GatewayConfig =
            serde_json::from_value(row["config"].clone()).expect("gateway config");
        let gateway = SecurityGateway::new(gateway_config).expect("gateway");
        let ark = gateway
            .scan_with_metadata(text, gateway.categories(), None, &ScanControl::default())
            .expect("gateway scan");
        let ark = project(&serde_json::to_value(ark).expect("gateway report"));
        assert_eq!(ark, row["expect"], "{id}: Ark gateway");

        let core_config: ScannerConfig =
            serde_json::from_value(row["config"].clone()).expect("scanner config");
        let core = Scanner::new(core_config)
            .expect("scanner")
            .scan(text)
            .expect("scan");
        let core = project(&serde_json::to_value(core).expect("scanner report"));
        assert_eq!(core, row["expect"], "{id}: Ark Core scanner");
    }
}
