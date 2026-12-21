// SPDX-License-Identifier: MIT OR Apache-2.0
//! Text facts, tool calls and tool facts from any JSON: refused or parsed,
//! never a panic; parsed facts survive their canonical JSON document.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::detectors::text::TextFacts;
use patronus_ark_core::detectors::tool::facts::{extract, Session, ToolCall, ToolFacts};
use patronus_ark_core::detectors::tool::json::Json;
use patronus_ark_core::detectors::tool::ModelLabels;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        if let Ok(facts) = TextFacts::from_json(&value) {
            let json = facts.to_json();
            assert_eq!(TextFacts::from_json(&json).as_ref(), Ok(&facts));
        }
        if let Ok(facts) = ToolFacts::from_json(&value) {
            same_document(&facts);
        }
    }
    if let Ok(call) = Json::parse(text).and_then(|json| ToolCall::from_json(&json)) {
        same_document(&extract(&call, &ModelLabels::default(), &Session::default()));
    }
});

/// `facts` read back from their canonical document give the same document.
fn same_document(facts: &ToolFacts) {
    let json = facts.to_json();
    let back = ToolFacts::from_json(&json).unwrap_or_else(|error| panic!("{error}: {json}"));
    assert_eq!(back.to_json(), json);
}
