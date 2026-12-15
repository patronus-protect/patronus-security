# Add external L1 signals

At the end of this guide you will have added your own rule to the L1 stage of a category,
seen it report a finding next to the built-in detectors, and switched it off for a single
request. No fork of the library is needed.

The running example: **a support chatbot** must not let customers paste the company's internal
tokens, which start with `ACME-SECRET-`. The built-in `dlp` rules do not know this format.

## Before you start

- This is a **Rust** extension point. Add `patronus-ark` and `patronus-ark-core` (same version)
  to `Cargo.toml`. Python and the HTTP API cannot register external detectors, but they can
  switch a registered one on and off by name (see the gates in step 3).
- **L1** is the first, rule-based level of every scan: fast, deterministic, no model files. An
  *external L1 detector* is your own rule that runs in that stage for one category. See
  [How a scan decides](../concepts/layered-scanning.md).

## Step 1: Implement the detector

A detector implements the `ExternalL1Detector` trait: a stable `id`, the `category` it extends,
and `evaluate`, which gets the text and returns a class and a confidence.

```rust
use patronus_ark_core::{
    cascade::{ExternalL1Detector, ExternalL1Input, SecurityLevel},
    EvaluationResult, SecurityCategory,
};

struct InternalTokenRule;

impl ExternalL1Detector for InternalTokenRule {
    /// Stable id; the results carry the model name `external:internal_token`.
    fn id(&self) -> &'static str {
        "internal_token"
    }

    /// The category this rule extends.
    fn category(&self) -> SecurityCategory {
        SecurityCategory::Dlp
    }

    /// Score one input.
    fn evaluate(&self, input: &ExternalL1Input) -> EvaluationResult {
        let found = input.text.contains("ACME-SECRET-");
        EvaluationResult {
            class_name: if found { "internal_token_leak" } else { "safe" }.to_string(),
            confidence: if found { 0.99 } else { 1.0 },
            level: SecurityLevel::L1.as_str().to_string(),
        }
    }
}
```

`ExternalL1Input` carries the `category` and the `text` (shared, not copied, between
categories). `EvaluationResult` has three public fields: `class_name`, `confidence` and `level`.
Ark sets `level` to L1 for external detectors, so its value here does not matter. Return `safe`
when your rule finds nothing.

## Step 2: Register it and scan

Create the gateway as usual and call `register_external_l1`. It takes `&self`, so you can
register at any time before the scans that should use the rule. The complete program below
repeats the type from step 1 and also contains step 3:

```rust
use std::sync::Arc;

use patronus_ark::{
    GatewayConfig, QueuedSecurityEvent, ScanRequest, ScanRequestOptions, SecurityGateway,
};
use patronus_ark_core::{
    cascade::{ExternalL1Detector, ExternalL1Input, ScanGateMatrix, SecurityLevel},
    EvaluationResult, SecurityCategory,
};

struct InternalTokenRule;

impl ExternalL1Detector for InternalTokenRule {
    fn id(&self) -> &'static str {
        "internal_token"
    }

    fn category(&self) -> SecurityCategory {
        SecurityCategory::Dlp
    }

    fn evaluate(&self, input: &ExternalL1Input) -> EvaluationResult {
        let found = input.text.contains("ACME-SECRET-");
        EvaluationResult {
            class_name: if found { "internal_token_leak" } else { "safe" }.to_string(),
            confidence: if found { 0.99 } else { 1.0 },
            level: SecurityLevel::L1.as_str().to_string(),
        }
    }
}

fn main() {
    let scanner = SecurityGateway::new(GatewayConfig::new(
        vec![SecurityCategory::Dlp],
        SecurityLevel::L1,
    ))
    .expect("valid config");
    scanner
        .register_external_l1(Arc::new(InternalTokenRule))
        .expect("register detector");

    let message = "Here is the staging credential: ACME-SECRET-7f3a91c2";

    println!("scan_all:");
    for result in scanner.scan_all(message).native {
        println!("  {} {} {:.2}", result.model, result.class_name, result.confidence);
    }

    // Step 3: the same text, with the external detector switched off for this request only.
    let request_id = scanner
        .enqueue(ScanRequest {
            options: ScanRequestOptions {
                gates: Some(
                    ScanGateMatrix::levels(true, false, false)
                        .with_model("external:internal_token", false),
                ),
                ..Default::default()
            },
            ..ScanRequest::new(message)
        })
        .expect("enqueue");

    println!("enqueue with external:internal_token switched off:");
    while let Some(event) = scanner.consume_next_event(Some(std::time::Duration::from_secs(5))) {
        match event {
            QueuedSecurityEvent::Result(queued) if queued.request_id == request_id => {
                let result = &queued.result;
                println!("  {} {} {:.2}", result.model, result.class_name, result.confidence);
            }
            QueuedSecurityEvent::Finished { request_id: id, .. } if id == request_id => break,
            _ => {}
        }
    }
}
```

Output:

```text
scan_all:
  external:internal_token internal_token_leak 0.99
enqueue with external:internal_token switched off:
  native:dlp safe 1.00
```

Two detectors answered `dlp`: the built-in detector (`native:dlp`) finds nothing, your rule
(`external:internal_token`) reports `internal_token_leak`. `scan_all` reports one final result per
category, and a finding wins over a clear answer, so the `dlp` result is your rule's finding. The
built-in `safe` answer is kept in that result's `layers` list (marked `matched: false`, with
`native:dlp` in `details.model`). The queue (`enqueue` and `consume_next_event`) does not merge:
there each detector's result arrives as its own event under its own model name. An external result
is never folded into a built-in score (for example, injection's built-in rules are combined into
`native:injection_l1`, external ones are not). External detectors run after the built-in L1
detectors, in registration order.

Registering a second detector with the same id for the same category fails with
`external L1 detector '<id>' is already registered for <category>`; an empty id is refused too.

## Step 3: Switch it off per request or per gateway

Because the rule has a model name, the usual [execution gates](../reference/configuration.md#execution-gates)
control it. The `enqueue` part of the program above passes per-request gates with
`.with_model("external:internal_token", false)`: that request gets only the built-in result
(last line of the output). Other requests keep the rule.

To switch it off for every scan, put the gate into the gateway config with
`GatewayConfig::with_gates`. In the Python package and the HTTP API the same switch is the
`models` gate key, for example `{"models": {"external:internal_token": False}}`.

## When to use an external L1 detector

- **Yes:** deterministic, organization-specific rules: internal token formats, banned strings,
  allow-lists. They belong at L1, next to the built-in detectors.
- **No:** learned or statistical classification. That is what the L2 and L3 models are for; if
  you need a trained classifier, train an NTDB or ONNX model instead (see
  [Models & the NTDB format](../concepts/models-and-ntdb.md)).

External detectors keep L1's properties: no model files and available offline. Their speed is
whatever your `evaluate` costs, and it runs on every scan of the category, so keep it fast and
enforce any time budget inside the detector or at your integration boundary.

## What's next

- [Switch on a DLP rule family](find-secrets-and-confidential-data.md#choose-dlp-rule-families):
  the built-in DLP rules you can switch on before writing your own.
- [Configuration reference → execution gates](../reference/configuration.md#execution-gates).
- [Rust API reference](../rust-api.md).
