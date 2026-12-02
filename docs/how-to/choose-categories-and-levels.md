# Choose categories & levels

**Goal:** pick the right set of `categories` and the right `max_level` for your use case, so
you scan what matters without paying for what you don't.

## Pick categories by use case

| Use case | Suggested categories |
| --- | --- |
| Prompt firewall (block injections) | `injection`, `jailbreak`, `prompt_extraction` |
| DLP / leak prevention | `dlp`, `pii`, `sensitive_document` |
| Open-vocabulary PII extraction | `dynamic-pii` (+ `pii` for validated identifiers) |
| Agent tool-use guard | `injection`, `tool_poisoning`, `unsafe_action`, `exfiltration` on text; `tool_call` on each tool call |
| Request router | `routing` |
| Shell / Bash tool guard (caller passes the command) | `shell_command` |

Scan only what you will act on — each category adds work. See [Categories](../concepts/categories.md)
for what each one classifies and which layers back it.

## Pick a level

`max_level` is the hard ceiling on escalation. With the opt-in `cascade` gate key, each layer runs
only on what the layers below it left undecided (in Ark, every category L1 did not detect or
clear), and the last layer you allow gives the final answer: with `l1`, what L1 does not detect is clear (see [Analysis framework](../concepts/layered-scanning.md)):

| `max_level` | Use when |
| --- | --- |
| `l1` | You want asset-free, always-offline, rule-based coverage only (`shell_command` is the exception: its L1 detector needs a small model file). Runtime still depends on input size and enabled rules. |
| `l2` | You want learned classification but never the transformer cost. Great default for high-throughput paths. |
| `l3` | You want maximum accuracy and can afford occasional transformer inference on promoted requests. |

=== "Python"

    ```python
    scanner = SecurityGateway(
        {
            "categories": ["injection", "unsafe_action"],
            "max_level": "l2",
            "download": "missing",
            "download_categories": ["injection", "unsafe_action"],
        }
    )
    scanner.warmup()
    ```

=== "Rust"

    ```rust
    use patronus_ark::SecurityGateway;
    use patronus_ark_core::{SecurityCategory, cascade::SecurityLevel};

    let mut scanner = SecurityGateway::new({
        let mut config = GatewayConfig::new(vec![SecurityCategory::Injection, SecurityCategory::UnsafeAction], SecurityLevel::L2);
        config.download = DownloadPolicy::Missing;
        config.download_categories = Some(vec![SecurityCategory::Injection, SecurityCategory::UnsafeAction]);
        config

    }).unwrap();
    scanner.warmup().expect("warmup");
    ```

## Choose DLP rule families

`dlp` runs on L1 only. By default it reports credentials and secrets (groups `API_KEY`,
`CLOUD_KEY`, `PAYMENT_KEY`, `SECRET_TOKEN`, `CREDENTIAL`, `PASSWORD_HASH`, `PRIVATE_KEY`,
`CRYPTO_KEY`) and classification markings (`dlp.document.classification_marking`). Business
identifiers (`dlp.de.*`, `dlp.record.*`, project and organization IDs), content classes
(`dlp.content.*`, `dlp.internal.business_metric`) and the other document classes
(`dlp.document.*`: legal, contracts, NDA, M&A, board minutes, unpublished financials, HR,
security reports, export control, R&D) are off until a `rules` gate turns their rule on:

```python
scanner = SecurityGateway({
    "categories": ["dlp"],
    "max_level": "l1",
    "dlp_mode": "balanced",                  # scored findings instead of strict 1.0
    "rules": {
        "dlp_document_hr": True,             # opt-in document class
        "dlp_sql_statement": True,           # opt-in content class
        "dlp_generic_credential_assignment": False,  # default-on rule switched off
    },
})
```

Every rule ID, its group, provider, validator strength, format source and default state is in
the [L1 rule catalog](../reference/l1-rule-catalog.md#dlp-regex-rules); what each group means is
in the [DLP taxonomy](../reference/result-schema.md#dlp-taxonomy). Keep `dlp_mode` at `strict`
when every match should block; `balanced` and `recall` score findings with the validator strength
and key context (see [DLP score and modes](../reference/result-schema.md#dlp-score-and-modes)).
How the default profile compares with gitleaks, TruffleHog and detect-secrets is on
[DLP coverage and comparison](../reference/dlp-comparison.md).

## Consider the offline implications

- `pii`, `dlp` → native L1, no assets ever.
- `injection`, `unsafe_action` → native L1 works without assets; L2/L3 need assets.
- the other attack classes (`jailbreak`, `exfiltration`, …) → native L1 only, no assets.
- `sensitive_document`, `routing` → **model-only**; with no cached assets they produce
  no verdict.
- `dynamic-pii` → **L3-only**; needs its GLiNER bundle or it cannot run.
- `shell_command`, `tool_call` → **L1 with a model block** (Cat 3.6 MiB, Husky 23.8 MiB); with
  downloads disabled and the model missing, warmup fails.

If you need guaranteed coverage in an air-gapped environment, prefer categories with a native
L1 stage or pre-cache assets (see [Offline & air-gapped](offline-airgapped.md)).

## Download only what you use

Enable downloads for just the categories you configured with `download_categories`:

```python
scanner = SecurityGateway(
    {
        "categories": ["injection", "dlp", "pii"],
        "max_level": "l2",
        "download": "missing",
        "download_categories": ["injection"],
    }
)
```

## Turn levels or detectors off per request

Use [execution gates](../reference/configuration.md#execution-gates) to disable a level or a
specific detector below the ceiling: as config keys, or per request without rebuilding the
gateway:

=== "Python"

    ```python
    scanner = SecurityGateway({"categories": ["injection"], "l3": False})
    # or for one request only:
    scanner.enqueue(text, execution_gates={"l1": True, "l2": True, "l3": False})
    ```

=== "Rust"

    ```rust
    use patronus_ark::{ScanRequest, ScanRequestOptions};
    use patronus_ark_core::cascade::ScanGateMatrix;

    let scanner = SecurityGateway::new(config.with_gates(ScanGateMatrix::levels(true, true, false)))?;
    // or for one request only:
    scanner.enqueue(ScanRequest {
        options: ScanRequestOptions {
            gates: Some(ScanGateMatrix::levels(true, true, false)),
            ..Default::default()
        },
        ..ScanRequest::new(text)
    })?;
    ```

### Running classifiers with L3 only

With L2 disabled and L3 enabled, requested classifier categories are sent directly
to L3; L2 promotion is not required. The canonical tokenizer splits the full input
into 256-token model inputs (254 content tokens plus two special tokens). Model
and L3 conditional gates still apply. L3 assets and the configured local or remote
inference service must be ready. Native-only categories do not acquire an L3 model.
Without L2 fallback results, a positive classifier may stop its own head early,
but does not skip the other requested classifier heads.
Dedicated L3 startup still requires its NTDB package metadata for label mappings;
disabling L2 skips its inference, not that existing asset prerequisite. Unified
L3-only startup does not require NTDB L2 packages.
