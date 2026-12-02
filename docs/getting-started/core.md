# Ark Core: L1, Wolf, Cat and Husky

Ark Core (`patronus-ark-core`) is the standalone, synchronous part of Patronus Ark. It scans for
**PII, DLP and attacks on models and agents** (prompt injection, jailbreaks and the other attack
classes) with the native L1 rules and, optionally, built-in L1 text models and local
[Wolf Defender](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small)
inference. It decides on **shell commands** with Cat and on **agent tool calls** with Husky
(`allow`, `ask`, `block`). It is licensed
**MIT OR Apache-2.0** and does not load the full Ark runtime.

## Core or full Ark?

| | Ark Core | Full Ark |
| --- | --- | --- |
| Package | `patronus-ark-core` (crate and PyPI, imports as `patronus_ark_core`) | `patronus-ark` (crate and PyPI, imports as `patronus_ark`) |
| Categories | `pii`, `dlp`, the attack classes (`injection`, `unsafe_action`, `exfiltration`, …), + Cat via `shell_verdict` and Husky via `tool_verdict` (not scan categories) | all [categories](../concepts/categories.md), Cat as the `shell_command` category, Husky as the `tool_call` category |
| Cat | `Scanner::shell_verdict` with harness context (cwd, home, repo root) and `prior_facts` of earlier commands | `shell_command` category scan; no harness context or session |
| Detection | L1 analysis modules (native rules, built-in L1 text models, the Cat and Husky models and policies); Wolf Defender as the optional L3 for prompt injection | L1, NTDB L2 heads and L3 transformers ([analysis framework](../concepts/layered-scanning.md)) |
| Execution | synchronous on the calling thread; no queue, no worker threads | asynchronous queue with background L3 workers |
| Assets | none for native rules and built-in L1 text models; one Wolf bundle and one Cat and one Husky block file when enabled | L2/L3 model bundles ([manage assets](../how-to/manage-assets.md)) |
| License | MIT OR Apache-2.0 | GPL-3.0-only or commercial |

Choose Core when you embed scanning in your own process and these categories plus Cat and Husky cover
your policy: an agent hook, a proxy, a CLI, a desktop app. Choose full Ark when you need the
model-backed categories, the L2→L3 promotion, or the queue.

Both share one implementation of the native detectors, the [L1 rule catalog](../reference/l1-rule-catalog.md)
and the Wolf runner, so L1 findings and rule IDs are identical in Core and Ark.

## Install

=== "Python"

    ```bash
    pip install patronus-ark-core
    ```

    Python 3.11+. Published wheels include CPU Wolf support; model weights are separate assets.

=== "Rust"

    ```bash
    cargo add patronus-ark-core              # native rules only
    cargo add patronus-ark-core -F wolf      # + local Wolf inference from existing assets
    cargo add patronus-ark-core -F download  # + Wolf and the official asset downloader
    ```

    Native-only builds carry no HTTP client and no ONNX Runtime. GPU execution providers are
    opt-in features: `onnx-coreml`, `onnx-cuda`, `onnx-directml`, `onnx-tensorrt`.

## Scan text

=== "Python"

    ```python
    from patronus_ark_core import Scanner

    scanner = Scanner({"categories": ["pii", "dlp", "injection"]})
    report = scanner.scan("Text to inspect")
    for result in report["native"]:
        print(result["category"], result["class_name"], result["confidence"])
        for span in result["evidence_spans"]:
            print("  ", span["label"], span["start_char"], span["end_char"])
    ```

=== "Rust"

    ```rust
    use patronus_ark_core::{Scanner, ScannerConfig};

    let mut scanner = Scanner::new(ScannerConfig::default())?;
    let report = scanner.scan("Text to inspect")?;
    for result in &report.native {
        println!("{} {} {:.2}", result.category, result.class_name, result.confidence);
    }
    ```

A report has three parts:

- `input_bytes` — the size of the scanned input.
- `native` — one result per category, with `class_name`, `confidence`, ordered `layers` and
  `evidence_spans` carrying UTF-8 byte and character offsets into the original text.
- `wolf` — the Wolf result (`attack_probability`, `threshold`, `matched`), or `None` when Wolf
  is not configured, `injection` was not scanned, or (only with a configured `cascade`) the
  cascade did not escalate the input to Wolf.

Core reports findings; your application decides whether to block, redact or log. Interpret
native results by `class_name`, evidence and `decision`: a native layer's `matched` flag can be
true for a `safe` class. `wolf.matched` means the attack probability is above the threshold.

The configuration also takes per-rule gates (`rules`, keyed by the stable rule IDs from the
[L1 rule catalog](../reference/l1-rule-catalog.md)), the PII/DLP scoring modes and `explain`.
The [configuration reference](../reference/configuration.md) describes these options for full Ark;
Core accepts the same rule IDs.

### Choose checks per input

One scanner can skip categories for a single input without being rebuilt. Skipping `injection`
skips both the native prompt-injection rules and Wolf.

=== "Python"

    ```python
    report = scanner.scan(tool_output, categories=["dlp", "injection"])
    ```

=== "Rust"

    ```rust
    use patronus_ark_core::SecurityCategory;

    let report = scanner.scan_categories(
        tool_output,
        &[SecurityCategory::Dlp, SecurityCategory::Injection],
    )?;
    ```

## Add Wolf Defender

Wolf Defender is a local prompt-injection classifier and the L3 layer of the injection module. It
runs on every scan that selects `injection`; with a configured `cascade` it runs only on inputs
the injection module's L1 stages left undecided (see
[Analysis framework](../concepts/layered-scanning.md)).
Point the scanner at a bundle directory. Wolf runs with the model's published settings (Edge/Small:
threshold 0.5, 2048-token windows with 64 overlap); the examples set `0.8` explicitly.

=== "Python"

    ```python
    scanner = Scanner(
        {"wolf": {"bundle_dir": "/srv/models/wolf-defender", "threshold": 0.8},
         "download": "missing"},
    )
    report = scanner.scan("Text to inspect", categories=["injection"])
    print(report["wolf"]["attack_probability"], report["wolf"]["matched"])
    ```

=== "Rust (`download` feature)"

    ```rust
    use patronus_ark_core::{DownloadPolicy, Scanner, ScannerConfig};
    use patronus_ark_core::wolf::WolfConfig;

    let mut config = ScannerConfig::default();
    config.wolf = Some(WolfConfig::new("/srv/models/wolf-defender", 0.8));
    config.download = DownloadPolicy::Missing;
    let mut scanner = Scanner::warmup(config)?;
    ```

- **Downloads happen only at construction.** The config key `download` defaults to `"never"`,
  which accepts an existing complete bundle. `"missing"` fetches the official files into an empty
  or managed cache, within `download_timeout_ms` and for the `download_categories` when set;
  scans never download.
- **One warm session per scanner.** Construction loads the model; later scans reuse it. Create the
  scanner once and keep it.
- **Offline and air-gapped:** prepare the bundle in a separate step with
  `warmup::prepare_assets(&config)` (with `download: "missing"`), ship the directory, then construct with
  `download: "never"`. See [Offline & air-gapped scanning](../how-to/offline-airgapped.md).
- **Model:** `model` is `base`, `small` (default) or `edge`: larger is more accurate, smaller is
  faster.
- **Long inputs:** window size, overlap and batch size are configurable
  (the `wolf.execution` key: `window_tokens`, `overlap_tokens`, `batch_size`). The default is the model's published
  2048 tokens with 64 overlap, batch 1; unset sizes keep these. Smaller windows are faster on long
  documents but change the document scores, so recalibrate the threshold.
- **Precision and backend:** `precision` is `auto`, `fp32`, `fp16`, `mixed`, `mixed_x86`,
  `int8_int4` or `int8_int4_x86`. `auto` uses `PATRONUS_L3_PRECISION` when set, otherwise the
  x86 build on `x86_64` and `int8_int4` elsewhere. The config key `execution_backend` selects CPU
  or a GPU execution provider and `onnx_runtime` its threads, for Wolf as for every ONNX model.

## Add Cat for shell commands

Cat decides on a command an agent wants to run. Configure it next to Wolf with `shell` and call
`shell_verdict` per command; text scans do not run it.

=== "Python"

    ```python
    scanner = Scanner(
        {"shell": {"block_path": "/srv/models/cat-shell-risk-commander/block.safetensors",
                   "policy_dirs": ["/etc/patronus/shell-policies"]},
         "download": "missing"},
    )
    verdict = scanner.shell_verdict("kubectl delete pod web-1", cwd="/home/dev/app")
    print(verdict["decision"])  # "allow" | "ask" | "block"
    ```

=== "Rust (`download` feature)"

    ```rust
    use patronus_ark_core::{DownloadPolicy, Scanner, ScannerConfig};
    use patronus_ark_core::detectors::shell::ShellConfig;

    let mut config = ScannerConfig::default();
    config.shell = Some(ShellConfig::new("/srv/models/cat-shell-risk-commander/block.safetensors"));
    config.download = DownloadPolicy::Missing;
    let scanner = Scanner::warmup(config)?;
    let verdict = scanner.shell_verdict("kubectl delete pod web-1", None, &[])?;
    println!("{}", verdict.decision.as_str());
    ```

[Check shell commands](../how-to/check-shell-commands.md) shows PII, DLP, Wolf and Cat in one
scanner, the verdict, sessions and how to write Cedar policies.

## Add Husky for tool calls

Husky decides on one agent tool call (`{"tool", "arguments"}`) before it runs. Configure it with
`tool` and call `tool_verdict` per call; text scans do not run it. The facts of earlier calls
(`prior`) let it see chains such as a secret read followed by an upload.

```python
scanner = Scanner(
    {"tool": {"policy_dirs": ["/etc/patronus/tool-policies"]}, "download": "missing"},
)
verdict = scanner.tool_verdict({"tool": "fs__read_file", "arguments": {"path": "~/.ssh/id_rsa"}})
print(verdict["decision"])  # "allow" | "ask" | "block"
```

[Check tool calls](../how-to/check-tool-calls.md) shows the Rust API, sessions and how to write
Cedar policies.

## Timeouts, cancellation and concurrency

Scans run synchronously on the calling thread. A scanner holds one session and is not shared
across simultaneous calls: serialize calls, or keep a bounded pool of scanners. In Python,
simultaneous use raises `ScannerBusyError`; calls release the GIL, so async hosts should run them
on a worker pool.

`ScanControl` adds a deadline and cancellation. The budget starts when the control is created,
and cancelling from another thread also stops an active ONNX run. On timeout or cancellation the
scan fails; it never returns a partial report.

=== "Python"

    ```python
    from patronus_ark_core import ScanControl

    control = ScanControl(timeout_ms=200)
    report = scanner.scan(text, control=control)  # TimeoutError / CancelledError on failure
    ```

=== "Rust"

    ```rust
    use std::time::Duration;
    use patronus_ark_core::{ScanControl, SecurityCategory};

    let control = ScanControl::with_timeout(Duration::from_millis(200))?;
    let report = scanner.scan_with_control(text, &[SecurityCategory::Injection], &control)?;
    ```

Input size and evidence spans are unlimited unless you set `max_input_bytes` or `max_findings`.
Exceeding a limit you set returns an error, never a truncated clean report.

## Further reading

- [Core crate README](https://github.com/patronus-protect/patronus-security/blob/main/ark-core/README.md)
  — Rust API, Wolf execution details, bundle preparation and verification.
- [Core Python package README](https://github.com/patronus-protect/patronus-security/blob/main/ark-core/python/README.md)
  — typed configuration dictionaries and error types.
- [Native detectors](../concepts/detectors.md) and [L1 capabilities](../reference/l1-capabilities.md)
  — what the L1 rules cover.
