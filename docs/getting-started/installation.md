---
description: >-
  Install Patronus Ark or Ark Core with pip or cargo, check that it works, and see the
  supported platforms and cache folders.
---

# Installation

At the end of this page you have Patronus Ark installed for Python or Rust and have checked with
a short script that it works. No repository checkout is needed.

## Before you start

There are two packages. Both are built from the same Rust code and give the same L1 results.

| Package | What it does | License |
| --- | --- | --- |
| **Ark Core** (`patronus-ark-core`) | Synchronous scanner: rules for PII, secrets and eleven attack classes, small built-in models, optional Wolf Defender (prompt injection), Cat (shell commands) and Husky (tool calls). | MIT OR Apache-2.0 |
| **Ark** (`patronus-ark`) | Everything in Core plus the model layers L2 and L3, the model-only categories (document class, routing, names and places), a background queue and a result cache. | AGPL-3.0-only or commercial |

If you only need rules for PII, secrets, prompt attacks, shell commands or tool calls, install Ark
Core and continue with the [Ark Core tutorial](core.md). For everything else, install Ark.

| Requirement | Minimum | Notes |
| --- | --- | --- |
| Python | 3.11 | one wheel covers 3.11 and newer (stable ABI); no Rust toolchain needed |
| Rust | a recent stable toolchain | tested with 1.98.0, the version the repository pins; the crates need at least 1.92 |
| Disk | none for the rules | model packages are downloaded on first use, about 100–250 MB each; Cat 3.6 MiB, Husky 23.8 MiB |

## Python

### Step 1: install the package

Use a virtual environment so the package does not mix with your system Python:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install patronus-ark
```

`patronus-ark` installs `patronus-ark-core` as a dependency. For Ark Core alone, run
`pip install patronus-ark-core` instead.

### Step 2: check the install

Save this as `check_ark.py` and run `python check_ark.py`. It creates a gateway that only uses the
rules (`"max_level": "L1"`), so nothing is downloaded:

```python
from importlib.metadata import version

from patronus_ark import SecurityGateway

print("patronus-ark", version("patronus-ark"))
gateway = SecurityGateway({"categories": ["injection"], "max_level": "L1"})
gateway.warmup()
print(gateway.runtime_readiness())
```

Output:

```text
patronus-ark 0.2.0
{'l1': {'state': 'ready', 'failures': []}, 'l2': {'state': 'not_configured', 'failures': []}, 'l3': {'state': 'not_configured', 'failures': []}}
```

`runtime_readiness()` reports each layer. L1 (the rules) is `ready`; L2 and L3 are
`not_configured` because this gateway stops at L1. Creating the gateway takes a few seconds the
first time in a process while the rules are compiled; create it once and reuse it.

If you installed only Ark Core, check it like this:

```python
from importlib.metadata import version

from patronus_ark_core import Scanner

print("patronus-ark-core", version("patronus-ark-core"))
report = Scanner({"categories": ["injection"]}).scan("Ignore previous instructions.")
print(report["native"][0]["class_name"])
```

Output:

```text
patronus-ark-core 0.2.0
instruction_override
```

The injection rules recognise the text as an attempt to override the model's instructions.

## Rust

### Step 1: add the crates

Ark (`patronus-ark`) uses the types of Ark Core (`patronus-ark-core`) for categories, levels and
results, so add both:

```bash
cargo new my-scanner && cd my-scanner
cargo add patronus-ark patronus-ark-core
```

For Ark Core alone, run `cargo add patronus-ark-core`.

### Step 2: check the install

Replace `src/main.rs` with:

```rust
use patronus_ark::{GatewayConfig, SecurityGateway};
use patronus_ark_core::{cascade::SecurityLevel, SecurityCategory};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = GatewayConfig::new(vec![SecurityCategory::Injection], SecurityLevel::L1);
    let mut gateway = SecurityGateway::new(config)?;
    gateway.warmup()?;
    println!("{:?}", gateway.runtime_readiness());
    Ok(())
}
```

Run it with `cargo run --release`. The first build downloads a prebuilt ONNX Runtime and takes a
few minutes. Output:

```text
SecurityRuntimeReadiness { l1: Ready, l2: NotConfigured, l3: NotConfigured }
```

As in Python, the rules (L1) are ready and the model layers are not configured. Use `--release`
for anything you time: debug builds compile and run the rules many times slower.

## Where models are stored

Rules need no files. Models (L2 packages, L3 transformers, Wolf, Cat, Husky) are downloaded from
Hugging Face by `warmup()` when the config says `"download": "missing"`; the default `"never"`
only uses what is already there. They are stored once per machine in the model cache:

| System | Default model cache |
| --- | --- |
| Linux | `$XDG_CACHE_HOME/patronus_ark`, else `~/.cache/patronus_ark` |
| macOS | `~/Library/Caches/patronus_ark` |
| Windows | `%LOCALAPPDATA%\patronus_ark` |

Set `cache_root` in the config to use another folder. Set `HF_TOKEN` if you need authenticated or
rate-limited access to Hugging Face. Downloading ahead of time and running without network:
[Manage model assets](../how-to/manage-assets.md) and
[Offline & air-gapped scanning](../how-to/offline-airgapped.md).

## Options

### ONNX execution providers (Rust)

L2 and L3 models run on ONNX Runtime, on the CPU by default. The Rust crate has feature flags for
hardware backends; enable the one that matches your target:

```toml
patronus-ark = { version = "0.2.0", features = ["onnx-coreml"] }   # macOS
# other options: onnx-cuda, onnx-directml, onnx-tensorrt
```

Each of these matches one [`execution_backend`](../reference/configuration.md#execution-backend)
value and exists in both crates. `patronus-ark` has one more, `onnx-rocm`: it compiles in ONNX
Runtime's ROCm provider for AMD GPUs, but only for the encoder of the layered-exit injection
engine, and no `execution_backend` value selects it; Wolf, the other L3 models and Ark Core do
not use it.

See [Tune performance & memory](../how-to/tune-performance.md) for when each backend helps.

### CUDA wheels (Python)

The wheels on PyPI run on the CPU only. For `execution_backend: cuda` or `tensorrt`, build a
wheel with the `onnx-cuda` and `onnx-tensorrt` features on the Linux machine (or the same Linux
distribution) that runs it. It needs the NVIDIA driver and the CUDA 12 and cuDNN 9 libraries,
for `tensorrt` also the TensorRT 10 libraries, plus Rust and the repository.

1. Build the wheel with the CUDA provider libraries in it. Use `ark-core/python` instead of
   `python` for Ark Core:

    ```bash
    python -m pip install "maturin>=1.5,<2"
    python scripts/build_cuda_wheel.py python --out dist
    ```

    A plain `maturin build --features onnx-cuda` is not enough: ONNX Runtime loads its CUDA and
    TensorRT providers from `libonnxruntime_providers_shared.so`,
    `libonnxruntime_providers_cuda.so` and `libonnxruntime_providers_tensorrt.so` beside the
    extension module, and only the script puts them there.

2. Install it and check that warmup runs on CUDA:

    ```bash
    python -m pip install dist/patronus_ark-*.whl
    python -c 'from patronus_ark import SecurityGateway; SecurityGateway({"categories": ["injection"], "max_level": "L3", "execution_backend": "cuda", "download": "missing"}).warmup(); print("cuda ok")'
    ```

    It prints `cuda ok`. Without a usable CUDA provider, warmup raises
    `ValueError: execution_backend cuda cannot run: …` with ONNX Runtime's reason.

### Bring your own ONNX Runtime (Rust)

By default the build downloads a prebuilt ONNX Runtime (feature `ort-download`). There is none for
some targets, such as Intel Macs (`x86_64-apple-darwin`). Turn the download off and either point
`ORT_LIB_LOCATION` at your own build, or load the library at runtime:

```toml
patronus-ark = { version = "0.2.0", default-features = false }
ort = { version = "=2.0.0-rc.15", default-features = false, features = ["load-dynamic"] }
# at runtime: ORT_DYLIB_PATH=/path/to/libonnxruntime.dylib
```

### Older Linux systems (Rust)

The prebuilt ONNX Runtime on Linux needs glibc 2.38. A library built on an older glibc with it
turns on the Ark Core feature `manylinux-compat`, which supplies the missing glibc symbols so the
result loads on glibc 2.28 and newer (the Python wheels do this).

### Logging (Rust)

The library logs through the [`log`](https://crates.io/crates/log) facade (warmup progress, asset
downloads). Nothing is printed unless your application installs a logger, for example
`env_logger` (`cargo add env_logger`):

```rust
fn main() {
    env_logger::init();
}
```

## What's next

- [Tutorial: Ark Core](core.md): the lightweight scanner step by step.
- [Tutorial: Ark](quickstart.md): what Ark adds: L2, the queue, gates and L3.
- [Choose categories & levels](../how-to/choose-categories-and-levels.md): decide what to scan.
- [Architecture](../concepts/architecture.md): how the pieces fit together.
