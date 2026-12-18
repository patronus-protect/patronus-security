#!/usr/bin/env python3
"""Build a Linux CUDA wheel of patronus-ark (`python`) or patronus-ark-core (`ark-core/python`)
that runs on CUDA as installed.

The `onnx-cuda` and `onnx-tensorrt` features link ONNX Runtime statically into the extension
module, but ONNX Runtime loads its CUDA and TensorRT execution providers at run time from shared
libraries beside that module: `libonnxruntime_providers_shared.so`,
`libonnxruntime_providers_cuda.so` and `libonnxruntime_providers_tensorrt.so`. ort's build leaves
them in its download cache, so a plain `maturin build --features onnx-cuda` gives a wheel without
them, and `execution_backend: cuda` cannot run. This script builds the wheel with both features
and adds the three libraries beside the extension module.

    python scripts/build_cuda_wheel.py python --out dist
    python scripts/build_cuda_wheel.py ark-core/python --out dist

It needs maturin in the running Python. The host that runs the wheel needs an NVIDIA driver and
the CUDA and cuDNN libraries ONNX Runtime's CUDA provider links against, and for
`execution_backend: tensorrt` the TensorRT 10 libraries.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVIDER_LIBRARIES = (
    "libonnxruntime_providers_shared.so",
    "libonnxruntime_providers_cuda.so",
    "libonnxruntime_providers_tensorrt.so",
)
LINK_SEARCH = "cargo:rustc-link-search=native="


def provider_dir(target_dir: Path) -> Path:
    """The ONNX Runtime directory with the CUDA provider libraries of the newest ort-sys build in
    `target_dir`: ort-sys names the directory it linked in its build output."""
    outputs = [
        *target_dir.glob("*/build/ort-sys-*/output"),
        *target_dir.glob("*/*/build/ort-sys-*/output"),
    ]
    for output in sorted(outputs, key=lambda path: path.stat().st_mtime, reverse=True):
        for line in output.read_text().splitlines():
            if line.startswith(LINK_SEARCH):
                directory = Path(line.removeprefix(LINK_SEARCH))
                if all((directory / name).is_file() for name in PROVIDER_LIBRARIES):
                    return directory
    raise SystemExit(
        f"no ort-sys build under {target_dir} linked an ONNX Runtime with "
        f"{' and '.join(PROVIDER_LIBRARIES)}; build with the onnx-cuda feature first"
    )


def record_line(name: str, data: bytes) -> str:
    """The wheel RECORD line of the file `name` holding `data`."""
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def add_libraries(wheel: Path, module: str, libraries: list[Path]) -> None:
    """Add `libraries` to `wheel` beside the extension module `module` (maturin's dotted
    `module-name`), listed in the wheel's RECORD."""
    with zipfile.ZipFile(wheel) as source:
        entries = [(info, source.read(info)) for info in source.infolist()]
    prefix = module.replace(".", "/") + "."
    extension = next(
        (info.filename for info, _ in entries if info.filename.startswith(prefix)), None
    )
    if extension is None or not extension.endswith(".so"):
        raise SystemExit(f"{wheel.name} has no Linux extension module {module}")
    package = extension.rsplit("/", 1)[0]
    added = [(f"{package}/{library.name}", library.read_bytes()) for library in libraries]
    names = {info.filename for info, _ in entries}
    if clash := names & {name for name, _ in added}:
        raise SystemExit(f"{wheel.name} already holds {sorted(clash)}")
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as target:
        for info, data in entries:
            if info.filename.endswith(".dist-info/RECORD"):
                lines = data.decode().splitlines()
                lines[-1:-1] = [record_line(name, payload) for name, payload in added]
                data = ("\n".join(lines) + "\n").encode()
            target.writestr(info, data)
        for name, payload in added:
            library = zipfile.ZipInfo(name)
            library.external_attr = 0o755 << 16
            library.compress_type = zipfile.ZIP_DEFLATED
            target.writestr(library, payload)


def publish_wheel(wheel: Path, out: Path) -> Path:
    """Move a finished wheel into `out`, also when it is on another filesystem."""
    return Path(shutil.move(wheel, out / wheel.name))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("project", choices=["python", "ark-core/python"])
    parser.add_argument("--out", type=Path, default=Path("dist"))
    args = parser.parse_args()
    project = ROOT / args.project
    module = tomllib.loads((project / "pyproject.toml").read_text())["tool"]["maturin"][
        "module-name"
    ]
    metadata = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    target_dir = Path(json.loads(metadata.stdout)["target_directory"])
    with tempfile.TemporaryDirectory() as built:
        subprocess.run(
            [sys.executable, "-m", "maturin", "build", "--release",
             "--features", "onnx-cuda,onnx-tensorrt",
             "--manifest-path", str(project / "Cargo.toml"), "--out", built],
            check=True,
        )
        libraries = [provider_dir(target_dir) / name for name in PROVIDER_LIBRARIES]
        args.out.mkdir(parents=True, exist_ok=True)
        for wheel in Path(built).glob("*.whl"):
            add_libraries(wheel, module, libraries)
            print(publish_wheel(wheel, args.out))


if __name__ == "__main__":
    main()
