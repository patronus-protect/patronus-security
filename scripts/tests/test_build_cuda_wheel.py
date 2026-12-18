from __future__ import annotations

import importlib.util
import os
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "build_cuda_wheel.py"
SPEC = importlib.util.spec_from_file_location("build_cuda_wheel", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def ort_build(target: Path, name: str, onnxruntime: Path, mtime: int) -> None:
    """An ort-sys build output in `target` that linked the ONNX Runtime in `onnxruntime`."""
    output = target / "release/build" / name / "output"
    output.parent.mkdir(parents=True)
    output.write_text(f"cargo:rustc-link-search=native={onnxruntime}\ncargo:rustc-link-lib=static=onnxruntime\n")
    os.utime(output, (mtime, mtime))


def onnxruntime_dir(path: Path, providers: bool) -> Path:
    path.mkdir(parents=True)
    (path / "libonnxruntime.a").write_bytes(b"static")
    if providers:
        for name in MODULE.PROVIDER_LIBRARIES:
            (path / name).write_bytes(name.encode())
    return path


def test_the_provider_dir_is_the_newest_cuda_build(tmp_path):
    target = tmp_path / "target"
    old_cuda = onnxruntime_dir(tmp_path / "cache/old", True)
    new_cuda = onnxruntime_dir(tmp_path / "cache/new", True)
    cpu = onnxruntime_dir(tmp_path / "cache/cpu", False)
    ort_build(target, "ort-sys-a", old_cuda, 100)
    ort_build(target, "ort-sys-b", new_cuda, 200)
    # The newest build is a CPU one: it has no provider libraries to ship.
    ort_build(target, "ort-sys-c", cpu, 300)
    assert MODULE.provider_dir(target) == new_cuda


def test_a_target_without_a_cuda_build_is_refused(tmp_path):
    ort_build(tmp_path / "target", "ort-sys-a", onnxruntime_dir(tmp_path / "cpu", False), 100)
    with pytest.raises(SystemExit, match="onnx-cuda"):
        MODULE.provider_dir(tmp_path / "target")


def test_the_libraries_land_beside_the_extension_module_and_in_the_record(tmp_path):
    wheel = tmp_path / "patronus_ark-0.1.21-cp311-abi3-manylinux_2_28_x86_64.whl"
    record = "patronus_ark-0.1.21.dist-info/RECORD"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("patronus_ark/__init__.py", "")
        archive.writestr("patronus_ark/_patronus_ark.abi3.so", b"extension")
        archive.writestr(record, "patronus_ark/__init__.py,,0\n" + f"{record},,\n")
    onnxruntime = onnxruntime_dir(tmp_path / "ort", True)
    libraries = [onnxruntime / name for name in MODULE.PROVIDER_LIBRARIES]

    MODULE.add_libraries(wheel, "patronus_ark._patronus_ark", libraries)

    with zipfile.ZipFile(wheel) as archive:
        for library in libraries:
            name = f"patronus_ark/{library.name}"
            assert archive.read(name) == library.read_bytes()
            assert archive.getinfo(name).external_attr >> 16 == 0o755
        lines = archive.read(record).decode().splitlines()
    assert lines[0] == "patronus_ark/__init__.py,,0"
    assert lines[-1] == f"{record},,"
    assert lines[1:-1] == [
        MODULE.record_line(f"patronus_ark/{library.name}", library.read_bytes())
        for library in libraries
    ]


def test_a_wheel_without_the_extension_module_is_refused(tmp_path):
    wheel = tmp_path / "other.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("other/__init__.py", "")
    with pytest.raises(SystemExit, match="no Linux extension module"):
        MODULE.add_libraries(wheel, "patronus_ark._patronus_ark", [])
