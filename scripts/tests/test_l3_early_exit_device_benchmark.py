"""Tests for the per-provider early-exit measurement driver (scripts/l3_early_exit/device_benchmark.py)."""
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("l3_device_benchmark", ROOT / "scripts/l3_early_exit/device_benchmark.py")
device_benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(device_benchmark)

ARGS = ["--model", "m.onnx", "--segments", "seg", "--ntdb-package", "pkg"]


def test_every_provider_builds_with_its_cargo_feature():
    assert device_benchmark.build_command("cpu")[-3:] == ["l3-early-exit", "--example", "l3_early_exit_benchmark"]
    for provider, feature in [("cuda", "onnx-cuda"), ("rocm", "onnx-rocm"), ("directml", "onnx-directml"),
                              ("coreml", "onnx-coreml")]:
        assert f"l3-early-exit,{feature}" in device_benchmark.build_command(provider)


def test_rocm_and_the_other_features_exist_in_the_crate():
    manifest = (ROOT / "rust" / "Cargo.toml").read_text()
    for features in device_benchmark.FEATURES.values():
        for feature in features:
            assert f"\n{feature} = " in manifest


def test_the_full_matrix_covers_the_owner_batches_and_the_am13_exit_rates():
    assert device_benchmark.FULL["batches"] == (1, 8, 32, 128)
    assert device_benchmark.RATES == (0, 30, 60, 90)


def test_a_cell_runs_the_device_path_of_the_provider_on_at_least_one_batch_of_texts():
    args = device_benchmark.parse_args(["cuda", *ARGS])
    command = device_benchmark.cell_command(args, 2048, 128, 64, 2)
    assert command[1:] == ["bench", "m.onnx", "seg", "pkg", "4", "2048", "128", "0,30,60,90", "128", "2", "0",
                           "cuda"]


def test_the_dry_run_is_cpu_only():
    assert device_benchmark.parse_args(["cpu", *ARGS, "--dry-run"]).dry_run
    with pytest.raises(SystemExit):
        device_benchmark.parse_args(["cuda", *ARGS, "--dry-run"])


def test_run_cell_returns_json_lines_and_reports_failures():
    script = "print('{\"peak_rss\": \"1 kB\"}'); print('noise')"
    rows, error = device_benchmark.run_cell([sys.executable, "-c", script], 2**40)
    assert rows == [{"peak_rss": "1 kB"}] and error is None
    rows, error = device_benchmark.run_cell([sys.executable, "-c", "import sys; sys.exit('boom')"], 2**40)
    assert rows == [] and error == "boom"


@pytest.mark.skipif(not Path("/proc/self/status").exists(), reason="needs /proc")
def test_the_memory_guard_stops_a_cell():
    script = "import time; block = bytearray(64 * 2**20); time.sleep(30)"
    rows, error = device_benchmark.run_cell([sys.executable, "-c", script], 32 * 2**20)
    assert rows == [] and "resident memory" in error


def test_markdown_lists_the_monolithic_reference_and_the_ratios():
    rows = [
        {"system": "monolithic", "device": "cuda", "tokens": 512, "batch": 8, "mean_ms": 2.0, "p50_ms": 2.0,
         "p95_ms": 2.5, "throughput_per_s": 500.0},
        {"system": "segmented", "device": "cuda", "tokens": 512, "batch": 8, "forced_exit_rate": 60, "heads": "on",
         "observed_exit_rate": 0.625, "mean_ms": 1.0, "p50_ms": 1.0, "p95_ms": 2.4, "throughput_per_s": 1000.0,
         "mean_vs_monolithic": 0.5, "p95_vs_monolithic": 0.96, "throughput_vs_monolithic": 2.0},
        {"peak_rss": "1 kB"},
    ]
    table = device_benchmark.markdown(rows).splitlines()
    assert len(table) == 4
    assert table[2].startswith("| cuda | 512 | 8 | monolithic | - |")
    assert table[3].endswith("| rate 60 % | 62.5 % | 1.0 | 1.0 | 2.4 | 1000.0 | 0.50 | 0.96 | 2.00 |")


def test_the_measurement_runs_on_segments_without_a_compiled_exit_head(tmp_path, monkeypatch, capsys):
    (tmp_path / "segments.json").write_text('{"device_graphs": {"pool": "pool.onnx", "compact": "compact.onnx"}}')
    builds, cells = [], []
    monkeypatch.setattr(device_benchmark.subprocess, "run", lambda command, **_: builds.append(command))
    monkeypatch.setattr(device_benchmark, "run_cell", lambda command, _max_rss: (cells.append(command), ([], None))[1])
    code = device_benchmark.main(["cpu", "--model", "m.onnx", "--segments", str(tmp_path), "--ntdb-package", "pkg",
                                  "--dry-run"])
    assert code == 0
    assert builds == [device_benchmark.build_command("cpu")]
    assert len(cells) == 2 and all(command[3] == str(tmp_path) for command in cells)
