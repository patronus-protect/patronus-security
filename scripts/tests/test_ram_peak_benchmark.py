"""Check how ram_peak_benchmark.py reads RSS, without starting a gateway."""
import importlib.util
from pathlib import Path
import sys
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "ram_peak_benchmark.py"
spec = importlib.util.spec_from_file_location("ram_peak_benchmark", MODULE)
bench = importlib.util.module_from_spec(spec)
# The script's dataclasses look their module up in sys.modules.
sys.modules[spec.name] = bench
spec.loader.exec_module(bench)


def test_a_failed_rss_read_gives_no_baseline_instead_of_the_peak():
    # Regression: when `ps` failed, the "baseline after warmup" was the process's peak.
    with patch.object(bench, "process_rss_kb", return_value=0), patch.object(
        bench, "process_peak_rss_mb", return_value=999.0
    ):
        assert bench.current_rss_mb() is None
    with patch.object(bench, "process_rss_kb", return_value=2048):
        assert bench.current_rss_mb() == 2.0


def test_the_peak_is_the_higher_of_the_polled_and_the_child_peak():
    # Regression: a polled value hid the child's higher ru_maxrss, so load peaks shorter than
    # the poll interval were missed.
    assert bench.peak_rss_mb(100 * 1024, {"self_max_rss_mb": 250.0}) == 250.0
    assert bench.peak_rss_mb(300 * 1024, {"self_max_rss_mb": 250.0}) == 300.0
    assert bench.peak_rss_mb(100 * 1024, None) == 100.0
    assert bench.peak_rss_mb(0, {"self_max_rss_mb": None}) == 0.0


def test_a_case_without_a_baseline_prints_no_delta(capsys):
    bench.print_case_result(
        {
            "case": "l1_l2",
            "returncode": 0,
            "timed_out": False,
            "peak_rss_mb": 300.0,
            "elapsed_s": 1.0,
            "child": {"baseline_rss_mb": None},
        }
    )
    row = capsys.readouterr().out
    assert "baseline_mb=n/a" in row and "delta_mb=n/a" in row and "peak_mb=300.0" in row
