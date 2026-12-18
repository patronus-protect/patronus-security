import json

import matplotlib
import pytest

from gbench import report

matplotlib.use("Agg")


def _layout(path, config="O4", vcpus=4, backend="ark", gateway=True):
    lat = {"n": 10, "p50": 2.0, "p95": 9.0, "p99": 20.0, "mean": 3.0}
    step = {"requests": 100, "repeats": 3, "errors": 0, "rejected": 0, "achieved_rps": 10.0, "tokens_per_s": 4200.0, "wall_s": 10.0,
            "latency_ms": lat, "latency_by_bucket": {"0-256": {"requests": 6, **lat, "p95": 4.5}},
            "resources": {"guardrail": {"cpu_cores_mean": 2.5, "ram_peak_bytes": 2**30}}}
    path.mkdir(parents=True)
    summary = {"config": config, "vcpus": vcpus, "backend": backend, "workers": 2, "cpus_per_worker": 2.0, "onnx_threads": 2,
               "lengths": step, "concurrency": {c: step for c in ("1", "4", "16")},
               "seconds": {"start": 30.0, "latency": 60.0, "load": 80.0, "total": 170.0}}
    if gateway:
        c_step = {**step, "latency_ms": {**lat, "p50": 6.0}}
        b_step = {**step, "resources": {"guardrail": {"cpu_cores_mean": 0.01, "ram_peak_bytes": 2**30}}}
        summary.update(gateway_name="AISIX", gateway={"B": {c: b_step for c in ("1", "16")}, "C": {c: c_step for c in ("1", "16")}},
                       added_vs_gateway_ms={"1": {"latency": {"p50": 4.0, "p95": 0.0, "p99": 0.0},
                                                  "paired": {"pairs": 10, "diff_p50": 3.5}},
                                            "16": {"latency": {"p50": 40.0, "p95": 90.0, "p99": 99.0},
                                                   "paired": {"pairs": 10, "diff_p50": 41.0}}})
    (path / "summary.json").write_text(json.dumps(summary))


def test_the_speed_report_is_built_from_results_only(tmp_path):
    res = tmp_path / "results"
    _layout(res / "latency" / "O4-4vcpu", gateway=False)
    _layout(res / "latency" / "E3p-8vcpu", config="E3p", vcpus=8, backend="python", gateway=False)
    (res / "latency" / "scratch").mkdir()   # not a result name: ignored
    out = tmp_path / "reports"
    text = report.write_speed_report(res, out).read_text()
    assert "| Ark L1 (fast) -> Wolf Edge | 4 | ark-api | 2 x 2 | 2 | 1,024 | 512 | 170 |" in text            # which container served it
    assert "| Smart Scan -> Runtime Engine | 8 | the Python service | 2 x 2 | 2 | 1,024 | 512 | 170 |" in text
    assert "| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 0-256 | 6 | 3.0 | 2.0 | 4.5 | – |" in text   # latency per band, n shown
    assert "| Ark L1 (fast) -> Wolf Edge, 4 vCPU | 16 | 100 | 3 | 10.00 | 4,200 | 2.0 | 9.0 | 0 | 10.0 | 2.50 | 1,024 |" in text
    assert "Not run yet:" in text and "Ark L1 (wolf) -> Wolf Edge" in text                      # never filled in
    assert "quality.md" in text and (out / "speed-throughput-mit.svg").exists() and (out / "speed-throughput-commercial.svg").exists()
    assert "| Adaptive Inference" in text and "windows of 2,048 tokens, overlap 64" in text   # how every configuration reads a text


def test_every_report_has_an_mit_part_a_commercial_part_and_how_to_reproduce_the_mit_part(tmp_path):
    res = tmp_path / "results"
    _layout(res / "latency" / "O4-4vcpu")
    _layout(res / "latency" / "E3p-8vcpu", config="E3p", vcpus=8, backend="python", gateway=False)
    _layout(res / "latency" / "E7-8vcpu", config="E7", vcpus=8, gateway=False)
    speed = report.write_speed_report(res, tmp_path / "reports").read_text()
    gateway = report.write_gateway_report(res, tmp_path / "reports", report.gateways.get("aisix")).read_text()
    mit, rest = speed.split("\n## MIT\n")[1].split("\n## Commercial\n")
    commercial, repro = rest.split("\n## Reproduce the MIT part\n")
    assert "Ark L1 (fast) -> Wolf Edge, 4 vCPU" in mit and "Smart Scan" not in mit
    assert "Smart Scan -> Runtime Engine, 8 vCPU" in commercial and "Ark L1 (fast)" not in commercial
    assert "is Patronus' API server for Ark" in mit and "commercial licence" in commercial
    assert "HF_TOKEN" in repro and "gbench data public" in repro
    # the gateway report: one table with a licence column, then how to measure the MIT part again
    repro = gateway.split("\n## Reproduce the MIT part\n")[1]
    assert "| L1 (fast) + Wolf | MIT |" in gateway and "is Patronus' API server for Ark" in gateway
    assert "HF_TOKEN" in repro and "python3 -m gbench speed --gateway aisix" in repro
    assert "not run through AISIX" in gateway
    assert "cuda" not in speed.split("## Not supported")[1]                                 # CPU only


def test_the_speed_report_without_a_run_says_so(tmp_path):
    assert "No speed run yet." in report.write_speed_report(tmp_path / "results", tmp_path / "reports").read_text()


def test_the_gateway_report_is_generated_from_the_runs_made_with_that_gateway(tmp_path):
    res = tmp_path / "results"
    _layout(res / "latency" / "O4-4vcpu")
    _layout(res / "latency" / "O3-4vcpu", config="O3", gateway=False)   # no gateway paths: not in the added-latency table
    path = report.write_gateway_report(res, tmp_path / "reports", report.gateways.get("aisix"))
    text = path.read_text()
    assert path.name == "aisix.md" and text.startswith("# AISIX integration")
    # C−B p50/p95 at 1 and 16 clients, req/s through AISIX, screening CPU and RAM at 16 clients; no 8 vCPU run: –
    assert "| L1 (fast) + Wolf | MIT | 4.0 / – | 0.0 / – | 40.0 / – | 90.0 / – | 10.0 / – | 2.5 / – | 1,024 / – |" in text
    added, throughput = text.split("**Throughput of one screening host.**")
    assert "| L1 only |" not in added                                   # no gateway paths: not in the added-latency table
    assert "| L1 only | MIT |" in throughput and "tokens per day" in throughput   # measured directly: in the throughput table
    assert sum(l.startswith("|---") for l in text.splitlines()) == 2 and "overlap 64" in text   # two tables; long texts


def test_gateway_report_without_a_run_says_so_and_names_no_number(tmp_path):
    text = report.write_gateway_report(tmp_path / "results", tmp_path / "reports", report.gateways.get("aisix")).read_text()
    assert "No speed run with `--gateway aisix` yet." in text


def test_the_bands_come_from_the_records_with_the_same_columns_for_every_configuration(tmp_path):
    res = tmp_path / "results"
    _layout(res / "latency" / "E3p-8vcpu", config="E3p", vcpus=8, backend="python", gateway=False)
    recs = [{"run": {}}, {"case_id": "legal:1", "tokens": 9000, "latency_ms": 1800.0},
            {"case_id": "legal:2", "tokens": 9000, "latency_ms": 1800.0}, {"case_id": "k8s:1", "tokens": 9000, "latency_ms": 90.0}]
    (res / "latency" / "E3p-8vcpu" / "lengths.jsonl").write_text("\n".join(json.dumps(r) for r in recs))
    text = report.write_speed_report(res, tmp_path / "reports").read_text()
    # mean, p50, p95 and ms per 1,000 tokens = (1800+1800+90) / 27000 tokens * 1000
    assert "| Smart Scan -> Runtime Engine, 8 vCPU | 8193-16384 | 3 | 1,230.0 | 1,800.0 | 1,800.0 | 136.7 |" in text
    assert "| 8193-16384 | 3 | 9,000 | legal 2, k8s 1 |" in text          # what the band holds


def test_ms_per_1k_tokens_leaves_out_short_texts():
    from gbench import metrics
    by = metrics.speed_by_band([{"tokens": 600, "latency_ms": 60.0}, {"tokens": 2000, "latency_ms": 400.0}])
    assert by["513-2048"]["ms_per_1k_tokens"] == 200.0 and by["513-2048"]["mean"] == 230.0   # only the 2,000-token text
    assert metrics.speed_by_band([{"tokens": 90, "latency_ms": 30.0}])["0-256"]["ms_per_1k_tokens"] is None


def test_the_summary_is_one_table_with_4_and_8_vcpu_in_one_cell(tmp_path):
    res = tmp_path / "results"
    for cfg, v, ms in (("O1", 4, 1300.0), ("O1", 8, 650.0), ("E3p", 4, 1300.0), ("E3p", 8, 650.0)):
        d = res / "latency" / f"{cfg}-{v}vcpu"
        _layout(d, config=cfg, vcpus=v, backend="python", gateway=False)
        s = json.loads((d / "summary.json").read_text())
        s["lengths"]["latency_by_bucket"] = {"2049-4096": {"mean": ms}, "4097-8192": {"mean": ms * 2}, ">16384": {"mean": ms * 8, "ms_per_1k_tokens": ms / 3}}
        (d / "summary.json").write_text(json.dumps(s))
    text = report.write_summary(res, tmp_path / "reports").read_text()
    assert "| Wolf only | MIT | – / – | 1,300 / 650 | 2,600 / 1,300 | 433.3 / 216.7 | 10.0 / 10.0 |" in text           # short band not run: –
    assert "| L1 only | MIT | – / – | – / – | – / – | – / – | – / – |" in text                          # not run: never filled in
    # measured Smart Scan + Runtime Engine / ADAPTIVE_SPEEDUP, no throughput; the note under the tables says so
    assert "| Smart Scan + Runtime Engine + Adaptive Inference | Commercial | – / – | 1,000 / 500 | 2,000 / 1,000 | 333.3 / 166.7 | – / – |" in text
    assert "the measured rows without it divided by that factor" in text
    lines = text.splitlines()
    assert sum(l.startswith("|---") for l in lines) == 1 and len(lines) < 30          # one table, one page


def test_a_chain_slower_than_its_end_piece_alone_is_flagged(tmp_path):
    res = tmp_path / "results"
    for cfg, ms in (("O1", 600.0), ("O5", 1000.0), ("O4", 30.0)):   # L1 (wolf) + Wolf slower than Wolf alone
        d = res / "latency" / f"{cfg}-8vcpu"
        _layout(d, config=cfg, vcpus=8, backend="python", gateway=False)
        s = json.loads((d / "summary.json").read_text())
        s["lengths"]["latency_by_bucket"] = {">16384": {"mean": ms * 20, "ms_per_1k_tokens": ms}}
        (d / "summary.json").write_text(json.dumps(s))
    lines = report.implausible(report.load_latency(res))
    assert lines == ["implausible: Ark L1 (wolf) -> Wolf Edge, 8 vCPU, takes 1,000.0 ms per 1,000 tokens on long "
                     "texts, Wolf Edge alone 600.0"]


def test_tokens_per_day_is_tokens_per_second_over_24_hours():
    assert report.per_day(15_098) == "1.3 bn"
    assert report.per_day(3_771) == "326 M"
    assert report.per_day(None) is None
