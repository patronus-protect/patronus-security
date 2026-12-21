import json

from gbench import report


def _layout(path, config="O4", vcpus=4, gateway=True):
    lat = {"n": 10, "p50": 2.0, "p95": 9.0, "p99": 20.0, "mean": 3.0}
    step = {"requests": 100, "repeats": 3, "errors": 0, "rejected": 0, "achieved_rps": 10.0, "tokens_per_s": 4200.0, "wall_s": 10.0,
            "latency_ms": lat, "latency_by_bucket": {"0-256": {"requests": 6, **lat, "p95": 4.5}},
            "resources": {"guardrail": {"cpu_cores_mean": 2.5, "ram_peak_bytes": 2**30}}}
    path.mkdir(parents=True)
    summary = {"config": config, "vcpus": vcpus, "served_by": "ark-api, one worker with all CPUs",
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
    _layout(res / "latency" / "E3p-8vcpu", config="E3p", vcpus=8, gateway=False)
    (res / "latency" / "scratch").mkdir()   # not a result name: ignored
    out = tmp_path / "reports"
    text = report.write_speed_report(res, out).read_text()
    assert "| Ark L1 (fast) -> Wolf Edge | 1,024 / – | 170 / – |" in text   # peak RAM of the worker, wall time; 4 / 8 vCPU
    assert "| Smart Scan -> Runtime Engine | – / 1,024 | – / 170 |" in text
    assert "one worker with all 4 or 8 vCPUs" in text and "Use all cores of one machine" in text
    assert "| Ark L1 (fast) -> Wolf Edge | 0-256 | 3.0 / – | 2.0 / – | 4.5 / – | – / – |" in text   # latency per band
    assert "| Ark L1 (fast) -> Wolf Edge | 16 | 100 / – | 3 / – | 10.00 / – | 4,200 / – | 2.0 / – | 9.0 / – | 0 / – | 10.0 / – | 2.50 / – | 1,024 / – |" in text
    assert "Not run yet:" in text and "Ark L1 (wolf) -> Wolf Edge" in text                      # never filled in
    assert "quality.md" in text and not list(out.glob("*.svg"))                                 # tables only
    assert "Adaptive Inference reads them with Wolf Small's early exits" in text and "windows of 2,048 tokens, overlap 64" in text


def test_every_report_has_an_mit_part_a_commercial_part_and_how_to_reproduce_the_mit_part(tmp_path):
    res = tmp_path / "results"
    _layout(res / "latency" / "O4-4vcpu")
    _layout(res / "latency" / "E3p-8vcpu", config="E3p", vcpus=8, gateway=False)
    _layout(res / "latency" / "E10p-8vcpu", config="E10p", vcpus=8, gateway=False)
    speed = report.write_speed_report(res, tmp_path / "reports").read_text()
    gateway = report.write_gateway_report(res, tmp_path / "reports", report.gateways.get("aisix")).read_text()
    mit, rest = speed.split("\n## MIT\n")[1].split("\n## Commercial\n")
    commercial, repro = rest.split("\n## Reproduce the MIT part\n")
    assert "| Ark L1 (fast) -> Wolf Edge |" in mit and "Smart Scan" not in mit
    assert "| Smart Scan -> Runtime Engine |" in commercial and "Ark L1 (fast)" not in commercial
    assert "Patronus' API server" in mit and "need a licence" in commercial
    assert "HF_TOKEN" in repro and "GBENCH_LICENCE" in repro and "gbench data public" in repro
    assert "Wolf Nano" not in mit and "Wolf Nano (Internal) has no ark-api path" in commercial
    # the gateway report: an MIT and a commercial part, then how to measure the MIT part again
    repro = gateway.split("\n## Reproduce the MIT part\n")[1]
    assert "## MIT" in gateway and "## Commercial" in gateway and "Patronus' API server" in gateway
    assert "HF_TOKEN" in repro and "python3 -m gbench speed --gateway aisix" in repro
    assert "## Behind AISIX" in gateway and "Wolf Nano (Internal) has no ark-api path" in gateway
    assert "| Wolf Nano" not in gateway and "Use all cores of one machine" in speed
    assert "cuda" not in speed and "Not supported" not in speed                             # CPU only


def test_the_speed_report_without_a_run_says_so(tmp_path):
    assert "No speed run yet." in report.write_speed_report(tmp_path / "results", tmp_path / "reports").read_text()


def test_the_gateway_report_is_generated_from_the_runs_made_with_that_gateway(tmp_path):
    res = tmp_path / "results"
    _layout(res / "latency" / "O4-4vcpu")
    _layout(res / "latency" / "O3-4vcpu", config="O3", gateway=False)   # no gateway paths: not in the added-latency table
    path = report.write_gateway_report(res, tmp_path / "reports", report.gateways.get("aisix"))
    text = path.read_text()
    assert path.name == "aisix.md" and text.startswith("# AISIX integration")
    mit, commercial = text.split("## MIT")[1].split("## Commercial")
    assert "| L1 (fast) + Wolf |" in mit and "| L1 only |" in mit and "| L1 + Smart Scan + Runtime Engine |" in commercial
    assert "how ark-api splits the cores is in speed.md" in text
    assert "tokens per day" in mit and "Long texts (>16k tokens), ms per 1,000 tokens" in mit
    assert "| L1 (fast) + Wolf | 4.0 / – | 0.0 / – | 40.0 / – | 90.0 / – | 4,200 / – |" in text    # C−B through AISIX
    assert "default threshold 0.5" in text and "The threshold is configurable" in text
    assert "**Detection quality**" in mit and "| L1 (wolf) + Wolf | fp16 | 93.4 | 2.25 | 94.4 | 90.8 | 98.3 | 1.45 |" in mit
    assert sum(l.startswith("|---") for l in text.splitlines()) == 7   # speed, load, quality per part; added latency
    assert "| L1 (fast) + Wolf | 2 / – | 9 / – | 2 / – | 9 / – |" in mit   # p50 / p95 with 1 and 16 clients


def test_gateway_report_without_a_run_says_so_and_names_no_number(tmp_path):
    text = report.write_gateway_report(tmp_path / "results", tmp_path / "reports", report.gateways.get("aisix")).read_text()
    assert "No speed run with `--gateway aisix` yet." in text


def test_the_gateway_report_shows_bands_throughput_and_tokens_per_day_and_never_fills_in(tmp_path):
    res = tmp_path / "results"
    for cfg, v, ms in (("O1", 4, 1300.0), ("O1", 8, 650.0)):
        d = res / "latency" / f"{cfg}-{v}vcpu"
        _layout(d, config=cfg, vcpus=v, gateway=False)
        s = json.loads((d / "summary.json").read_text())
        s["lengths"]["latency_by_bucket"] = {"2049-4096": {"mean": ms}, "4097-8192": {"mean": ms * 2}, ">16384": {"mean": ms * 8, "ms_per_1k_tokens": ms / 3}}
        (d / "summary.json").write_text(json.dumps(s))
    text = report.write_gateway_report(res, tmp_path / "reports", report.gateways.get("aisix")).read_text()
    # speed: bands with one client, then throughput and tokens per day with 16 clients; never filled in where not run
    assert "| Wolf only | – / – | 1,300 / 650 | 2,600 / 1,300 | 433.3 / 216.7 | 10.0 / 10.0 | 4,200 / 4,200 | 363 M / 363 M |" in text
    assert "| L1 only | – / – | – / – | – / – | – / – | – / – | – / – | – / – |" in text


def test_tokens_per_day_is_tokens_per_second_over_24_hours():
    assert report.per_day(15_098) == "1.3 bn"
    assert report.per_day(3_771) == "326 M"
    assert report.per_day(None) is None
