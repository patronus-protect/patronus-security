import json
from pathlib import Path

import pytest

from gbench import cli, configs


def test_list_shows_every_configuration_and_the_unsupported_ones(capsys):
    cli.main(["list"])
    out = capsys.readouterr().out
    for cid, base in configs.ALL.items():
        line = next(x for x in out.splitlines() if x.startswith(cid + " "))
        assert base["title"] in line and line.endswith("no" if base["kind"] in ("wolf_onnx", "ark_core") else "licensed")
    assert "cpu: fp32" in next(x for x in out.splitlines() if x.startswith("E1 "))
    assert "cuda: fp16, fp32" in next(x for x in out.splitlines() if x.startswith("O2 "))  # pooling rewritten
    assert "cuda: fp32" in next(x for x in out.splitlines() if x.startswith("O5 "))        # Ark loads Wolf itself
    assert "Not supported:" in out and all(name in out for name in configs.UNSUPPORTED)


def test_config_resolves_by_id_or_title_in_any_case():
    assert configs.resolve("o2") == configs.resolve("Wolf Small") == "O2"
    assert configs.resolve("E1s") == "E1s"
    with pytest.raises(KeyError, match="gbench list"):
        configs.resolve("nope")


@pytest.fixture
def calls(monkeypatch):
    """Replace every command's run() by a recorder of the namespace it gets."""
    import importlib
    seen = {}
    for name, (module, _) in cli.COMMANDS.items():
        mod = importlib.import_module(f"gbench.{module}")
        monkeypatch.setattr(mod, "run", lambda a, name=name: seen.setdefault(name, a) and None)
    return seen


def test_quality_dispatch_resolves_the_config_and_prints_the_summary(calls, monkeypatch, capsys, tmp_path):
    from gbench import direct, metrics
    result = tmp_path / "r.jsonl"
    monkeypatch.setattr(direct, "run", lambda a: calls.setdefault("quality", a) and result)
    monkeypatch.setattr(metrics, "summarize", lambda path: {"summary_of": str(path)})
    cli.main(["quality", "--config", "o2", "--cases", "c.jsonl", "--workers", "4", "--threads-per-worker", "2"])
    a = calls["quality"]
    assert (a.config, a.cases, a.workers, a.threads_per_worker, a.device, a.set) == ("O2", "c.jsonl", 4, 2, "cpu", "public")
    assert not hasattr(a, "command")
    assert json.loads(capsys.readouterr().out) == {"summary_of": str(result)}


def test_quality_default_result_file_is_under_results_quality(monkeypatch, tmp_path, stub):
    import argparse

    from gbench import direct
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(configs, "spec", lambda cid, **o: {"id": cid, "precision": o.get("precision", "fp16")})
    (tmp_path / "cases.jsonl").write_text("")
    out = direct.run(argparse.Namespace(config="O2", cases="cases.jsonl", out=None, set="public", precision=None,
                                        device="cpu", workers=1, threads_per_worker=1, limit=0))
    assert out.as_posix() == "results/quality/public-O2-fp16-cpu.jsonl"


@pytest.mark.parametrize("argv, name, expect", [
    (["speed", "--config", "o4", "--vcpus", "4", "--gateway", "aisix"], "speed",
     {"configs": ["O4"], "vcpus": [4], "requests": 100, "lengths": 20, "gateway": "aisix", "force": False}),
    (["report", "--results", "r", "--out", "o", "--gateway", "aisix"], "report", {"results": Path("r"), "gateway": "aisix"}),
    (["data", "public", "--repo", "r", "--work", "w"], "data",
     {"source": "public", "repo": "r", "work": "w", "out": "work/public-cases.jsonl"}),
    (["data", "workload"], "data",
     {"source": "workload", "cases": "work/public-cases.jsonl", "n": 5000, "out": "work/workload.jsonl"}),
    (["mock-llm", "--port", "9000"], "mock-llm", {"port": 9000}),
    (["loadgen", "--target", "openai", "--url", "u", "--workload", "w", "--out", "o", "--concurrency", "4", "--requests", "10"], "loadgen",
     {"target": "openai", "concurrency": 4}),
])
def test_commands_parse_their_options_and_dispatch(calls, argv, name, expect):
    cli.main(argv)
    got = vars(calls[name])
    assert {k: got[k] for k in expect} == expect


def test_service_is_the_default_command_of_the_image_and_reads_the_environment(calls, monkeypatch):
    monkeypatch.setenv("GBENCH_CONFIG", "e1")
    monkeypatch.setenv("GBENCH_WORKERS", "4")
    cli.main(["service"])
    assert (calls["service"].config, calls["service"].workers, calls["service"].port) == ("E1", 4, 8000)


def test_bad_input_is_rejected_before_anything_runs(calls, capsys):
    with pytest.raises(SystemExit):
        cli.main(["quality", "--config", "nope", "--cases", "c"])
    assert "unknown configuration" in capsys.readouterr().err and "quality" not in calls
    with pytest.raises(SystemExit):
        cli.main(["quality", "--cases", "c"])  # --config is required
    with pytest.raises(SystemExit):
        cli.main([])


def speed_args(**extra):
    import argparse
    base = dict(configs=None, vcpus=None, gateway=None, lengths=20, requests=100, min_seconds=20, force=False)
    return argparse.Namespace(**{**base, **extra})


def test_speed_is_one_command_for_everything_and_takes_no_cpu_or_layout_options():
    args = cli.build_parser("speed").parse_args(["speed", "--gateway", "aisix"])
    assert (args.gateway, args.configs, args.vcpus, args.lengths, args.requests) == ("aisix", None, None, 20, 100)
    for gone in ("cpus", "layout", "workers", "threads", "precision", "out", "step_seconds", "warmup", "mode"):
        assert not hasattr(args, gone)
    one = cli.build_parser("speed").parse_args(["speed", "--config", "O4", "--vcpus", "4"])
    assert (one.configs, one.vcpus) == (["O4"], [4])
    with pytest.raises(SystemExit):
        cli.build_parser("speed").parse_args(["speed", "--vcpus", "2"])   # only 4 and 8 vCPU are measured


def test_the_load_measurement_is_1_4_and_16_clients_over_one_set(tmp_path, monkeypatch):
    from gbench import gateways, suite

    steps = []

    def fake_load(stack, out, target, url, roles, *, workload, concurrency=1, requests=0, per_band=0, min_seconds=0):
        steps.append((out.name, target, concurrency, requests))
        base = 10.0 if target == "ark" else 2.0  # the gateway alone is quick, the guardrail makes it slower
        blocked = 0 if out.name.startswith("gateway-B") else 7   # B has no guardrail, C blocks what the guardrail blocks
        return {"requests": 100, "errors": 0, "blocked": blocked, "blocked_per_set": blocked, "latency_ms": {"p50": base + concurrency, "p95": 20.0, "p99": 30.0},
                "achieved_rps": min(concurrency, 8) * 4.0, "tokens_per_s": min(concurrency, 8) * 400.0}

    class Stack:
        gateway = None

    monkeypatch.setattr(suite, "load", fake_load)
    monkeypatch.setattr(suite.metrics, "load_results", lambda p: (None, [{"i": 0, "latency_ms": 1.0}], None))
    monkeypatch.setattr(suite.metrics, "paired_overhead", lambda b, c: {"diff_p50": 0.0})
    plain = suite.measure_load(Stack(), tmp_path, "http://g", {}, {}, speed_args(requests=40))
    assert [s[0] for s in steps] == [f"conc-{c}.jsonl" for c in (1, 4, 16)]
    assert {s[3] for s in steps} == {40}  # every step sends the same fixed set
    assert set(plain) == {"concurrency"}  # no capacity search: the three steps are the result
    steps.clear()
    Stack.gateway = gateways.get("aisix")
    gated = suite.measure_load(Stack(), tmp_path, "http://g", {}, {}, speed_args(gateway="aisix", requests=40))
    assert [s[0] for s in steps[3:]] == [f"gateway-{n}-{c}.jsonl" for n in "BC" for c in (1, 4, 16)]
    assert {s[1] for s in steps[3:]} == {Stack.gateway.request_format} and set(gated["gateway"]) == {"B", "C"}
    assert set(gated["added_vs_gateway_ms"]) == {1, 4, 16} and gated["added_vs_gateway_ms"][4]["latency"]["p50"] == 0.0


def test_the_gateway_paths_must_block_what_the_guardrail_blocks(tmp_path, monkeypatch):
    """A gateway path C that never reaches the guardrail (every number before 2026-12-17) fails the run."""
    from gbench import gateways, suite

    def fake_load(stack, out, target, url, roles, *, workload, concurrency=1, requests=0, per_band=0, min_seconds=0):
        blocked = 0 if out.name.startswith("gateway-C") else 7   # C blocks nothing: the hook was never called
        return {"requests": 100, "errors": 0, "blocked": blocked, "blocked_per_set": blocked, "latency_ms": {"p50": 1.0, "p95": 2.0, "p99": 3.0},
                "achieved_rps": 1.0, "tokens_per_s": 1.0}

    class Stack:
        gateway = gateways.get("aisix")

    monkeypatch.setattr(suite, "load", fake_load)
    with pytest.raises(RuntimeError, match="do not match the guardrail"):
        suite.measure_load(Stack(), tmp_path, "http://g", {}, {}, speed_args(gateway="aisix"))


def test_titles_are_the_report_names_and_unique():
    titles = {cid: base["title"] for cid, base in configs.ALL.items()}
    assert len({t.lower() for t in titles.values()}) == len(titles)   # `--config` resolves by title
    assert {titles[c] for c in ("O1", "O2", "O3", "E2", "E2le", "E3p", "E7", "E8")} == {
        "Wolf Edge", "Wolf Small", "Ark L1", "Wolf Nano (Internal)", "Wolf Nano LE (Internal)", "Smart Scan -> Runtime Engine",
        "Adaptive Inference (best_latency_in_f1)", "Smart Scan -> Adaptive Inference (best_latency_in_f1)"}
    assert titles["O4"] == "Ark L1 (fast) -> Wolf Edge" and titles["E1"] == "Runtime Engine"
    # owner names (2026-12-17): Smart Scan, not Heatmap; Wolf Nano (Internal), not d4
    assert not any("Heatmap" in t or " d4" in f" {t}" or "LadderedBERT" in t or "ONNX Runtime" in t for t in titles.values())


STAT = {"n": 3, "mean": 2.5, "p50": 2.0, "p95": 4.0, "p99": 4.5}


def test_the_headline_of_a_run_is_a_few_lines_of_its_numbers():
    from gbench import suite
    step = {"requests": 3, "latency_ms": STAT, "latency_by_bucket": {"0-256": STAT, ">16384": STAT},
            "achieved_rps": 40.0, "tokens_per_s": 5200.0, "wall_s": 2.5, "repeats": 8}
    lines = suite.headline({"lengths": step, "concurrency": {1: step, "16": step},
                            "seconds": {"start": 30.0, "latency": 60.0, "load": 80.0, "total": 170.0}}).splitlines()
    assert lines[0].startswith("latency per length band") and "3 texts" in lines[0]
    assert [x.split()[0] for x in lines[1:4]] == ["0-256", ">16384", "all"] and "p95       4.0" in lines[1]
    assert lines[4] == "closed loop, the fixed set repeated whole until 20 s (xN = repeats):" and "16 clients" in lines[6] and "5,200 tokens/s" in lines[5]
    assert lines[7] == "wall time: start 30 s, latency 60 s, load 80 s, total 170 s"


def test_one_case_starts_once_then_measures_latency_per_length_and_the_throughput(tmp_path, monkeypatch):
    from gbench import suite

    steps = []

    class Stack:
        env = {"GUARDRAIL_URL": "http://ark:8000"}
        gateway = None

        def containers(self, service):
            return [service]

        def compose(self, *args, check=True):
            steps.append(("compose", args[0]))

    monkeypatch.setattr(suite, "HERE", tmp_path)
    monkeypatch.setattr(suite, "start", lambda case, out, key: steps.append(("start",)) or (Stack(), {"backend": "ark", "workers": 2}))
    step = {"requests": 3, "latency_ms": STAT, "latency_by_bucket": {"0-256": STAT}, "achieved_rps": 5.0,
            "tokens_per_s": 900.0}
    monkeypatch.setattr(suite, "load", lambda stack, out, target, url, roles, **kw: steps.append((out.name, kw)) or step)
    summary = suite.measure(suite.plan("O4", 4, None), speed_args())
    assert steps[0] == ("start",) and steps[-1] == ("compose", "down")   # the containers start once and stay up
    (warm, wkw), (lengths, lkw), *conc = steps[1:-1]
    assert (warm, wkw["per_band"], wkw["workload"]) == ("warmup.jsonl", 1, "/work/endpieces-sample.jsonl")  # one text per band
    assert (lengths, lkw["per_band"], lkw["workload"]) == ("lengths.jsonl", 20, "/work/endpieces-sample.jsonl")
    assert [c[0] for c in conc] == [f"conc-{c}.jsonl" for c in (1, 4, 16)] and conc[0][1]["workload"] == "/work/workload.jsonl"
    saved = json.loads((tmp_path / "results/latency/O4-4vcpu/summary.json").read_text())
    assert saved["lengths"]["requests"] == 3 and set(saved["concurrency"]) == {"1", "4", "16"} and set(summary["concurrency"]) == {1, 4, 16}
    assert set(saved["seconds"]) == {"start", "latency", "load", "total"}


def test_run_measures_every_case_once_and_skips_the_ones_it_has(tmp_path, monkeypatch, capsys):
    from gbench import suite

    made = []
    monkeypatch.setattr(suite, "HERE", tmp_path)
    (tmp_path / "results/latency/O3-4vcpu").mkdir(parents=True)
    (tmp_path / "results/latency/O3-4vcpu/summary.json").write_text("{}")
    monkeypatch.setattr(suite, "measure", lambda case, a: made.append(case.name) or {})
    monkeypatch.setattr(suite, "headline", lambda summary: "numbers")
    suite.run(speed_args(configs=["O3", "O4"]))
    assert made == ["O3-8vcpu", "O4-4vcpu", "O4-8vcpu"] and "O3-4vcpu: done before, skipped" in capsys.readouterr().out
    made.clear()
    suite.run(speed_args(configs=["O3"], vcpus=[4], force=True))
    assert made == ["O3-4vcpu"]


def test_a_result_without_the_gateway_paths_is_not_done_when_a_gateway_is_asked_for(tmp_path, monkeypatch):
    from gbench import suite

    monkeypatch.setattr(suite, "HERE", tmp_path)
    (tmp_path / "results/latency/O4-4vcpu").mkdir(parents=True)
    (tmp_path / "results/latency/O4-4vcpu/summary.json").write_text("{}")
    assert suite.done(suite.plan("O4", 4, None)) and not suite.done(suite.plan("O4", 4, "aisix"))
    (tmp_path / "results/latency/O4-4vcpu/summary.json").write_text('{"gateway": {}}')
    assert suite.done(suite.plan("O4", 4, "aisix"))


def test_a_failed_case_does_not_end_the_others_and_a_licensed_one_needs_the_token(tmp_path, monkeypatch, capsys):
    from gbench import suite

    made = []

    def measure(case, a):
        made.append(case.name)
        if case.name == "O3-4vcpu":
            raise RuntimeError("gateway smoke check failed")
        return {}

    monkeypatch.setattr(suite, "HERE", tmp_path)
    monkeypatch.setattr(suite, "measure", measure)
    monkeypatch.setattr(suite, "headline", lambda summary: "numbers")
    monkeypatch.delenv("HF_TOKEN", raising=False)
    with pytest.raises(SystemExit, match="failed: O3-4vcpu"):
        suite.run(speed_args(configs=["O3", "E7", "O4"], vcpus=[4]))
    assert made == ["O3-4vcpu", "O4-4vcpu"]                     # E7 skipped without a token, O4 measured after the failure
    out = capsys.readouterr().out
    assert "E7-4vcpu: skipped, a licensed configuration needs HF_TOKEN" in out and "O3-4vcpu FAILED: gateway smoke" in out
