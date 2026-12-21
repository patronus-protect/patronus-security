"""The `gbench` command and the speed suite's flow, with the measuring steps replaced."""
import argparse
import importlib
import json
from pathlib import Path

import pytest

from gbench import cli, configs, gateways, suite


def test_list_shows_every_configuration_and_what_is_not_measured(capsys):
    cli.main(["list"])
    out = capsys.readouterr().out
    for cid, base in configs.ALL.items():
        assert any(line.startswith(cid + " ") and base["title"] in line for line in out.splitlines())
    assert "Wolf Nano (Internal) has no ark-api path" in out
    assert configs.resolve("o2") == configs.resolve("Wolf Small") == "O2"
    with pytest.raises(KeyError, match="gbench list"):
        configs.resolve("nope")


@pytest.fixture
def calls(monkeypatch):
    """Replace every command's run() by a recorder of the namespace it gets."""
    seen = {}
    for name, (module, _) in cli.COMMANDS.items():
        monkeypatch.setattr(importlib.import_module(f"gbench.{module}"), "run", lambda a, name=name: seen.setdefault(name, a))
    return seen


@pytest.mark.parametrize("argv, name, expect", [
    (["speed", "--config", "o4", "--vcpus", "4", "--gateway", "aisix"], "speed",
     {"configs": ["O4"], "vcpus": [4], "requests": 100, "lengths": 20, "gateway": "aisix", "force": False}),
    (["quality", "--config", "o5", "--cases", "c.jsonl"], "quality", {"config": "O5", "cases": "c.jsonl", "clients": 16}),
    (["report", "--gateway", "aisix"], "report", {"results": Path("results"), "gateway": "aisix"}),
    (["data", "workload"], "data", {"source": "workload", "n": 5000, "out": "work/workload.jsonl"}),
    (["loadgen", "--target", "openai", "--url", "u", "--workload", "w", "--out", "o", "--requests", "10"], "loadgen",
     {"target": "openai", "requests": 10}),
])
def test_commands_parse_their_options_and_dispatch(calls, argv, name, expect):
    cli.main(argv)
    assert {k: vars(calls[name])[k] for k in expect} == expect


def test_bad_input_is_rejected_before_anything_runs(calls, capsys):
    with pytest.raises(SystemExit):
        cli.main(["quality", "--config", "nope", "--cases", "c"])
    assert "unknown configuration" in capsys.readouterr().err and not calls
    with pytest.raises(SystemExit):
        cli.main(["speed", "--vcpus", "2"])   # only 4 and 8 vCPU are measured


def speed_args(**extra):
    base = dict(configs=None, vcpus=None, gateway=None, lengths=20, requests=100, min_seconds=20, force=False)
    return argparse.Namespace(**{**base, **extra})


def fake_step(blocked=7):
    return {"requests": 100, "errors": 0, "blocked": blocked, "blocked_per_set": blocked, "achieved_rps": 4.0,
            "tokens_per_s": 400.0, "latency_ms": {"n": 3, "mean": 2.5, "p50": 2.0, "p95": 4.0, "p99": 4.5}}


def test_one_case_starts_once_then_measures_latency_per_band_and_1_4_16_clients_through_the_gateway(tmp_path, monkeypatch):
    steps = []

    class Stack:
        env = {"GUARDRAIL_URL": "http://ark:8000", "CALLER_API_KEY": "k"}
        gateway = gateways.get("aisix")

        def containers(self, service):
            return [service]

        def compose(self, *args, check=True):
            steps.append(args[0])

    def load(stack, out, target, url, roles, **kw):
        steps.append(out.name)
        return fake_step(0 if out.name.startswith("gateway-B") else 7)

    monkeypatch.setattr(suite, "HERE", tmp_path)
    monkeypatch.setattr(suite, "start", lambda case, out, key: Stack())
    monkeypatch.setattr(suite, "smoke", lambda *a: {"ok": True})
    monkeypatch.setattr(suite, "load", load)
    monkeypatch.setattr(suite.metrics, "load_results", lambda p: (None, [{"i": 0, "latency_ms": 1.0}], None))
    suite.measure(suite.plan("O4", 4, "aisix"), speed_args(gateway="aisix"))
    assert steps[:2] == ["warmup.jsonl", "lengths.jsonl"] and steps[-1] == "down"   # one start, containers stay up
    assert steps[2:-1] == [f"conc-{c}.jsonl" for c in (1, 4, 16)] + [f"gateway-{p}-{c}.jsonl" for p in "BC" for c in (1, 4, 16)]
    saved = json.loads((tmp_path / "results/latency/O4-4vcpu/summary.json").read_text())
    assert set(saved["concurrency"]) == {"1", "4", "16"} and saved["added_vs_gateway_ms"]["1"]["latency"]["p50"] == 0.0
    monkeypatch.setattr(suite, "load", lambda stack, out, *a, **kw: fake_step(0 if out.name.startswith("gateway-C") else 7))
    with pytest.raises(RuntimeError, match="do not match the guardrail"):   # C that never reaches the guardrail
        suite.measure_load(Stack(), tmp_path, "u", {}, {}, speed_args(gateway="aisix"))


def test_run_skips_done_cases_goes_on_after_a_failure_and_needs_token_and_licence_for_commercial_ones(
        tmp_path, monkeypatch, capsys):
    made = []

    def measure(case, a):
        made.append(case.name)
        if case.name == "O3-8vcpu":
            raise RuntimeError("smoke check failed")
        return {}

    monkeypatch.setattr(suite, "HERE", tmp_path)
    monkeypatch.setattr(suite, "measure", measure)
    monkeypatch.setattr(suite, "headline", lambda summary: "numbers")
    (tmp_path / "results/latency/O3-4vcpu").mkdir(parents=True)
    (tmp_path / "results/latency/O3-4vcpu/summary.json").write_text("{}")
    monkeypatch.setenv("HF_TOKEN", "t")
    monkeypatch.delenv("GBENCH_LICENCE", raising=False)
    with pytest.raises(SystemExit, match="failed: O3-8vcpu"):
        suite.run(speed_args(configs=["O3", "E9", "O4"]))
    assert made == ["O3-8vcpu", "O4-4vcpu", "O4-8vcpu"]
    out = capsys.readouterr().out
    assert "O3-4vcpu: done before, skipped" in out and "E9-4vcpu: skipped, a commercial configuration needs" in out
    (tmp_path / "results/latency/O4-4vcpu").mkdir(parents=True)
    (tmp_path / "results/latency/O4-4vcpu/summary.json").write_text("{}")
    assert not suite.done(suite.plan("O4", 4, "aisix"))   # without the gateway paths a gateway case is not done
