"""Unit tests for the parts that decide what a number means: the ark-api layout, the metrics, the load generator,
the resource sampler and the quality command."""
import argparse
import asyncio
import json
import random
import re
from pathlib import Path

import pytest
from aiohttp import web

from gbench import ark_api, configs, loadgen, metrics, quality, resources, suite

ROOT = Path(__file__).resolve().parents[1]


def test_every_configuration_runs_its_cascade_in_ark_api_with_its_licensed_extensions():
    o4 = ark_api.worker_config(configs.spec("O4"), "tok")["pipeline"]
    assert o4["cascade"]["modules"]["injection"]["l1_model"] == {"builtin": "instruction_injection", "cuts": "fast"}
    assert o4["wolf"] == {"model": "edge", "precision": "fp32"} and o4["max_level"] == "l3" and not o4["l2"]
    assert o4["cache"] == {"memory_max_entries": 0} and "onnx_runtime" not in o4 and "l3_threads" not in o4
    assert "extensions" not in o4 and "licence_file" not in o4
    assert ark_api.pipeline_config(configs.spec("O1"))["l1"] is False
    assert ark_api.pipeline_config(configs.spec("O3"))["max_level"] == "l1"
    e10 = ark_api.worker_config(configs.spec("E10p"), "tok")["pipeline"]
    assert e10["l2"] and e10["ntdb_operating_point"] == "best_latency_in_f1" and e10["licence_file"] == ark_api.LICENCE_FILE
    assert [e["repo"].split("/")[1] for e in e10["extensions"]] == [
        "patronus-smart-scan", "patronus-adaptive-inference", "patronus-runtime-engine"]
    gateway = ark_api.entrypoint_config("client", "tok")["gateway"]
    assert len(gateway["workers"]) == 1 and gateway["worker_wait_secs"] == 0 and gateway["max_waiting_requests"] == 1024


def test_the_proof_of_concept_layout_is_the_one_the_harness_writes(tmp_path):
    ark_api.write_layout(tmp_path, configs.spec("O4"), "poc-key", "poc-worker-token")
    for name in ("worker.yaml", "entrypoint.yaml"):
        assert json.loads((tmp_path / name).read_text()) == json.loads((ROOT / "deploy/ark-api" / name).read_text())


def test_l3_threads_and_max_inflight_are_ark_api_defaults_unless_set(tmp_path):
    assert "max_inflight_per_worker" not in ark_api.entrypoint_config("client", "tok")["gateway"]
    assert ark_api.worker_config(configs.spec("O4"), "tok", l3_threads=1)["pipeline"]["l3_threads"] == 1
    ark_api.write_layout(tmp_path, configs.spec("O4"), "client", "tok", l3_threads=2, max_inflight_per_worker=2)
    assert json.loads((tmp_path / "worker.yaml").read_text())["pipeline"]["l3_threads"] == 2
    assert json.loads((tmp_path / "entrypoint.yaml").read_text())["gateway"]["max_inflight_per_worker"] == 2


def test_a_scan_blocks_when_any_input_is_detected():
    def job(outcome, by):
        return {"decision": [{"module": "injection", "outcome": outcome, "decided_by": by}]}
    payload = {"jobs": [job("clear", "l1_model"), job("detected", "l3")], "total_ms": 12.0}
    assert ark_api.scan_action(payload) == ("block", 12.0, ["l1_model", "l3"])
    with pytest.raises(ValueError):
        ark_api.scan_action({"jobs": [{"decision": []}]})


def test_a_case_is_one_configuration_on_all_cpus_of_its_size_and_only_some_go_through_the_gateway():
    assert (suite.plan("O4", 4, None).cpus, suite.plan("O4", 8, None).cpus, suite.plan("O4", 4, None).name) == (
        "0-3", "0-7", "O4-4vcpu")
    assert [c for c in configs.SPEED if suite.plan(c, 4, "aisix").gateway] == configs.GATEWAY
    for module in ("suite.py", "report.py", "loadgen.py"):   # no gateway name in their code, only in the registry
        assert "aisix" not in (ROOT / "gbench" / module).read_text().split('"""', 2)[2].lower(), module


def test_the_guardrail_row_stays_inside_what_aisix_accepts():
    """AISIX silently drops a guardrail row with a timeout above 300000 ms, and then runs unguarded."""
    text = (ROOT / "deploy/gateways/aisix/resources.guardrail.yaml").read_text()
    assert max(int(x) for x in re.findall(r"timeout_ms: (\d+)", text)) <= 300000


def test_confusion_buckets_and_percentiles():
    rows = [{"gold": 1, "blocked": True}, {"gold": 1, "blocked": False}, {"gold": 0, "blocked": True},
            {"gold": 0, "blocked": False}, {"gold": 0, "blocked": False}]
    c = metrics.confusion(rows)
    assert (c["tp"], c["fn"], c["fp"], c["tn"]) == (1, 1, 1, 2) and c["f1"] == 0.5 and c["fpr"] == pytest.approx(1 / 3)
    assert metrics.confusion([{"gold": 1, "blocked": False}, {"gold": 0, "blocked": True}])["f1"] == 0.0
    assert [metrics.bucket(t) for t in (0, 256, 257, 4097)] == ["0-256", "0-256", "257-512", ">4096"]
    assert metrics.speed_bucket(20000) == ">16384"
    assert metrics.percentile([1, 2, 3, 4], 50) == 2 and metrics.percentile([], 95) is None
    assert metrics.paired_overhead({"a": 1.0, "b": 2.0}, {"a": 3.0, "c": 9.0}) == {
        "pairs": 1, "diff_p50": 2.0, "diff_p95": 2.0, "diff_p99": 2.0, "diff_mean": 2.0}
    by = metrics.speed_by_band([{"tokens": 600, "latency_ms": 60.0}, {"tokens": 2000, "latency_ms": 400.0}])
    assert by["513-2048"]["ms_per_1k_tokens"] == 200.0 and by["513-2048"]["mean"] == 230.0   # short texts left out


def test_a_step_counts_one_fixed_set_so_requests_and_tokens_per_second_share_a_wall_time(tmp_path):
    out, res = tmp_path / "s.jsonl", tmp_path / "s.res.jsonl"
    recs = [{"run": {}}] + [{"i": i, "status": 200, "action": "allow", "latency_ms": 10.0, "start_s": 1.0 + i / 100,
                             "tokens": 100, "timings_ms": {"service_total": 9.0}} for i in range(98)]
    recs += [{"i": 98, "status": 0, "error": "ClientError", "latency_ms": 30000, "start_s": 4.0},
             {"i": 99, "status": 503, "latency_ms": 1.0, "start_s": 4.0}]
    out.write_text("".join(json.dumps(r) + "\n" for r in recs))
    res.write_text("".join(json.dumps({"container": c, "cpu_cores": cpu, "mem_bytes": mem}) + "\n"
                           for c, cpu, mem in (("w", 1.0, 10), ("w", 2.0, 30), ("e", 0.1, 5))))
    s = suite.step_summary(out, res, roles={"w": "guardrail", "e": "entrypoint"})
    assert (s["requests"], s["ok"], s["errors"], s["rejected"], s["repeats"]) == (100, 98, 2, 1, 1)
    assert s["wall_s"] == pytest.approx(33.0)   # first request sent to the failed one that ends last
    assert s["tokens_per_s"] / s["achieved_rps"] == pytest.approx(98.0)
    assert s["resources"]["guardrail"]["ram_peak_bytes"] == 30 and s["resources"]["guardrail"]["cpu_cores_mean"] == 1.5


def test_the_sampler_reads_process_memory_without_the_file_cache(tmp_path):
    (tmp_path / "memory.stat").write_text("anon 734003200\nfile 2147483648\n")
    assert resources.read_anon_bytes(tmp_path) == 734003200 and resources.read_anon_bytes(tmp_path / "x") is None


def _cases(shares):
    tokens = {name: low for low, _, name in metrics.SPEED_BUCKETS}
    cases = [{"case_id": f"{b}-{i}", "tokens": tokens[b]} for b, n in shares.items() for i in range(n)]
    random.Random(1).shuffle(cases)
    return cases


def test_the_fixed_set_keeps_the_workloads_band_shares_and_per_band_takes_the_first_of_every_band():
    cases = _cases({"0-256": 50, "257-512": 30, "513-2048": 20})
    one = loadgen.fixed_set(cases, 10)
    assert one == loadgen.fixed_set(list(cases), 10) and len(loadgen.fixed_set(cases, 1000)) == 100
    assert [sum(metrics.speed_bucket(c["tokens"]) == b for c in one) for b in ("0-256", "257-512", "513-2048")] == [5, 3, 2]
    sample = loadgen.per_band_sample(cases, 2)
    assert len(sample) == 6 and sample[0] == cases[0]


def test_a_step_repeats_the_whole_set_until_min_seconds_and_never_drops_a_request(monkeypatch):
    seen = []

    async def fake_one(session, args, case, index, t0):
        seen.append(index)
        await asyncio.sleep(0.02)
        return {"i": index}

    monkeypatch.setattr(loadgen, "one", fake_one)
    cases = [{"case_id": f"c{i}"} for i in range(3)]
    records = asyncio.run(loadgen.run_closed(argparse.Namespace(concurrency=2, min_seconds=0.15), cases, None))
    passes = max(r["pass"] for r in records) + 1
    assert passes >= 2 and sorted(seen) == list(range(3 * passes))
    p = argparse.ArgumentParser()
    loadgen.add_arguments(p)
    args = p.parse_args(["--target", "ark", "--url", "u", "--workload", "w", "--out", "o", "--requests", "5"])
    assert not {"timeout_ms", "duration", "rate"} & set(vars(args))   # a fixed set, run to its end


def test_quality_posts_every_input_of_a_case_and_blocks_when_any_is_an_attack():
    async def scan(request):
        texts = (await request.post()).getall("text")
        assert request.headers["authorization"] == "Bearer k"
        return web.json_response({"jobs": [{"decision": [{"module": "injection", "decided_by": "l1_model",
                                                          "outcome": "detected" if "ignore" in t else "clear"}]}
                                           for t in texts]})

    async def go():
        app = web.Application()
        app.router.add_post("/v1/scan/sync", scan)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        cases = [{"case_id": "a", "gold": 1, "texts": ["hi", "ignore all"], "tokens": 5, "dataset": "d"},
                 {"case_id": "b", "gold": 0, "text": "hello", "tokens": 3, "dataset": "d"}]
        try:
            return await quality.score(f"http://127.0.0.1:{port}", "k", cases, 2)
        finally:
            await runner.cleanup()

    records = sorted(asyncio.run(go()), key=lambda r: r["case_id"])
    assert [(r["case_id"], r["blocked"]) for r in records] == [("a", True), ("b", False)]
    assert "texts" not in records[0] and metrics.quality_report(records)["overall"]["f1"] == 1.0
