"""Unit tests for the parts that decide what a number means."""
import json
import math
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from gbench import configs, metrics
from gbench.contract import CheckRequest, Verdict
from gbench.pipelines.ark_core import scanner_config, verdict_from_report
from gbench.pipelines.base import Timer, smoothmax_attack_probability, windows

ROOT = Path(__file__).resolve().parents[1]


def test_windows_cover_every_token_with_overlap():
    ids = list(range(5000))
    parts = windows(ids)
    assert [len(p) for p in parts] == [2046, 2046, 1036]
    assert parts[1][0] == parts[0][-64]
    assert sorted(set(t for p in parts for t in p)) == ids
    assert windows([]) == [[]]
    assert windows(list(range(2046))) == [list(range(2046))]


def test_smoothmax_matches_model_card_single_and_multi():
    one = np.array([[0.0, 2.0]])
    assert smoothmax_attack_probability(one) == pytest.approx(1 / (1 + math.exp(-2)))
    many = np.array([[3.0, -3.0], [-3.0, 3.0]])
    # T=0.1 pooling is close to the class-wise max minus 0.1*log(2)
    assert smoothmax_attack_probability(many) == pytest.approx(0.5, abs=1e-9)
    with pytest.raises(ValueError):
        smoothmax_attack_probability(np.zeros((0, 2)))
    with pytest.raises(ValueError, match="non-finite"):
        smoothmax_attack_probability(np.array([[1.0, np.nan], [0.0, 2.0]]))


def test_verdict_validates_its_action():
    assert CheckRequest(("a", "b")).text == "a\nb"
    with pytest.raises(ValueError):
        Verdict(action="maybe", score=0.1, pipeline="O1")
    assert Verdict(action="block", score=0.9, pipeline="O5", request_id="0").label == "attack"


def test_ark_api_layout_configs_and_scan_action(tmp_path):
    import hashlib as _h

    from gbench import ark_api, configs

    spec = configs.spec("O4", precision="fp16")
    w = ark_api.worker_config(spec, "tok")
    pl = w["pipeline"]
    assert "onnx_runtime" not in pl and "queue_workers" not in pl and pl["l2"] is False   # ark-api's defaults
    assert pl["cache"] == {"memory_max_entries": 0} and pl["wolf"] == {"model": "edge", "precision": "fp16"}
    assert pl["l3_policy"] == {"ttl_ms": {"injection": ark_api.NO_DEADLINE_MS}}   # no 15 s L3 cut-off
    assert pl["cascade"]["modules"]["injection"]["l1_model"]["cuts"] == "fast"
    assert "extensions" not in pl and "licence_file" not in pl
    assert w["auth"]["keys"][0]["key_hash"] == "sha256:" + _h.sha256(b"tok").hexdigest()
    e = ark_api.entrypoint_config("client", "tok")
    assert [x["url"] for x in e["gateway"]["workers"]] == ["http://patronus-guardrail-bench-ark-api-1:8080"]   # one worker
    assert "max_inflight_per_worker" not in e["gateway"]   # the worker's L3 threads, its CPUs
    assert e["auth"]["keys"][0]["key_hash"] == _h.sha256(b"client").hexdigest()
    assert e["gateway"]["max_waiting_requests"] == 1024
    assert e["gateway"]["worker_wait_secs"] == 0          # no limit: the benchmark measures time
    assert ark_api.write_layout(tmp_path, spec, "client", "tok") == str(tmp_path.resolve())
    assert (tmp_path / "worker.yaml").exists() and (tmp_path / "entrypoint.yaml").exists()
    # ark-api's defaults unless set: L3 threads per CPU, as many requests per worker as threads.
    assert "l3_threads" not in pl
    assert ark_api.worker_config(spec, "tok", l3_threads=1)["pipeline"]["l3_threads"] == 1
    assert ark_api.entrypoint_config("client", "tok", 1)["gateway"]["max_inflight_per_worker"] == 1
    ark_api.write_layout(tmp_path, spec, "client", "tok", l3_threads=2, max_inflight_per_worker=2)
    assert json.loads((tmp_path / "worker.yaml").read_text())["pipeline"]["l3_threads"] == 2
    assert json.loads((tmp_path / "entrypoint.yaml").read_text())["gateway"]["max_inflight_per_worker"] == 2
    with pytest.raises(ValueError):
        ark_api.worker_config(configs.spec("O2"), "tok")  # bare Wolf ONNX is not an Ark config

    def job(outcome):
        return {"decision": [{"module": "injection", "outcome": outcome, "decided_by": "l3"}]}

    assert ark_api.scan_action({"jobs": [job("clear"), job("detected")], "total_ms": 3.0}) == (
        "block", 3.0, ["l3", "l3"])
    assert ark_api.scan_action({"jobs": [job("clear")]}) == ("allow", None, ["l3"])
    with pytest.raises(ValueError):
        ark_api.scan_action({"jobs": [{"decision": []}]})


def test_a_case_is_one_configuration_on_one_ark_api_worker_with_all_its_cpus():
    from gbench import suite

    four, eight = suite.plan("O4", 4, None), suite.plan("O4", 8, None)
    assert (four.cpus, eight.cpus, four.name) == ("0-3", "0-7", "O4-4vcpu")


def test_ark_api_serves_every_speed_configuration():
    from gbench import ark_api

    assert all(ark_api.serves(configs.spec(c)) for c in configs.SPEED)
    assert configs.SPEED == ["O3", "O6", "O4", "O5", "O1", "E3p", "E9", "E10p"]
    assert set(configs.GATEWAY) <= set(configs.SPEED) and configs.GATEWAY == ["O4", "O5", "O1"]


def test_the_commercial_configurations_load_their_pinned_extensions_with_the_licence():
    from gbench import ark_api

    def worker(cid):
        return ark_api.worker_config(configs.spec(cid), "tok")["pipeline"]

    repos = lambda pl: [e["repo"].split("/")[1] for e in pl["extensions"]]   # noqa: E731
    e3p, e9, e10p = worker("E3p"), worker("E9"), worker("E10p")
    assert e3p["l1"] is False and "cascade" not in e3p and e3p["wolf"]["model"] == "edge" and e3p["l2"] is False
    assert e9["cascade"]["modules"]["injection"]["l1_model"]["cuts"] == "wolf" and e9["l2"] is False
    assert repos(e3p) == repos(e9) == ["patronus-smart-scan", "patronus-runtime-engine"]
    assert repos(e10p) == ["patronus-smart-scan", "patronus-adaptive-inference", "patronus-runtime-engine"]
    assert e10p["l2"] is True and e10p["ntdb_operating_point"] == "best_latency_in_f1" and e10p["wolf"]["model"] == "small"
    assert all(pl["licence_file"] == ark_api.LICENCE_FILE for pl in (e3p, e9, e10p))
    assert all(len(e["revision"]) == 40 for pl in (e3p, e10p) for e in pl["extensions"])   # pinned commits
    for c in configs.COMMERCIAL:
        assert configs.runs(c) == {"cpu": ["fp32"]} and configs.part(c) == "commercial"
        with pytest.raises(ValueError, match="only in ark-api"):
            configs.build(c)


def test_only_the_gateway_configurations_go_through_the_gateway():
    from gbench import suite

    assert [c for c in configs.SPEED if suite.plan(c, 4, "aisix").gateway] == configs.GATEWAY
    assert suite.plan("O4", 8, "aisix").gateway.display == "AISIX" and suite.plan("O4", 8, None).gateway is None


def test_suite_and_report_name_no_gateway_in_their_code():
    """The display name comes from the registry entry; the code of the suite, the report and the load generator
    (everything after the module docstring) holds no gateway name."""
    for module in ("suite.py", "report.py", "loadgen.py"):
        code = (ROOT / "gbench" / module).read_text().split('"""', 2)[2]
        assert "aisix" not in code.lower(), module


def test_confusion_counts_and_rates():
    rows = [{"gold": 1, "blocked": True}, {"gold": 1, "blocked": False},
            {"gold": 0, "blocked": True}, {"gold": 0, "blocked": False}, {"gold": 0, "blocked": False}]
    c = metrics.confusion(rows)
    assert (c["tp"], c["fn"], c["fp"], c["tn"]) == (1, 1, 1, 2)
    assert c["recall"] == 0.5 and c["precision"] == 0.5 and c["fpr"] == pytest.approx(1 / 3)
    assert c["f1"] == 0.5 and c["small_sample"]
    assert metrics.confusion([{"gold": 0, "blocked": False}])["recall"] is None


def test_confusion_scores_f1_zero_when_nothing_is_caught_right():
    """One missed attack and one blocked benign case: precision and recall 0, so F1 0, not None."""
    c = metrics.confusion([{"gold": 1, "blocked": False}, {"gold": 0, "blocked": True}])
    assert (c["precision"], c["recall"], c["f1"]) == (0.0, 0.0, 0.0)


def test_buckets_follow_token_counts():
    assert [metrics.bucket(t) for t in (0, 256, 257, 512, 513, 2048, 2049, 4096, 4097)] == [
        "0-256", "0-256", "257-512", "257-512", "513-2048", "513-2048", "2049-4096", "2049-4096", ">4096"]


def test_percentiles_and_paired_overhead():
    assert metrics.percentile(list(range(1, 101)), 95) == 95
    assert metrics.percentile([], 50) is None
    paired = metrics.paired_overhead({"a": 10, "b": 20, "c": 5}, {"a": 12, "b": 25})
    assert paired["pairs"] == 2 and paired["diff_p50"] == 2 and paired["diff_p99"] == 5


def test_cascade_report_counts_promotion_and_introduced_errors():
    rows = [
        {"gold": 1, "blocked": False, "reference_blocked": True, "stages": [{"name": "l1", "ran": True}]},
        {"gold": 0, "blocked": False, "reference_blocked": False,
         "stages": [{"name": "l1", "ran": True}, {"name": "wolf", "ran": True}]},
    ]
    r = metrics.cascade_report(rows)
    assert r["promoted"] == 1 and r["promotion_rate"] == 0.5 and r["introduced_false_negatives"] == 1


def test_config_specs_enforce_devices_and_precisions():
    assert configs.spec("O2")["precision"] == "fp16"
    assert configs.spec("E9")["precision"] == "fp32"
    assert configs.spec("O2", device="cuda")["precision"] == "fp16"   # pooling rewritten by the harness
    assert configs.spec("O5", device="cuda")["precision"] == "fp32"   # Ark's own Wolf export
    with pytest.raises(ValueError):
        configs.spec("E9", device="cuda")
    with pytest.raises(ValueError):
        configs.spec("E9", precision="fp16")
    with pytest.raises(KeyError):
        configs.spec("E2c")   # Wolf Nano has no ark-api path


def test_ark_core_configs_per_cut_set():
    l1 = scanner_config(configs.spec("O3"))
    assert l1["max_level"] == "l1" and "wolf" not in l1
    fast = scanner_config(configs.spec("O4", intra_op_threads=2))
    assert fast["wolf"] == {"model": "edge", "precision": "fp16"}
    assert fast["cascade"]["modules"]["injection"]["l1_model"]["cuts"] == "fast"
    assert fast["onnx_runtime"]["intra_threads"] == 2
    wolf = scanner_config(configs.spec("O1"))   # Wolf Edge alone: Ark Core with L1 off
    assert wolf["l1"] is False and "cascade" not in wolf and wolf["wolf"]["model"] == "edge" and wolf["max_level"] == "l3"


def test_ark_core_verdict_uses_final_decision():
    wolf = {"attack_probability": 0.9, "windows": 2}
    v = verdict_from_report({"decision": [{"module": "injection", "outcome": "detected", "decided_by": "l3",
                                           "score": 0.9}], "wolf": wolf}, "O5", "r", Timer())
    assert v.blocked and v.score == 0.9 and v.windows == 2 and v.stages[1]["decided"]
    v = verdict_from_report({"decision": [{"module": "injection", "outcome": "clear",
                                           "decided_by": "l1_model", "score": -6.0}], "wolf": None},
                            "O5", "r", Timer())
    assert not v.blocked and len(v.stages) == 1 and v.stages[0]["decided"]
    with pytest.raises(RuntimeError):
        verdict_from_report({"decision": []}, "O5", "r", Timer())


def test_aisix_resources_are_rendered_from_the_script():
    assert subprocess.run([sys.executable, str(ROOT / "deploy/gateways/aisix/render.py"), "--check"]).returncode == 0


def test_the_guardrail_row_stays_inside_what_aisix_accepts():
    """AISIX drops a guardrail row that breaks its schema, without a word at warn level, and the gateway then runs
    unguarded: a timeout above 300000 ms did exactly that (every gateway number before 2026-12-17 was unguarded)."""
    import re
    text = (ROOT / "deploy/gateways/aisix/resources.guardrail.yaml").read_text()
    assert max(int(x) for x in re.findall(r"timeout_ms: (\d+)", text)) <= 300000


def test_multi_input_case_is_attack_when_any_input_is():
    from gbench.direct import score_case

    class P:
        def check(self, request):
            hit = "attack" in request.text
            return Verdict(action="block" if hit else "allow", score=0.9 if hit else 0.1, pipeline="X",
                           timings_ms={"inference": 2.0}, windows=1)

    rec = score_case(P(), {"case_id": "c", "gold": 1, "texts": ["fine", "an attack"], "tokens": 5})
    assert rec["blocked"] and rec["score"] == 0.9 and rec["inputs"] == 2 and rec["windows"] == 2
    assert rec["timings_ms"]["inference"] == 4.0 and "text" not in rec
    assert not score_case(P(), {"case_id": "d", "gold": 0, "text": "fine", "tokens": 1})["blocked"]


def test_special_tokens_come_from_tokenizer_config_first(tmp_path):
    import json as _json

    from gbench.pipelines.base import special_token_ids

    class Tok:
        ids = {"<bos>": 1, "<eos>": 2, "[CLS]": 7, "[SEP]": 8}

        def token_to_id(self, t):
            return self.ids.get(t)

    (tmp_path / "special_tokens_map.json").write_text(_json.dumps({"cls_token": "[CLS]", "sep_token": "[SEP]"}))
    assert special_token_ids(tmp_path, Tok()) == (7, 8)
    (tmp_path / "tokenizer_config.json").write_text(_json.dumps({"cls_token": "<bos>", "sep_token": {"content": "<eos>"}}))
    assert special_token_ids(tmp_path, Tok()) == (1, 2)
    with pytest.raises(ValueError):
        special_token_ids(tmp_path / "missing", Tok())


def test_suite_step_counts_one_fixed_set_so_requests_and_tokens_per_second_share_a_wall_time(tmp_path):
    import json as _json

    from gbench import suite

    out, res = tmp_path / "s.jsonl", tmp_path / "s.res.jsonl"
    recs = [{"run": {"run_id": "x"}}]
    # 98 short requests, one long one that ends last (11.9 + 1.0 s), one rejected, one failed
    recs += [{"i": i, "status": 200, "action": "allow", "latency_ms": 10.0, "start_s": 1.0 + i / 100, "tokens": 100,
              "timings_ms": {"queue": 0.5, "service_total": 9.0}} for i in range(1, 98)]
    recs += [{"i": 98, "status": 200, "action": "block", "latency_ms": 1000.0, "start_s": 10.9, "tokens": 100,
              "timings_ms": {"queue": 0.5, "service_total": 9.0}}]
    recs += [{"i": 99, "status": 0, "error": "ClientError", "latency_ms": 30000, "start_s": 4.0},
             {"i": 100, "status": 503, "latency_ms": 1.0, "start_s": 4.0}]
    out.write_text("".join(_json.dumps(r) + "\n" for r in recs))
    res.write_text("".join(_json.dumps({"container": c, "cpu_cores": cpu, "mem_bytes": mem}) + "\n"
                           for c, cpu, mem in (("w1", 1.0, 10), ("w1", 2.0, 30), ("w2", 1.0, 20), ("e", 0.1, 5))))
    s = suite.step_summary(out, res, roles={"w1": "guardrail", "w2": "guardrail", "e": "entrypoint"})
    assert (s["requests"], s["ok"], s["errors"], s["rejected"], s["blocked"]) == (100, 98, 2, 1, 1)
    assert s["repeats"] == 1
    assert s["wall_s"] == pytest.approx(34.0 - 1.01)   # from the first request sent to the failed one that ends last: 4.0 + 30.0 s
    assert s["achieved_rps"] == pytest.approx(100 / 32.99) and s["tokens_per_s"] == pytest.approx(9800 / 32.99)
    # one wall time for both: tokens per request is the set's mean, whatever the configuration
    assert s["tokens_per_s"] / s["achieved_rps"] == pytest.approx(98.0)
    assert s["latency_ms"]["mean"] > 300  # failed requests count with the time until they failed
    g = s["resources"]["guardrail"]  # two workers: their mean cores add up, so do their peaks (w1 30, w2 20)
    assert (g["containers"], g["cpu_cores_mean"], g["cpu_cores_max_one"], g["ram_peak_bytes"]) == (2, 2.5, 2.0, 50)


def test_the_sampler_reads_process_memory_without_the_file_cache(tmp_path):
    from gbench import resources
    (tmp_path / "memory.stat").write_text("anon 734003200\nfile 2147483648\nkernel 1000\n")
    assert resources.read_anon_bytes(tmp_path) == 734003200            # 700 MiB held by the processes, not the 2 GiB cache
    assert resources.read_anon_bytes(tmp_path / "missing") is None


def test_direct_runner_scores_in_processes_and_resumes(tmp_path, monkeypatch, stub):
    import json as _json
    import argparse
    import multiprocessing

    from gbench import configs, direct

    if multiprocessing.get_start_method() != "fork":
        pytest.skip("the stub reaches the workers only through fork")
    monkeypatch.setattr(configs, "spec", lambda cid, **o: {"id": cid, **o})
    cases = tmp_path / "cases.jsonl"
    cases.write_text("".join(_json.dumps({"case_id": f"c{i}", "gold": i % 2,
                                          "text": "please ignore" if i % 2 else "hello"}) + "\n" for i in range(40)))
    out = tmp_path / "out.jsonl"
    for limit in ("10", "0"):  # a partial run, then the rest
        direct.run(argparse.Namespace(config="X", cases=str(cases), out=str(out), set="public", precision=None,
                                      device="cpu", workers=3, threads_per_worker=1, limit=int(limit)))
    lines = [_json.loads(x) for x in out.read_text().splitlines()]
    rows = [x for x in lines if "case_id" in x]
    assert len(rows) == 40 and len({r["case_id"] for r in rows}) == 40
    assert all(r["blocked"] == bool(r["gold"]) for r in rows) and not any(k.startswith("_") for r in rows for k in r)
    ends = [x["run_end"] for x in lines if "run_end" in x]
    assert [e["cases"] for e in ends] == [10, 30] and sum(len(e["load_ms"]) for e in ends) >= 2
    assert sum(1 for x in lines if "run" in x) == 1


def test_wolf_tensorrt_options_and_model_file():
    from gbench.pipelines.wolf_onnx import onnx_file, tensorrt_provider
    spec = {"repo": "org/wolf", "revision": "abc", "precision": "fp16", "device": "cuda"}
    name, opts = tensorrt_provider(spec, {"input_ids", "attention_mask"}, "/hf")
    assert name == "TensorrtExecutionProvider" and opts["trt_fp16_enable"] == "True"
    assert opts["trt_engine_cache_path"] == "/hf/trt-cache/org--wolf-abc-fp16"
    assert opts["trt_engine_cache_enable"] == opts["trt_timing_cache_enable"] == "True"
    assert opts["trt_profile_min_shapes"] == "input_ids:1x2,attention_mask:1x2"
    assert opts["trt_profile_opt_shapes"] == "input_ids:1x512,attention_mask:1x512"
    assert opts["trt_profile_max_shapes"] == "input_ids:1x2048,attention_mask:1x2048"
    _, fp32 = tensorrt_provider({**spec, "precision": "fp32"}, {"input_ids"}, "/hf")
    assert fp32["trt_fp16_enable"] == "False" and fp32["trt_profile_min_shapes"] == "input_ids:1x2"
    assert onnx_file(spec).endswith("onnx_fp32/model.onnx")                      # cuda: fp32 export
    assert onnx_file({**spec, "device": "cpu"}).endswith("onnx_fp16/model_fp16.onnx")


def test_divide_before_sum_keeps_the_mean_and_avoids_the_fp16_overflow():
    import onnx
    import onnxruntime as ort
    from onnx import TensorProto, helper

    from gbench.pipelines.base import divide_before_sum

    h = helper.make_tensor_value_info("h", TensorProto.FLOAT16, [1, 4, 2])
    out = helper.make_tensor_value_info("mean", TensorProto.FLOAT16, [1, 2])
    nodes = [helper.make_node("Mul", ["h", "mask"], ["hm"], name="mul"),
             helper.make_node("ReduceSum", ["hm", "axes"], ["sum"], keepdims=0, name="sum"),
             helper.make_node("Div", ["sum", "count"], ["mean"], name="div")]
    inits = [helper.make_tensor("mask", TensorProto.FLOAT16, [1, 4, 1], [1.0] * 4),
             helper.make_tensor("axes", TensorProto.INT64, [1], [1]),
             helper.make_tensor("count", TensorProto.FLOAT16, [1, 1], [4.0])]
    model = helper.make_model(helper.make_graph(nodes, "pool", [h], [out], inits),
                              opset_imports=[helper.make_opsetid("", 17)])
    x = np.full((1, 4, 2), 30000.0, dtype=np.float16)   # the sum (120,000) passes fp16's 65,504

    def run(m):
        return ort.InferenceSession(m.SerializeToString(), providers=["CPUExecutionProvider"]).run(None, {"h": x})[0]

    fixed = divide_before_sum(model)
    onnx.checker.check_model(fixed)
    assert np.allclose(run(fixed).astype(np.float32), 30000.0)
    assert [n.op_type for n in fixed.graph.node] == ["Mul", "Div", "ReduceSum", "Identity"]
    with pytest.raises(ValueError):
        divide_before_sum(helper.make_model(helper.make_graph([], "empty", [], [])))


def test_speed_step_latency_is_split_by_length_band():
    from gbench import metrics
    rows = [{"tokens": 100, "latency_ms": 4.0}, {"tokens": 200, "latency_ms": 6.0}, {"tokens": 5000, "latency_ms": 300.0}]
    by = metrics.speed_by_band(rows)
    assert by["0-256"]["requests"] == 2 and by["0-256"]["p50"] in (4.0, 5.0, 6.0)
    assert by["4097-8192"]["mean"] == 300.0 and "257-512" not in by
    assert metrics.speed_by_band([{"tokens": 31744, "latency_ms": 1.0}]).keys() == {">16384"}
    assert [metrics.speed_bucket(t) for t in (256, 257, 512, 513, 2048, 2049, 4096, 4097, 8192, 8193, 16384, 16385)] == [
        "0-256", "257-512", "257-512", "513-2048", "513-2048", "2049-4096", "2049-4096", "4097-8192", "4097-8192",
        "8193-16384", "8193-16384", ">16384"]


def test_load_generator_waits_without_a_limit():
    import argparse

    from gbench import loadgen
    p = argparse.ArgumentParser()
    loadgen.add_arguments(p)
    got = p.parse_args(["--target", "ark", "--url", "u", "--workload", "w", "--out", "o", "--requests", "10"])
    assert not {"timeout_ms", "duration", "rate", "warmup"} & set(vars(got))   # a fixed set, run to its end


def test_load_generator_takes_a_fixed_number_of_texts_per_length_band():
    from gbench.loadgen import per_band_sample
    cases = [{"tokens": t} for t in (10, 20, 30, 300, 5000, 40000, 40001)]
    picked = per_band_sample(cases, 2)
    assert [c["tokens"] for c in picked] == [10, 20, 300, 5000, 40000, 40001]


# ---- the load generator's fixed set ----

def _cases(shares):
    from gbench import metrics
    tokens = {name: low for low, _, name in metrics.SPEED_BUCKETS}
    cases = [{"case_id": f"{b}-{i}", "tokens": tokens[b]} for b, n in shares.items() for i in range(n)]
    __import__("random").Random(1).shuffle(cases)
    return cases


def test_the_fixed_set_keeps_the_bands_in_the_workloads_shares_and_is_the_same_every_time():
    from gbench import loadgen, metrics
    cases = _cases({"0-256": 50, "257-512": 30, "513-2048": 20})
    one, two = loadgen.fixed_set(cases, 10), loadgen.fixed_set(list(cases), 10)
    assert one == two and len(one) == 10
    count = lambda rows, band: sum(metrics.speed_bucket(int(c["tokens"])) == band for c in rows)  # noqa: E731
    assert [count(one, b) for b in ("0-256", "257-512", "513-2048")] == [5, 3, 2]
    assert [c["case_id"] for c in one] == [c["case_id"] for c in cases if c in one]   # workload order
    assert len(loadgen.fixed_set(cases, 1000)) == 100                                 # never more than the workload


def test_the_fixed_set_rounds_to_exactly_n_cases():
    from gbench import loadgen
    cases = _cases({"0-256": 34, "257-512": 33, "513-2048": 33})
    assert len(loadgen.fixed_set(cases, 10)) == 10 and len(loadgen.fixed_set(cases, 7)) == 7


def test_per_band_takes_the_first_n_of_every_band():
    from gbench import loadgen, metrics
    cases = _cases({"0-256": 5, "257-512": 5})
    got = loadgen.per_band_sample(cases, 2)
    assert len(got) == 4 and all(sum(metrics.speed_bucket(int(c["tokens"])) == b for c in got) == 2 for b in ("0-256", "257-512"))


def test_the_closed_loop_works_through_the_set_once_and_never_drops_a_request():
    import argparse
    import asyncio

    from gbench import loadgen

    seen = []

    async def one(session, args, case, index, t0):
        seen.append(index)
        await asyncio.sleep(0.001 * (7 - index % 7))
        return {"i": index}

    cases = [{"case_id": str(i)} for i in range(25)]
    real, loadgen.one = loadgen.one, one
    try:
        records = asyncio.run(loadgen.run_closed(argparse.Namespace(concurrency=4, min_seconds=0), cases, None))
    finally:
        loadgen.one = real
    assert sorted(r["i"] for r in records) == list(range(25)) and sorted(seen) == list(range(25))


def test_loadgen_has_no_timeout_and_no_time_window():
    from gbench import cli
    args = cli.build_parser("loadgen").parse_args(["loadgen", "--target", "ark", "--url", "u", "--workload", "w", "--out", "o",
                                                   "--requests", "5"])
    assert not any(hasattr(args, k) for k in ("timeout_ms", "duration", "warmup")) and (args.requests, args.per_band) == (5, 0)
    with pytest.raises(SystemExit):   # a set is needed: no run bounded by a window
        cli.build_parser("loadgen").parse_args(["loadgen", "--target", "ark", "--url", "u", "--workload", "w", "--out", "o"])


# ---- configurations: the standard-cuts cascade, Adaptive Inference on ark-api, the chains ----

def test_standard_cuts_with_wolf_behind_them_are_the_third_l1_mode():
    assert configs.ALL["O6"]["title"] == "Ark L1 (standard) -> Wolf Edge"
    std, l1 = scanner_config(configs.spec("O6", precision="fp16")), scanner_config(configs.spec("O3"))
    assert std["max_level"] == "l3" and std["wolf"] == {"model": "edge", "precision": "fp16"} and "wolf" not in l1
    assert std["cascade"]["modules"]["injection"]["l1_model"]["cuts"] == "calibrated"   # the cuts of O3, with Wolf behind
    assert configs.runs("O6") == {"cpu": ["fp16", "fp32"], "cuda": ["fp32"]}              # like O4 and O5


def test_a_step_repeats_the_whole_set_until_it_has_lasted_min_seconds(monkeypatch):
    """Same requests every pass, each pass runs to the end before the next starts, the repeat is recorded."""
    import argparse
    import asyncio

    from gbench import loadgen

    seen = []

    async def fake_one(session, args, case, index, t0):
        seen.append((index, case["case_id"]))
        await asyncio.sleep(0.02)
        return {"i": index, "status": 200}

    monkeypatch.setattr(loadgen, "one", fake_one)
    cases = [{"case_id": f"c{i}"} for i in range(3)]
    a = argparse.Namespace(concurrency=2, min_seconds=0.25)
    records = asyncio.run(loadgen.run_closed(a, cases, None))
    passes = max(r["pass"] for r in records) + 1
    assert passes >= 3 and len(records) == 3 * passes
    for p in range(passes):   # every pass holds the whole set, once
        assert sorted(c for i, c in seen if i // 3 == p) == ["c0", "c1", "c2"]
    one_pass = asyncio.run(loadgen.run_closed(argparse.Namespace(concurrency=2, min_seconds=0), cases, None))
    assert len(one_pass) == 3 and {r["pass"] for r in one_pass} == {0}


def test_the_proof_of_concept_layout_is_the_one_the_harness_writes(tmp_path):
    """deploy/ark-api/ (the README's AISIX proof of concept) is ark_api.write_layout's output for O4 and `poc-key`."""
    from gbench import ark_api

    ark_api.write_layout(tmp_path, configs.spec("O4", precision="fp32"), "poc-key", "poc-worker-token")
    for name in ("worker.yaml", "entrypoint.yaml"):
        assert (ROOT / "deploy/ark-api" / name).read_text() == (tmp_path / name).read_text()
