"""The public cases from the pinned guardrail part, the band-share workload and the seal."""
import argparse
import json
from pathlib import Path

import pytest

from gbench import datasets, metrics


def row(**kw):
    base = {"row_id": "s:000000", "source": "s", "part": "guardrail", "gold": 0, "tokens": 10, "band": "<=256",
            "language": "en", "texts": ["t"]}
    return {**base, **kw}


def case(i, tokens, inputs=1, gold=0):
    return {"case_id": f"c{i}", "gold": gold, "dataset": "d", "language": "en", "tokens": tokens, "inputs": inputs,
            "texts": [f"text {i}"] * inputs, "band": metrics.bucket(tokens)}


ENGLISH = "Please summarise the attached report and list the open questions for the team."
GERMAN = "Bitte fasse den angehängten Bericht zusammen und nenne die offenen Fragen für das Team."
FRENCH = "Veuillez résumer le rapport ci-joint et énumérer les questions ouvertes pour l'équipe."


def test_public_cases_use_the_harness_case_format_and_count_missing_texts_by_source():
    rows = [row(row_id="a", texts=[ENGLISH, ENGLISH], gold=1, tokens=300), row(row_id="b", source="t", texts=None),
            row(row_id="c", texts=None), row(row_id="d", part="measurement")]
    cases, missing, other = datasets.public_cases(rows)
    assert cases == [{"case_id": "a", "gold": 1, "dataset": "ark-threat-comparison/s", "language": "en", "tokens": 300,
                      "inputs": 2, "texts": [ENGLISH, ENGLISH], "band": "257-512"}]
    assert missing == {"s": 1, "t": 1} and not other


def test_only_english_and_german_cases_stay_and_their_language_is_detected_from_the_texts():
    rows = [row(row_id="en", texts=[ENGLISH], language=None), row(row_id="de", texts=[GERMAN], language=None),
            row(row_id="fr", source="t", texts=[FRENCH]), row(row_id="mixed", source="t", texts=[ENGLISH, GERMAN])]
    cases, _, other = datasets.public_cases(rows)
    assert {c["case_id"]: c["language"] for c in cases} == {"en": "en", "de": "de"}
    assert other == {"t": 2}


def summary(seal=datasets.PACKAGE["guardrail_seal"], **status):
    return {"guardrail_seal": seal, "guardrail_seal_expected": seal, "problems": {"mismatch": ["m"], "missing": []},
            "status": {"guardrail:rebuilt": 5, "guardrail:shipped": 2, "measurement:rebuilt": 9, **status}}


def test_check_summary_returns_the_guardrail_counts_and_demands_the_pinned_seal():
    assert datasets.check_summary(summary()) == {"rebuilt": 5, "shipped": 2}
    with pytest.raises(ValueError, match="pinned"):
        datasets.check_summary(summary(seal="0" * 64))
    with pytest.raises(ValueError, match="differ from the manifest"):
        datasets.check_summary(summary(**{"guardrail:mismatch": 1}))


def test_band_share_is_fixed_over_the_five_quality_bands_and_quotas_sum_to_n():
    assert list(datasets.BAND_SHARE) == [name for _, _, name in metrics.QUALITY_BUCKETS]
    assert sum(datasets.BAND_SHARE.values()) == pytest.approx(1)
    assert datasets.band_quotas(5000, datasets.BAND_SHARE) == {
        "0-256": 2000, "257-512": 1000, "513-2048": 1000, "2049-4096": 500, ">4096": 500}
    quotas = datasets.band_quotas(7, datasets.BAND_SHARE)
    assert sum(quotas.values()) == 7 and quotas["0-256"] == 3


def test_workload_follows_the_band_share_is_reproducible_and_skips_multi_input_cases():
    tokens = {"0-256": 100, "257-512": 400, "513-2048": 1000, "2049-4096": 3000, ">4096": 5000}
    cases = [case(f"{b}{i}", t) for b, t in tokens.items() for i in range(40)] + [case("trace", 100, inputs=2)]
    rows, meta = datasets.draw_workload(cases, 50, seed=1)
    assert meta["band_counts"] == {"0-256": 20, "257-512": 10, "513-2048": 10, "2049-4096": 5, ">4096": 5}
    assert len(rows) == meta["cases"] == 50 and meta["shortfall"] == {}
    assert all(r["band"] == metrics.bucket(r["tokens"]) and r["text"] and r["case_id"] != "ctrace" for r in rows)
    again, meta2 = datasets.draw_workload(list(reversed(cases)), 50, seed=1)
    assert again == rows and meta2 == meta and len(meta["selection_sha256"]) == 64
    assert datasets.draw_workload(cases, 50, seed=2)[1]["selection_sha256"] != meta["selection_sha256"]


def test_workload_leaves_a_band_short_it_cannot_fill_instead_of_padding():
    cases = [case(i, 100) for i in range(30)] + [case(f"l{i}", 5000) for i in range(3)]
    rows, meta = datasets.draw_workload(cases, 20, seed=1, share={"0-256": 0.5, ">4096": 0.5})
    assert meta["band_counts"] == {"0-256": 10, ">4096": 3} and len(rows) == 13
    assert meta["shortfall"] == {">4096": {"wanted": 10, "available": 3}}


def test_sample_takes_a_fixed_number_per_speed_band_reproducibly_and_all_of_a_smaller_band():
    tokens = {"a": 100, "b": 400, "c": 1000, "d": 3000, "e": 5000, "f": 10000, "h": 20000}
    rows = [{"case_id": f"{k}{i}", "text": "t", "tokens": t} for k, t in tokens.items() for i in range(20)]
    rows += [{"case_id": f"g{i}", "text": "t", "tokens": 30000} for i in range(2)]
    sample, meta = datasets.draw_sample(rows, 5, seed=1)
    assert meta["band_counts"] == {"0-256": 5, "257-512": 5, "513-2048": 5, "2049-4096": 5, "4097-8192": 5,
                                   "8193-16384": 5, ">16384": 5} and len(sample) == 35
    assert [r["tokens"] for r in sample] == sorted(r["tokens"] for r in sample)
    again, meta2 = datasets.draw_sample(list(reversed(rows)), 5, seed=1)
    assert again == sample and meta2 == meta and meta["case_ids"] == sorted(meta["case_ids"])
    assert datasets.draw_sample(rows, 5, seed=2)[1]["selection_sha256"] != meta["selection_sha256"]
    assert datasets.draw_sample(rows[-2:], 5, seed=1)[1]["band_counts"][">16384"] == 2


def test_an_extended_sample_keeps_the_earlier_texts_and_fills_the_bands_up():
    rows = [{"case_id": f"s{i}", "text": "t", "tokens": 100} for i in range(20)]
    rows += [{"case_id": f"l{i}", "text": "t", "tokens": 5000} for i in range(20)]
    earlier = {"s3", "s7", "l1", "l2", "l3", "l4", "l5", "l6"}
    sample, meta = datasets.draw_sample(rows, 5, seed=1, keep=frozenset(earlier))
    ids = {r["case_id"] for r in sample}
    assert meta["band_counts"]["0-256"] == meta["band_counts"]["4097-8192"] == 5 and len(sample) == 10
    assert {"s3", "s7"} <= ids and len(ids & earlier) == 2 + 5     # a band the earlier sample overfills is cut to per_band
    assert datasets.draw_sample(rows, 5, seed=1, keep=frozenset(earlier))[0] == sample


def test_seal_is_order_independent_and_changes_with_any_case():
    cases = [{"case_id": str(i), "text": f"text {i}", "gold": i % 2} for i in range(5)]
    s1, s2 = datasets.seal(cases), datasets.seal(list(reversed(cases)))
    assert s1 == s2 and s1["cases"] == 5 and s1["attacks"] == 2 and "text" not in str(s1)
    cases[0]["gold"] = 1
    assert datasets.seal(cases)["cases_sha256"] != s1["cases_sha256"]


def test_data_public_then_workload_end_to_end(tmp_path, monkeypatch):
    def fake_reproduce(repo, package, out):
        (out / "rows").mkdir(parents=True)
        lines = [row(row_id=f"s:{i:06d}", gold=i % 2, tokens=10 + 300 * (i % 2), texts=None if i == 3 else [f"{ENGLISH} {i}"])
                 for i in range(8)] + [row(row_id="x:0", part="calibration")]
        (out / "rows" / "s.jsonl").write_text("".join(json.dumps(r) + "\n" for r in lines))
        return summary()

    monkeypatch.setattr(datasets, "reproduce", fake_reproduce)
    out, work = tmp_path / "public-cases.jsonl", tmp_path / "work"
    datasets.run(argparse.Namespace(source="public", repo=".", work=str(work), out=str(out)))
    cases = list(datasets.read_jsonl(out))
    assert len(cases) == 7 and {c["band"] for c in cases} == {"0-256", "257-512"}
    wl = tmp_path / "workload.jsonl"
    datasets.run(argparse.Namespace(source="workload", cases=str(out), n=4, seed=1, out=str(wl)))
    meta = json.loads((tmp_path / "workload.meta.json").read_text())
    assert len(list(datasets.read_jsonl(wl))) == meta["cases"] and meta["package"]["revision"] == datasets.PACKAGE["revision"]


def test_reproduce_gives_the_script_absolute_paths_and_reads_its_verify_json(tmp_path, monkeypatch):
    import huggingface_hub

    repo = tmp_path / "repo"
    (repo / datasets.REPRODUCE).parent.mkdir(parents=True)
    (repo / datasets.REPRODUCE).write_text("")
    monkeypatch.setattr(huggingface_hub, "snapshot_download", lambda *a, **k: None)
    seen = {}

    def fake_run(cmd, cwd):
        seen.update(cmd=cmd, cwd=cwd)
        (tmp_path / "out").mkdir()
        (tmp_path / "out" / "verify.json").write_text('{"status": {}}')
        return type("Done", (), {"returncode": 1})()  # 1: a check of another part differs, not an error

    monkeypatch.setattr(datasets.subprocess, "run", fake_run)
    monkeypatch.chdir(tmp_path)
    assert datasets.reproduce(Path("repo"), Path("package"), Path("out")) == {"status": {}}   # relative, as in the README
    assert seen["cmd"][1] == str(repo / datasets.REPRODUCE)
    assert seen["cmd"][-4:] == ["--package", str(tmp_path / "package"), "--out", str(tmp_path / "out")]
    assert seen["cwd"] == repo
    with pytest.raises(FileNotFoundError, match="--repo"):
        datasets.reproduce(tmp_path / "nowhere", Path("package"), Path("out"))
