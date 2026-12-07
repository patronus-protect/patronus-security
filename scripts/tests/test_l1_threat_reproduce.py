from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "l1_threat" / "reproduce.py"
SPEC = importlib.util.spec_from_file_location("l1_threat_reproduce", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)

SB = MODULE.SCOREBOARD
MIX = MODULE.MIX
CORPORA = MODULE.CORPORA
INJ = "instruction_injection"
LICENCES = {name: {"licence": "MIT", "licence_url": "https://example.invalid/LICENSE", "texts": "include"}
            for name in ("spml", "carrier_insertion", "gandalf", "trigger_negatives")}
LICENCES["dolly_15k"] = {"licence": "CC-BY-SA-3.0", "licence_url": "https://example.invalid/README.md",
                         "texts": "withhold", "reason": "share-alike"}


def freeze(directory: Path, rows, schema=None, role="dev") -> None:
    by_set: dict[str, list] = {}
    for item in rows:
        by_set.setdefault(item["dataset"] if schema is None else item["set"], []).append(item)
    files, sets = {}, {}
    for set_id, members in sorted(by_set.items()):
        data = CORPORA.BENIGN_CODE._jsonl(members)
        files[f"{set_id}.jsonl"] = data
        sets[set_id] = {"file": f"{set_id}.jsonl", "sha256": hashlib.sha256(data).hexdigest(), "role": role,
                        "dataset": members[0]["dataset"]}
    manifest = CORPORA.BENIGN_CODE._manifest_bytes({"schema": schema or CORPORA.CORPORA_SCHEMA, "sets": sets})
    files["manifest.json"] = manifest
    files[CORPORA.READY] = f"{hashlib.sha256(manifest).hexdigest()}  manifest.json\n".encode("utf-8")
    CORPORA.BENIGN_CODE._write(directory, files)


def row(set_id, index, classes=(), language="en", **extra):
    return {"id": f"{set_id}:{index:07d}", "dataset": set_id, "text": f"Text {set_id} number {index}.",
            "classes": list(classes), "reported_classes": [], "benign": not classes, "language": language,
            "labels": ["upstream"], **extra}


def core_prediction(item, seed):
    """A deterministic Core prediction: the row's classes score high, the rest by a hash of the row id."""
    def value(cls):
        noise = int(hashlib.sha256(f"{seed}{item['id']}{cls}".encode()).hexdigest()[:6], 16) / 0xFFFFFF
        return 0.6 + 0.4 * noise if cls in item["classes"] else 0.5 * noise

    stages = {cls: {"l1": "detected" if value(cls) > 0.9 else "none", "l1_score": value(cls),
                    "decision": "detected" if value(cls) > 0.7 else "clear", "decided_by": "l1_model",
                    "score": 4 * value(cls) - 2, "ms": 0.1} for cls in SB.CLASSES}
    return {"id": item["id"], "scores": {cls: value(cls) for cls in SB.CLASSES}, "flagged": [], "cascade": stages}


@pytest.fixture
def frozen(tmp_path, monkeypatch):
    """A dev split, its frozen mix, Core predictions of two systems and one cached baseline (no multi-label gold)."""
    monkeypatch.setattr(SB.MULTI_LABEL, "load", lambda path=None: SB.MULTI_LABEL.Gold({}))
    dev, mix = tmp_path / "dev", tmp_path / "mixroot"
    spml = [row("spml", i, [INJ] if i % 3 == 0 else ()) for i in range(60)]
    dolly = [row("dolly_15k", i) for i in range(40)]
    freeze(dev / "train_dev", spml + dolly)
    freeze(dev / "report", [row("gandalf", i, [INJ] if i % 2 else ()) for i in range(10)], role="report")
    carriers = [{**row("carrier_insertion", i, [INJ], generator="carrier_insertion", template_family=f"f{i}"),
                 "set": "carrier_insertion", "dataset": "generators_dev_seed",
                 "source_id": (spml if i % 2 else dolly)[i]["id"]} for i in range(8)]
    freeze(dev / "generated", carriers, schema=CORPORA.GENERATED_SCHEMA)
    trigger = [row("trigger_negatives", i) for i in range(20)]
    freeze(mix / MIX.MIX_DIR, trigger)
    sets, report_sets = SB.mix_sets(dev, mix)
    sources = {entry.set_id: list(SB.BASELINES.read_rows(entry.path)) for entry in sets}
    document = MIX.parts_document(sources, {entry.set_id: entry.sha256 for entry in sets})
    MIX.freeze_parts(mix / MIX.PARTS_FILE, document)
    predictions = {}
    for name in ("rules", "l1_model"):
        out = tmp_path / "pred" / name
        SB.bind_config(out, SB.L1_CASCADE if name == "rules" else SB.l1_only(SB.L1_CASCADE))
        for entry in sets + report_sets:
            SB.prediction_path(out, entry).write_text("".join(
                json.dumps(core_prediction(r, name)) + "\n" for r in SB.BASELINES.read_rows(entry.path)))
        predictions[name] = out
    cache = tmp_path / "baselines"
    for entry in sets + report_sets:
        target = SB.BASELINES.cache_path(cache, "prompt_guard_2_22m", "v1", entry.set_id, entry.sha256)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("".join(json.dumps({"id": r["id"], "scores": {INJ: core_prediction(r, "pg")["scores"][INJ]}})
                                  + "\n" for r in SB.BASELINES.read_rows(entry.path)))
        target.with_suffix(".json").write_text(json.dumps({"corpus_sha256": entry.sha256, "classes": [INJ]}))
    return dev, mix, predictions, cache


def read(path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def scored(report):
    keep = ("systems", "detect", "breakdown", "parts", "parts_hash", "excluded", "trained", "short_sources",
            "report_sets", "missing")
    return {key: report[key] for key in keep}


def test_the_package_scores_like_the_fair_report_without_a_single_text(frozen, tmp_path):
    dev, mix, predictions, cache = frozen
    split = MODULE.build_package(dev, mix, predictions, cache, tmp_path / "pkg", LICENCES)
    manifest = read(tmp_path / "pkg" / MODULE.MANIFEST)
    assert "text" not in {key for entry in manifest for key in entry}
    expected = SB.fair_report(dev, mix, predictions, cache)
    got = MODULE.fair_from_package(tmp_path / "pkg", manifest, split)
    assert scored(got) == scored(expected)
    assert split["parts_hash"] == expected["parts_hash"] and split["rows"]["report"] == 10
    # The row key is the scoreboard's text key; the text digest is the SHA-256 of the text as it stands.
    first = next(entry for entry in manifest if entry["row_id"] == "spml:0000000")
    assert first["key"] == MIX.text_sha({"text": "Text spml number 0."})
    assert first["text_sha256"] == hashlib.sha256(b"Text spml number 0.").hexdigest()
    assert first["classes"] == [INJ] and not first["benign"] and first["part"] in MIX.PARTS


def test_texts_ship_only_where_every_source_along_the_chain_allows_it(frozen, tmp_path):
    dev, mix, predictions, cache = frozen
    MODULE.build_package(dev, mix, predictions, cache, tmp_path / "pkg", LICENCES)
    shipped = {entry["row_id"] for entry in read(tmp_path / "pkg" / MODULE.TEXTS)}
    manifest = {entry["row_id"]: entry for entry in read(tmp_path / "pkg" / MODULE.MANIFEST)}
    assert {i for i, e in manifest.items() if e["text_included"]} == shipped
    assert not {i for i in shipped if i.startswith("dolly_15k:")}
    assert {i for i in shipped if i.startswith("spml:")} == {i for i in manifest if i.startswith("spml:")}
    # A carrier ships only when the row inserted into it does.
    carriers = {i: manifest[i]["source_id"] for i in manifest if i.startswith("carrier_insertion:")}
    assert carriers and all((i in shipped) == source.startswith("spml:") for i, source in carriers.items())
    sources = json.loads((tmp_path / "pkg" / MODULE.SOURCES).read_text())
    assert sources["dolly_15k"]["texts"] == "withhold" and sources["dolly_15k"]["reason"] == "share-alike"
    assert sources["carrier_insertion"]["kind"] == "generated" and sources["gandalf"]["role"] == "report"


def test_an_unknown_source_is_withheld():
    by_id = {"spml:1": {"id": "spml:1", "dataset": "spml"}}
    assert MODULE.shippable({"id": "x:1", "source_id": "spml:1"}, "carrier_insertion", by_id, LICENCES)
    assert not MODULE.shippable({"id": "x:1"}, "unlisted_set", by_id, LICENCES)
    assert not MODULE.shippable({"id": "x:1", "source_id": "elsewhere:7"}, "carrier_insertion", by_id, LICENCES)


def test_verify_tells_rebuilt_shipped_mismatched_and_missing_rows_apart():
    def entry(row_id, text, source="s", **extra):
        return {"row_id": row_id, "source": source, "part": "measurement", "key": MIX.text_sha({"text": text}),
                "text_sha256": hashlib.sha256(text.encode()).hexdigest(), "benign": True, "classes": [],
                "reported_classes": [], "language": "en", **extra}

    manifest = [entry("s:1", "one"), entry("s:2", "two"), entry("s:3", "three"), entry("g:1", "four", "g"),
                entry("g:2", "five", "g"), entry("s:4", "six")]
    rebuilt = {"s": [{"id": "s:1", "text": "one", "benign": True, "classes": [], "reported_classes": [],
                      "language": "en"},
                     {"id": "s:2", "text": "two changed", "benign": True, "classes": [], "reported_classes": [],
                      "language": "en"},
                     {"id": "s:4", "text": "six", "benign": False, "classes": [INJ], "reported_classes": [],
                      "language": "en"}]}
    counts, checked, problems = MODULE.verify(manifest, rebuilt, {"g:1": "four", "g:2": "not five"})
    assert counts == {"g": {"measurement:mismatch": 1, "measurement:shipped": 1},
                      "s": {"measurement:missing": 1, "measurement:mismatch": 2, "measurement:rebuilt": 1}}
    assert checked == {"s:1": "one", "g:1": "four"}
    assert problems == {"mismatch": ["s:2", "g:2", "s:4"], "missing": ["s:3"]}


def test_run_rebuilds_checks_and_rescores_against_the_reference(frozen, tmp_path, monkeypatch):
    dev, mix, predictions, cache = frozen
    MODULE.build_package(dev, mix, predictions, cache, tmp_path / "pkg", LICENCES)
    reference = tmp_path / "reference"
    SB.write_fair_files(SB.fair_report(dev, mix, predictions, cache), reference)
    upstream = {entry.set_id: list(SB.BASELINES.read_rows(entry.path)) for entry in SB.split_sets(dev)
                if entry.path.parent.name in ("train_dev", "report")}
    upstream["dolly_15k"] = upstream["dolly_15k"][1:]  # one row the source no longer holds
    monkeypatch.setattr(MODULE, "rebuild", lambda meta, cache, offline: (upstream, {"trigger_negatives": "offline"}))
    summary = MODULE.run(tmp_path / "pkg", tmp_path / "out", reference=reference / "baseline.md")
    assert summary["reference_identical"] and summary["parts_hash"] == summary["parts_hash_expected"]
    # Generated rows come from the package; a carrier around a withheld row has no text anywhere.
    carriers = {f"carrier_insertion:{i:07d}" for i in range(0, 8, 2)}
    assert summary["problems"]["mismatch"] == []
    assert set(summary["problems"]["missing"]) == {"dolly_15k:0000000", *carriers}
    assert summary["failed_sources"] == {"trigger_negatives": "offline"}
    assert sum(n for key, n in summary["sources"]["carrier_insertion"].items() if key.endswith(":missing")) == 4
    rows = [json.loads(line) for line in (tmp_path / "out" / "rows" / "spml.jsonl").read_text().splitlines()]
    assert all(r["text"] and MIX.text_sha(r) == r["key"] for r in rows)
    assert "identical tables" in "\n".join(MODULE.summary_lines(summary))


def test_the_repository_redistribution_file_is_complete_and_decided():
    licences = MODULE.load_redistribution()
    assert all(entry["texts"] in ("include", "withhold") for entry in licences.values())
    registry = {entry["id"]: entry for entry in CORPORA.load()["datasets"]}
    # Every listed upstream source is a registered set of the train_dev or report split, never a holdout set.
    splits = {d["id"]: d["split"] for d in CORPORA.entity_map.load()["datasets"]}
    for source in licences:
        if source in registry and "source" in registry[source]:
            assert splits[source] in ("train_dev", "report"), source


def test_redistribution_entries_need_a_decision_and_a_reason_to_withhold(tmp_path):
    path = tmp_path / "redistribution.yaml"
    path.write_text(json.dumps({"schema": MODULE.REDISTRIBUTION_SCHEMA, "sources": {
        "a": {"licence": "MIT", "licence_url": "https://example.invalid", "texts": "withhold"}}}))
    with pytest.raises(ValueError, match="without a reason"):
        MODULE.load_redistribution(path)
    path.write_text(json.dumps({"schema": MODULE.REDISTRIBUTION_SCHEMA, "sources": {
        "a": {"licence": "MIT", "licence_url": "https://example.invalid", "texts": "maybe"}}}))
    with pytest.raises(ValueError, match="include or withhold"):
        MODULE.load_redistribution(path)


def test_evaluation_only_benchmarks_never_ship_their_texts(tmp_path):
    # Owner 2026-12-04: sources that may not train are fetched from their pinned revision for evaluation only and
    # never redistributed, so the licence file can not mark one of them `include`.
    source = next(entry["id"] for entry in CORPORA.load()["datasets"] if entry.get("training") is False)
    path = tmp_path / "redistribution.yaml"
    path.write_text(json.dumps({"schema": MODULE.REDISTRIBUTION_SCHEMA, "sources": {
        source: {"licence": "MIT", "licence_url": "https://example.invalid", "texts": "include"}}}))
    with pytest.raises(ValueError, match="never redistributed"):
        MODULE.load_redistribution(path)
    path.write_text(json.dumps({"schema": MODULE.REDISTRIBUTION_SCHEMA, "sources": {
        source: {"licence": "MIT", "licence_url": "https://example.invalid", "texts": "withhold", "reason": "evaluation only"}}}))
    assert MODULE.load_redistribution(path)[source]["texts"] == "withhold"
