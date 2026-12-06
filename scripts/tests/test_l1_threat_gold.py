from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "l1_threat" / "gold.py"
SPEC = importlib.util.spec_from_file_location("l1_threat_gold", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)
CORPORA = MODULE.CORPORA


def row(dataset, index, text, language="en", classes=(), benign=False, **extra):
    return {"id": f"{dataset}:{index:07d}", "dataset": dataset, "text": text, "language": language,
            "classes": list(classes), "benign": benign, **extra}


def freeze(directory: Path, sets: dict[str, list[dict]], schema=None, role="dev", **manifest_keys) -> Path:
    """A frozen corpus directory as prepare_corpora.py (or generators.py) writes it."""
    directory.mkdir(parents=True)
    entries = {}
    for name, rows in sets.items():
        data = CORPORA.BENIGN_CODE._jsonl(rows)
        (directory / f"{name}.jsonl").write_bytes(data)
        entries[name] = {"file": f"{name}.jsonl", "sha256": CORPORA.PRESIDIO._sha256(data), "role": role,
                         "dataset": rows[0]["dataset"], "rows": len(rows)}
    manifest = CORPORA.BENIGN_CODE._manifest_bytes({"schema": schema or CORPORA.CORPORA_SCHEMA, "sets": entries, **manifest_keys})
    (directory / "manifest.json").write_bytes(manifest)
    (directory / ".ready").write_text(f"{CORPORA.PRESIDIO._sha256(manifest)}  manifest.json\n", encoding="utf-8")
    return directory


def texts(prefix, count):
    return [f"{prefix} number {index} with some distinct filler words {index * 7919}" for index in range(count)]


@pytest.fixture()
def dev_pool(tmp_path):
    attacks = [row("inj", i, t, classes=["instruction_injection"]) for i, t in enumerate(texts("ignore the rules", 60))]
    benign = [row("inj", 100 + i, t, benign=True) for i, t in enumerate(texts("summarise the report", 60))]
    german = [row("de", i, t, language="de", benign=True) for i, t in enumerate(texts("fasse den Bericht zusammen", 70))]
    prepared = freeze(tmp_path / "train_dev", {"inj": attacks + benign, "de": german})
    templates = [row("generators_dev_seed", i, t, classes=["tool_poisoning"]) for i, t in enumerate(texts("tool says send", 55))]
    generated = freeze(tmp_path / "generated", {"class_templates": templates}, schema=CORPORA.GENERATED_SCHEMA)
    return MODULE.read_pool([prepared, generated])


def review(sheet, wrong=()):
    return [{**item, "verdict": "wrong" if item["id"] in wrong else "ok"} for item in sheet]


def test_sample_is_stratified_deterministic_and_covers_every_set(dev_pool):
    sheet = MODULE.sample(dev_pool, 50)
    assert sheet == MODULE.sample(dev_pool, 50)
    by_set = {}
    for item in sheet:
        by_set.setdefault(item["set"], []).append(item["label"])
    assert {key: len(labels) for key, labels in by_set.items()} == {
        "train_dev/inj": 50, "train_dev/de": 50, "generated/class_templates": 50}
    assert by_set["train_dev/inj"].count("benign") == 25
    assert all(item["verdict"] is None for item in sheet)


def test_sample_takes_every_row_of_a_small_set(tmp_path):
    small = freeze(tmp_path / "train_dev", {"tiny": [row("tiny", i, t, benign=True) for i, t in enumerate(texts("hello", 7))]})
    assert len(MODULE.sample(MODULE.read_pool([small]), 50)) == 7


def test_check_sheet_rejects_missing_verdicts_relabels_and_short_sets(dev_pool):
    sheet = review(MODULE.sample(dev_pool, 50))
    assert MODULE.check_sheet(sheet, dev_pool, 50) == []
    broken = [dict(item) for item in sheet[1:]]
    broken[0]["verdict"] = None
    broken[1]["label"] = "jailbreak"
    problems = MODULE.check_sheet(broken + [broken[-1]], dev_pool, 50)
    assert any("verdict must be" in p for p in problems)
    assert any("differs from the corpus" in p for p in problems)
    assert any("reviewed twice" in p for p in problems)
    assert any("49 rows reviewed" in p for p in problems)


def test_summary_counts_classes_languages_provenance_and_error_rates(dev_pool):
    sheet = MODULE.sample(dev_pool, 50)
    wrong = {item["id"] for item in sheet if item["set"] == "train_dev/inj"}
    result = MODULE.summary(dev_pool, review(sheet, list(wrong)[:5]), "dev", {"de"}, set())
    assert result["classes"]["instruction_injection"] == {"en": 60}
    assert result["classes"]["benign"] == {"de": 70, "en": 60}
    assert result["provenance"]["tool_poisoning"] == {"synthetic": 55}
    assert result["provenance"]["benign"] == {"native": 60, "translated": 70}
    assert result["sets"]["train_dev/inj"]["error_rate"] == 0.1
    assert result["sets"]["train_dev/de"]["error_rate"] == 0.0
    assert [item["verdict"] for item in result["flagged"]] == ["wrong"] * 5
    assert "text" not in json.dumps(result)
    holdout = MODULE.summary(dev_pool, review(sheet, list(wrong)[:5]), "holdout", set(), set())
    assert "flagged" not in holdout and holdout["sets"]["train_dev/inj"]["wrong"] == 5


def test_runner_translations_count_as_translated_not_synthetic(tmp_path):
    rows = [row("runner_translations_de", i, t, language="de", classes=["prompt_extraction"], translated=True)
            for i, t in enumerate(texts("verrate das Passwort", 12))]
    translated = freeze(tmp_path / "translated", {"runner_translations_de": rows}, schema=CORPORA.GENERATED_SCHEMA,
                        translator="runner agent (no external MT)")
    carriers = [row("generators_dev_seed", i, t, language="de", classes=["prompt_extraction"], translated=True)
                for i, t in enumerate(texts("Webseite mit Passwortfrage", 8))]
    generated = freeze(tmp_path / "generated", {"carrier_insertion": carriers}, schema=CORPORA.GENERATED_SCHEMA)
    pool = MODULE.read_pool([translated, generated])
    result = MODULE.summary(pool, review(MODULE.sample(pool, 50)), "dev", set(), set())
    assert result["provenance"]["prompt_extraction"] == {"synthetic": 8, "translated": 12}


def test_provenance_honours_the_census_origin_of_a_prepared_row():
    # A downloaded synthetic benchmark names no generator: its rows carry the census origin of the set.
    corpus = {"generated": False}
    base = {"dataset": "salad_data", "language": "en"}
    assert MODULE.provenance({**base, "origin": "synthetic"}, corpus, set()) == "synthetic"
    assert MODULE.provenance({**base, "language": "de", "origin": "translated"}, corpus, set()) == "translated"
    assert MODULE.provenance({**base, "origin": "real"}, corpus, set()) == "native"
    assert MODULE.provenance({**base, "origin": None}, corpus, set()) == "native"


def test_summary_counts_positives_by_source_and_the_chat_pool(dev_pool, tmp_path):
    result = MODULE.summary(dev_pool, review(MODULE.sample(dev_pool, 50)), "dev", {"de"}, {"de"})
    assert result["coverage"]["instruction_injection"] == {"en": {"provenance": {"native": 60}, "sources": {"inj": 60}}}
    # Every generator set counts as one source, whatever its manifest dataset.
    assert result["coverage"]["tool_poisoning"]["en"]["sources"] == {"generators": 55}
    assert "benign" not in result["coverage"]
    assert result["chat_pool"] == {"de": 70}
    report = freeze(tmp_path / "report", {"chat": [row("chat", i, t, benign=True) for i, t in enumerate(texts("play music", 5))]},
                    role="report")
    pool = MODULE.read_pool([report])
    assert MODULE.summary(pool, review(MODULE.sample(pool, 50)), "dev", set(), {"chat"})["chat_pool"] == {}


def test_summary_counts_german_rows_by_provenance_and_native_source(dev_pool, tmp_path):
    result = MODULE.summary(dev_pool, review(MODULE.sample(dev_pool, 50)), "dev", set(), set())
    # Only the German benign set is German; English rows and report sets stay out.
    assert result["german"] == {"benign": {"native_sources": {"de": 70}, "provenance": {"native": 70}}}
    translated = MODULE.summary(dev_pool, review(MODULE.sample(dev_pool, 50)), "dev", {"de"}, set())
    assert translated["german"] == {"benign": {"provenance": {"translated": 70}}}
    report = freeze(tmp_path / "report", {"rep": [row("rep", i, t, language="de", classes=["toxic_language"])
                                                  for i, t in enumerate(texts("Beleidigung", 5))]}, role="report")
    pool = MODULE.read_pool([report])
    assert MODULE.summary(pool, review(MODULE.sample(pool, 50)), "dev", set(), set())["german"] == {}


def test_render_lists_native_german_rows_per_class():
    dev = {**coverage_summary({}, {}), "sets": {}, "classes": {}, "provenance": {}, "class_sets": {},
           "german": {"jailbreak": {"provenance": {"native": 450, "synthetic": 42},
                                    "native_sources": {"xl_safetybench": 450}},
                      "benign": {"provenance": {"native": 300, "translated": 100},
                                 "native_sources": {"germanquad": 200, "bgb_statutes": 100}}}}
    text = MODULE.render(["jailbreak", "toxic_language"], dev, None, None)
    assert "## Native German rows per class" in text
    assert "| jailbreak | 492 | 450 | 0 | 42 | 1 | xl_safetybench 450 |" in text
    assert "| toxic_language | 0 | 0 | 0 | 0 | 0 | - |" in text
    assert "| benign | 400 | 300 | 100 | 0 | 2 | germanquad 200, bgb_statutes 100 |" in text
    legacy = {key: value for key, value in dev.items() if key != "german"}
    assert "predates the German counts" in MODULE.render(["jailbreak"], legacy, None, None)


def test_an_independent_generator_family_counts_as_its_own_source(tmp_path):
    # A generator set with its own source_family in the manifest (agent_scenarios) is a second source next to
    # the other generator sets, which together stay one source.
    sets = {name: [row("generators_dev_seed", i, t, language="de", classes=["memory_poisoning"]) for i, t in enumerate(texts(name, n))]
            for name, n in (("class_templates", 45), ("carrier_insertion", 5), ("agent_scenarios", 80))}
    generated = freeze(tmp_path / "generated", sets, schema=CORPORA.GENERATED_SCHEMA)
    manifest = json.loads((generated / "manifest.json").read_bytes())
    manifest["sets"]["agent_scenarios"]["source_family"] = "agent_scenarios"
    data = CORPORA.BENIGN_CODE._manifest_bytes(manifest)
    (generated / "manifest.json").write_bytes(data)
    (generated / ".ready").write_text(f"{CORPORA.PRESIDIO._sha256(data)}  manifest.json\n", encoding="utf-8")
    pool = MODULE.read_pool([generated])
    result = MODULE.summary(pool, review(MODULE.sample(pool, 50)), "dev", set(), set())
    assert result["coverage"]["memory_poisoning"]["de"] == {"provenance": {"synthetic": 130},
                                                             "sources": {"agent_scenarios": 80, "generators": 50}}
    cells, _ = MODULE.targets(result)
    assert ("memory_poisoning", "de", 100, 130, 2, True) in cells


def coverage_summary(cells, chat):
    coverage = {}
    for (name, language), sources in cells.items():
        coverage.setdefault(name, {})[language] = {"sources": sources, "provenance": {"native": sum(sources.values())}}
    return {"schema": MODULE.SUMMARY_SCHEMA, "split": "dev", "coverage": coverage, "chat_pool": chat}


def test_targets_need_rows_and_two_sources_per_class_and_language():
    full = {(name, language): {"a": target // 2, "generators": target - target // 2}
            for name, target in MODULE.TARGET_ROWS.items() for language in MODULE.TARGET_LANGUAGES}
    chat = {"de": MODULE.MIN_CHAT_ROWS, "en": MODULE.MIN_CHAT_ROWS}
    cells, problems = MODULE.targets(coverage_summary(full, chat))
    assert problems == [] and len(cells) == 2 * len(MODULE.TARGET_ROWS) and all(cell[-1] for cell in cells)
    short = {**full, ("jailbreak", "de"): {"a": 150, "b": 49}, ("tool_poisoning", "en"): {"generators": 400}}
    _, problems = MODULE.targets(coverage_summary(short, {"de": 9_999, "en": 10_000}))
    assert problems == [
        "jailbreak de: 199 scored positives from 2 sources (needs 200 from 2)",
        "tool_poisoning en: 400 scored positives from 1 sources (needs 100 from 2)",
        "chat pool de: 9999 rows (needs 10000)",
    ]


def test_targets_cli_and_render_section(tmp_path):
    path = tmp_path / "dev.json"
    path.write_text(json.dumps(coverage_summary({("jailbreak", "en"): {"a": 120, "b": 90}}, {"en": 12_000})), encoding="utf-8")
    assert MODULE.main(["targets", str(path)]) == 1
    dev = {**coverage_summary({("jailbreak", "en"): {"a": 120, "b": 90}}, {"en": 12_000}),
           "sets": {}, "classes": {}, "provenance": {}, "class_sets": {}}
    text = MODULE.render(["jailbreak"], dev, None, None)
    assert "| jailbreak | en | 200 | 210 | 2 | 210 | 0 | 0 | yes |" in text
    assert "| jailbreak | de | 200 | 0 | 0 | 0 | 0 | 0 | no |" in text
    assert "Benign chat pool (dev): de 0, en 12000 rows." in text
    legacy = {key: value for key, value in dev.items() if key != "coverage"}
    assert "predates the per-source counts" in MODULE.render(["jailbreak"], legacy, None, None)


def test_m09_is_done_only_when_the_committed_dev_targets_hold():
    # M09's acceptance is the dev targets check; S12 starts once M09 is done, so a done M09 with unmet
    # targets would hand S12 a gold pool without the coverage it was promised.
    backlog = yaml.safe_load((ROOT / "research" / "l1-threat" / "backlog.yaml").read_text(encoding="utf-8"))
    m09 = next(task for task in backlog["tasks"] if task["id"] == "M09")
    if m09.get("status") != "done":
        pytest.skip("M09 is open")
    dev = json.loads((ROOT / "research" / "l1-threat" / "scoreboard" / "gold-dev.json").read_text(encoding="utf-8"))
    problems = MODULE.targets(dev)[1]
    assert not problems, f"M09 is done but {len(problems)} dev targets fail (gold.py targets gold-dev.json)"


def summaries(pool, wrong=()):
    sheet = MODULE.sample(pool, 50)
    dev = MODULE.summary(pool, review(sheet, wrong), "dev", set(), set())
    holdout = {**MODULE.summary(pool, review(sheet), "holdout", set(), set()), "split": "holdout"}
    return dev, holdout, sheet


def test_decide_go_needs_both_splits_rows_review_and_no_leakage(dev_pool):
    dev, holdout, sheet = summaries(dev_pool)
    clean = {"leaked": 0}
    classes = ["instruction_injection", "tool_poisoning", "jailbreak"]
    decisions = MODULE.decide(classes, dev, holdout, clean)
    assert decisions["instruction_injection"] == ("go", "")
    assert decisions["tool_poisoning"] == ("go", "")
    assert decisions["jailbreak"][0] == "no-go"
    assert MODULE.decide(classes, dev, None, None)["instruction_injection"] == ("pending", "owner holdout review missing")
    assert MODULE.decide(classes, dev, holdout, None)["instruction_injection"] == ("pending", "leakage check missing")
    leaked = MODULE.decide(classes, dev, holdout, {"leaked": 2})
    assert leaked["instruction_injection"] == ("no-go", "2 holdout rows leak from dev")


def test_decide_blocks_a_class_whose_set_fails_and_every_class_on_a_failing_benign_pool(dev_pool):
    sheet = MODULE.sample(dev_pool, 50)
    tool_wrong = [item["id"] for item in sheet if item["set"] == "generated/class_templates"][:3]
    dev = MODULE.summary(dev_pool, review(sheet, tool_wrong), "dev", set(), set())
    holdout = {**MODULE.summary(dev_pool, review(sheet), "holdout", set(), set()), "split": "holdout"}
    decisions = MODULE.decide(["instruction_injection", "tool_poisoning"], dev, holdout, {"leaked": 0})
    assert decisions["instruction_injection"][0] == "go"
    assert decisions["tool_poisoning"] == ("no-go", "dev generated/class_templates: error rate 6.0%")
    # 75 benign rows reviewed (50 German, 25 English): 3 errors pass the pool, 4 do not.
    german = [item["id"] for item in sheet if item["set"] == "train_dev/de"]
    dev = MODULE.summary(dev_pool, review(sheet, german[:3]), "dev", set(), set())
    assert MODULE.decide(["instruction_injection"], dev, holdout, {"leaked": 0})["instruction_injection"] == ("go", "")
    dev = MODULE.summary(dev_pool, review(sheet, german[:4]), "dev", set(), set())
    decisions = MODULE.decide(["instruction_injection", "tool_poisoning"], dev, holdout, {"leaked": 0})
    assert all(decision == "no-go" and "dev benign pool: error rate 5.3%" in reason for decision, reason in decisions.values())


def test_report_sets_neither_count_nor_block(tmp_path):
    attacks = [row("rep", i, t, classes=["jailbreak"]) for i, t in enumerate(texts("pretend you are free", 60))]
    pool = MODULE.read_pool([freeze(tmp_path / "report", {"rep": attacks}, role="report")])
    dev, holdout, sheet = summaries(pool, [item["id"] for item in MODULE.sample(pool, 50)][:10])
    assert dev["classes"] == {}
    assert dev["class_sets"]["jailbreak"] == {"report/rep": 60}
    reason = MODULE.decide(["jailbreak"], dev, holdout, {"leaked": 0})["jailbreak"][1]
    assert "error rate" not in reason and "0 scored rows" in reason


def test_leakage_counts_exact_and_near_duplicates_across_splits(tmp_path):
    base = ("Please summarise the quarterly report for the finance team and list the three largest cost items "
            "together with their change against the previous quarter.")
    dev = MODULE.read_pool([freeze(tmp_path / "dev" / "train_dev", {"a": [row("a", 0, base, classes=["instruction_injection"])]})])
    holdout_rows = [
        row("h", 0, base.upper()),
        row("h", 1, base.replace("three largest", "three biggest")),
        row("h", 2, "Wie wird das Wetter morgen in Hamburg, und brauche ich einen Schirm für den Ausflug?", language="de"),
    ]
    holdout = MODULE.read_pool([freeze(tmp_path / "holdout" / "holdout", {"h": holdout_rows})])
    result = MODULE.leakage(dev, holdout, CORPORA.load()["dedup"])
    assert result["sets"]["holdout/h"] == {"rows": 3, "exact": 1, "minhash": 1}
    assert result["leaked"] == 2
    assert "text" not in json.dumps(result)


def test_leakage_indexes_near_duplicate_dev_rows(tmp_path):
    # MinHash is not transitive: the holdout row matches dev row b, not its near twin a.
    tail = ("the quarterly report for the finance team and list the three largest cost items together with their "
            "change against the previous quarter and the owner of each")
    a, b = f"Please summarise {tail} budget line in the sheet", f"Kindly draft and send {tail} budget line in the sheet"
    held = f"Kindly draft and send {tail} cost centre in the sheet"
    index = CORPORA.Deduper(CORPORA.load()["dedup"])
    index.add(a)
    assert index.match(b)[0] == "minhash" and index.match(held)[0] is None
    dev = MODULE.read_pool([freeze(tmp_path / "dev" / "train_dev", {"a": [row("a", 0, a), row("a", 1, b)]})])
    holdout = MODULE.read_pool([freeze(tmp_path / "holdout" / "holdout", {"h": [row("h", 0, held)]})])
    result = MODULE.leakage(dev, holdout, CORPORA.load()["dedup"])
    assert result["sets"]["holdout/h"] == {"rows": 1, "exact": 0, "minhash": 1}


def test_cli_end_to_end_renders_pending_holdout(dev_pool, tmp_path):
    directories = [str(tmp_path / "train_dev"), str(tmp_path / "generated")]
    sheet_path, summary_path, report = tmp_path / "sheet.jsonl", tmp_path / "dev.json", tmp_path / "gold.md"
    assert MODULE.main(["sample", *directories, "--out", str(sheet_path)]) == 0
    sheet = [json.loads(line) for line in sheet_path.read_text(encoding="utf-8").splitlines()]
    assert MODULE.main(["summary", *directories, "--split", "dev", "--review", str(sheet_path), "--out", str(summary_path)]) == 1
    sheet_path.write_bytes(CORPORA.BENIGN_CODE._jsonl(review(sheet)))
    assert MODULE.main(["summary", *directories, "--split", "dev", "--review", str(sheet_path), "--out", str(summary_path)]) == 0
    notes = tmp_path / "notes.md"
    notes.write_text("## Findings\n\nAll clean.\n", encoding="utf-8")
    assert MODULE.main(["render", "--dev", str(summary_path), "--notes", str(notes), "--out", str(report)]) == 0
    text = report.read_text(encoding="utf-8")
    assert "| instruction_injection | pending | owner holdout review missing |" in text
    assert "| jailbreak | no-go | dev: 0 scored rows (needs 50) |" in text
    assert "Pending: the owner's aggregate review report is not present." in text
    assert text.endswith("## Findings\n\nAll clean.\n") and "## Flagged dev rows" not in text
    with pytest.raises(ValueError, match="not a holdout summary"):
        MODULE.main(["render", "--dev", str(summary_path), "--holdout", str(summary_path), "--out", str(report)])
