"""Golden CI preserves every suite while selecting only affected domains."""
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = "13_l1_golden_eval"


def _golden_steps():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    job = workflow["jobs"]["rust-golden"]
    return job, [step for step in job["steps"] if "golden" in step.get("name", "").lower()]


def test_one_golden_step_selects_the_affected_suites():
    job, (step,) = _golden_steps()
    assert step["run"] == "python scripts/ci_rust_tests.py golden"
    for domain in ("pii", "dlp", "threat"):
        assert f"needs.changes.outputs.{domain} == 'true'" in job["if"]


def test_golden_job_feeds_the_required_rust_check():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    assert "rust-golden" in workflow["jobs"]["rust"]["needs"]


def test_golden_eval_accepts_several_suites():
    source = (ROOT / "rust" / "examples" / f"{EXAMPLE}.rs").read_text()
    assert "std::env::args().skip(1)" in source
    for suite in ("pii", "dlp", "threat"):
        assert f'runs("{suite}")' in source


def test_golden_eval_fixtures_exist():
    data = ROOT / "python" / "patronus_ark" / "benchmark_data"
    for name in ("pii_l1.jsonl", "dlp_l1.jsonl", "threat_l1.jsonl"):
        assert (data / name).is_file(), name
    assert (ROOT / "python" / "patronus_ark" / "dlp_synth" / "generators.json").is_file()
    assert (ROOT / "rust" / "examples" / f"{EXAMPLE}.rs").is_file()
