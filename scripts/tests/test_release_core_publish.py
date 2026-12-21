"""Run the Release workflow step that starts the Core Python upload against a stub `gh`."""

from pathlib import Path
import os
import subprocess

import yaml


ROOT = Path(__file__).resolve().parents[2]
RELEASE = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
(STEP,) = [step for step in RELEASE["jobs"]["publish-core-python"]["steps"] if "run" in step]

# `gh workflow run` prints the started run's URL; the run listing stays empty, as it did for
# 0.1.19, so the step must take the run from the URL.
GH = """#!/bin/sh
echo "$*" >> "$GH_LOG"
case "$1 $2" in
  "workflow run") echo "https://github.com/patronus-protect/patronus-security/actions/runs/46933674315" ;;
  "run watch") exit "${WATCH_EXIT:-0}" ;;
esac
"""


def run_step(tmp_path, watch_exit=0):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "gh").write_text(GH)
    (bin_dir / "gh").chmod(0o755)
    log = tmp_path / "gh.log"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GH_LOG": str(log),
        "WATCH_EXIT": str(watch_exit),
        "GITHUB_REPOSITORY": "patronus-protect/patronus-security",
        "GITHUB_REF_NAME": "v0.1.19",
    }
    result = subprocess.run(["bash", "-e", "-c", STEP["run"]], env=env, capture_output=True, text=True)
    return result, log.read_text().splitlines()


def test_core_upload_watches_the_run_that_workflow_run_started(tmp_path):
    result, calls = run_step(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert calls[0] == "workflow run core-python.yml --repo patronus-protect/patronus-security --ref v0.1.19 -f publish=true"
    assert calls[-1].startswith("run watch 46933674315 ")
    assert "--exit-status" in calls[-1]


def test_failed_core_upload_fails_the_release(tmp_path):
    result, _ = run_step(tmp_path, watch_exit=1)
    assert result.returncode != 0


def test_release_packages_and_publishes_only_workspace_crates():
    import re
    import tomllib

    members = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["members"]
    workspace = {tomllib.loads((ROOT / m / "Cargo.toml").read_text())["package"]["name"] for m in members}
    runs = [step["run"] for job in RELEASE["jobs"].values() for step in job.get("steps", []) if "run" in step]
    (package,) = [run for run in runs if run.startswith("cargo package ")]
    (publish,) = [run for run in runs if "cargo publish" in run]
    packaged = re.findall(r"-p (\S+)", package)
    published = re.search(r"for crate in ([^;]+);", publish).group(1).split()
    assert packaged == published
    assert set(packaged) <= workspace, sorted(set(packaged) - workspace)
