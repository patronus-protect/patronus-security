"""Published crates must not let a consumer's fresh resolve pick a newer pre-release."""
from pathlib import Path
import tomllib

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
# The crates on crates.io. Consumers resolve their dependencies without our Cargo.lock.
PUBLISHED = ("ark-core/Cargo.toml", "rust/Cargo.toml")


def requirements(manifest):
    for table in ("dependencies", "build-dependencies"):
        for name, spec in manifest.get(table, {}).items():
            version = spec if isinstance(spec, str) else spec.get("version")
            if version:
                yield name, version


@pytest.mark.parametrize("path", PUBLISHED)
def test_pre_release_dependencies_are_pinned_exactly(path):
    # Cargo lets "2.0.0-rc.13" match any later rc: 0.1.19 broke for consumers when ort 2.0.0-rc.15
    # changed its API while our lockfile, and so every CI build, stayed on rc.13.
    manifest = tomllib.loads((ROOT / path).read_text())
    loose = [f"{name} = {version}" for name, version in requirements(manifest)
             if "-" in version and not version.startswith("=")]
    assert not loose, f"{path}: pin pre-release dependencies with '=': {loose}"


def test_newest_dependency_build_runs_weekly_and_before_every_release():
    workflows = ROOT / ".github/workflows"
    check = "python scripts/check_newest_deps.py"
    weekly = yaml.load((workflows / "newest-deps.yml").read_text(), Loader=yaml.BaseLoader)
    assert "schedule" in weekly["on"]
    assert check in [step.get("run") for step in weekly["jobs"]["newest-deps"]["steps"]]
    release = yaml.load((workflows / "release.yml").read_text(), Loader=yaml.BaseLoader)
    # It rewrites Cargo.lock, so it is the last validate step.
    assert release["jobs"]["validate"]["steps"][-1]["run"] == check


def test_published_crates_declare_the_rust_version_ci_builds_with():
    # Without it, consumers on an older rustc get errors from unstable library features
    # (0.1.19 needs 1.91 for str::floor_char_boundary) instead of a clear version message.
    versions = {tomllib.loads((ROOT / path).read_text())["package"].get("rust-version") for path in PUBLISHED}
    assert len(versions) == 1 and None not in versions, versions
    workflow = yaml.load((ROOT / ".github/workflows/newest-deps.yml").read_text(), Loader=yaml.BaseLoader)
    (step,) = [s for s in workflow["jobs"]["msrv"]["steps"] if "rust-version" in s.get("run", "")]
    assert 'cargo +"$msrv" check --locked -p patronus-ark-core --lib --all-features' in step["run"]
    assert 'cargo +"$msrv" check --locked -p patronus-ark --lib' in step["run"]


def test_macos_intel_wheel_step_replaces_the_current_ort_lines():
    # The legacy macOS Intel wheels swap ort for an older release by exact line replacement; a line
    # that no longer matches the manifest fails the release build, and so does a manifest that
    # names ort without being swapped (`cargo update -p ort --precise` then finds two versions).
    release = yaml.load((ROOT / ".github/workflows/release.yml").read_text(), Loader=yaml.BaseLoader)
    (step,) = [s for s in release["jobs"]["wheels"]["steps"] if s.get("name") == "Pin ort for macOS Intel"]
    script = step["run"]
    naming_ort = sorted(
        path.relative_to(ROOT).as_posix()
        for path in ROOT.glob("*/Cargo.toml")
        if "ort" in tomllib.loads(path.read_text()).get("dependencies", {})
    )
    assert naming_ort == sorted(("ark-core/Cargo.toml", "python/Cargo.toml", "rust/Cargo.toml"))
    for path in naming_ort:
        assert f'Path("{path}")' in script, path
        text = (ROOT / path).read_text()
        block = script.split(f'Path("{path}")', 1)[1]
        old = block.split("old = '", 1)[1].split("'\n", 1)[0]
        assert old in text, f"{path}: {old}"
