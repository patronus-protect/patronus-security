"""Checks for raising the Ark Core version that the integrations require."""

from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import integrations  # noqa: E402

FILES = {
    "haystack/privacy/pyproject.toml": 'name = "patronus-haystack-privacy"\nversion = "0.1.0"\n'
    'dependencies = ["haystack-ai>=3.2.0", "patronus-ark-core>=0.1.21"]\n',
    "haystack/privacy/CHANGELOG.md": "# Changelog\n\n## 0.1.0\n\n- First version.\n",
    "open-webui/privacy/patronus_privacy.py": '"""\nversion: 0.1.9\nrequirements: patronus-ark-core>=0.1.21\n"""\n',
    "open-webui/privacy/README.md": 'pip install "patronus-ark-core>=0.1.21"\nMeasured with Ark Core 0.1.21.\n',
    "pi/security/package.json": '{\n  "name": "@patronus-protect/pi-security",\n  "version": "0.1.0",\n'
    '  "dependencies": { "@patronus-protect/ark-core": "^0.2.0" }\n}\n',
    "pi/node_modules/x/package.json": '{\n  "name": "x",\n  "version": "1.0.0",\n'
    '  "dependencies": { "@patronus-protect/ark-core": "^0.1.0" }\n}\n',
}


@pytest.fixture
def root(tmp_path):
    for name, text in FILES.items():
        path = tmp_path / "integrations" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return tmp_path


def read(root, name):
    return (root / "integrations" / name).read_text()


def everything(name, version, registry):
    return True


def core_only(name, version, registry):
    return name in (integrations.PYPI_CORE, integrations.NPM_CORE)


def test_every_integration_folder_is_found():
    base = ROOT / "integrations"
    folders = {p.name for p in base.iterdir() if p.is_dir()}
    assert {p.path.relative_to(base).parts[0] for p in integrations.packages()} == folders


def test_bump_raises_core_and_the_own_version_of_published_packages(root):
    assert len(integrations.bump("0.3.0", root, is_published=everything)) == 3
    assert read(root, "haystack/privacy/pyproject.toml") == FILES["haystack/privacy/pyproject.toml"].replace(
        "0.1.21", "0.3.0").replace('version = "0.1.0"', 'version = "0.1.1"')
    assert read(root, "haystack/privacy/CHANGELOG.md").startswith(
        "# Changelog\n\n## 0.1.1\n\n- Requires Ark Core 0.3.0 or newer.\n\n## 0.1.0\n")
    assert "version: 0.1.10\nrequirements: patronus-ark-core>=0.3.0" in read(root, "open-webui/privacy/patronus_privacy.py")
    # The install command moves on; the version a measurement ran with stays.
    assert read(root, "open-webui/privacy/README.md") == 'pip install "patronus-ark-core>=0.3.0"\nMeasured with Ark Core 0.1.21.\n'
    assert '"version": "0.1.1"' in read(root, "pi/security/package.json")
    assert '"^0.3.0"' in read(root, "pi/security/package.json")
    assert read(root, "pi/node_modules/x/package.json") == FILES["pi/node_modules/x/package.json"]


def test_an_unpublished_package_keeps_its_version(root):
    integrations.bump("0.3.0", root, only={"pi"}, is_published=core_only)
    assert '"version": "0.1.0"' in read(root, "pi/security/package.json")


def test_bump_twice_changes_nothing_and_never_lowers_core(root):
    integrations.bump("0.3.0", root, is_published=everything)
    before = {name: read(root, name) for name in FILES}
    assert integrations.bump("0.3.0", root, is_published=everything) == []
    assert integrations.bump("0.2.5", root, is_published=everything) == []
    assert {name: read(root, name) for name in FILES} == before


def test_only_limits_the_bump(root):
    integrations.bump("0.3.0", root, only={"haystack"}, is_published=everything)
    assert read(root, "open-webui/privacy/patronus_privacy.py") == FILES["open-webui/privacy/patronus_privacy.py"]
    with pytest.raises(SystemExit, match="mastro"):
        integrations.bump("0.3.0", root, only={"mastro"}, is_published=everything)


def test_a_core_version_missing_from_a_registry_changes_nothing(root):
    with pytest.raises(SystemExit, match="ark-core 0.3.0 is not on npm"):
        integrations.bump("0.3.0", root, is_published=lambda name, version, registry: registry == "pypi")
    assert {name: read(root, name) for name in FILES} == FILES


def test_pr_commits_only_the_integrations():
    calls = []
    integrations.open_pr("0.3.0", ["x 0.1.0 -> 0.1.1"], run=lambda command, **_: calls.append(command))
    assert [c[:2] for c in calls] == [["git", "switch"], ["git", "commit"], ["git", "push"], ["gh", "pr"]]
    assert calls[1][-2:] == ["--", "integrations"]
    assert "- x 0.1.0 -> 0.1.1" in calls[-1][-1]
