"""Checks for assembling and publishing the npm packages of Ark Core for Node."""

from pathlib import Path
import importlib.util
import json
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("publish_core_node", ROOT / "scripts" / "publish_core_node.py")
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)

MAIN = {
    "name": "@patronus-protect/ark-core",
    "version": "1.2.3",
    "license": "MIT OR Apache-2.0",
    "repository": {"type": "git", "url": "https://github.com/patronus-protect/patronus-security"},
}
PLATFORMS = {"linux-x64-gnu": "@patronus-protect/ark-core-linux-x64-gnu", "darwin-arm64": "@patronus-protect/ark-core-darwin-arm64"}


def node_package(root: Path, version: str = "1.2.3") -> tuple[Path, Path]:
    node, addons = root / "node", root / "addons"
    addons.mkdir()
    node.mkdir()
    PUBLISH.write(node, MAIN)
    for platform, name in PLATFORMS.items():
        directory = node / "npm" / platform
        directory.mkdir(parents=True)
        PUBLISH.write(directory, {"name": name, "version": version, "main": f"ark-core.{platform}.node"})
        (addons / f"ark-core.{platform}.node").write_bytes(b"addon")
    return node, addons


def test_each_platform_gets_its_addon_and_the_main_package_goes_last(tmp_path):
    node, addons = node_package(tmp_path)
    packages = PUBLISH.assemble(node, addons)
    assert packages == [node / "npm" / "darwin-arm64", node / "npm" / "linux-x64-gnu", node]
    assert (node / "npm" / "linux-x64-gnu" / "ark-core.linux-x64-gnu.node").read_bytes() == b"addon"
    assert PUBLISH.read(node)["optionalDependencies"] == {name: "1.2.3" for name in PLATFORMS.values()}
    # napi leaves `repository` out of the platform packages; the npm page links to it.
    assert PUBLISH.read(packages[0])["repository"] == MAIN["repository"]


def test_a_platform_that_was_not_built_stops_the_release(tmp_path):
    node, addons = node_package(tmp_path)
    (addons / "ark-core.darwin-arm64.node").unlink()
    with pytest.raises(ValueError, match="ark-core.darwin-arm64.node was not built"):
        PUBLISH.assemble(node, addons)


def test_a_platform_package_of_another_version_stops_the_release(tmp_path):
    node, addons = node_package(tmp_path, version="1.2.2")
    with pytest.raises(ValueError, match="is 1.2.2, not 1.2.3"):
        PUBLISH.assemble(node, addons)


def test_versions_already_on_npm_are_skipped_and_the_rest_published_without_provenance(tmp_path):
    # Provenance needs the OIDC token of a CI run; the release owner publishes from a terminal.
    node, addons = node_package(tmp_path)
    packages = PUBLISH.assemble(node, addons)
    calls = []
    PUBLISH.publish(
        packages,
        dry_run=False,
        published=lambda name, version: name == "@patronus-protect/ark-core-darwin-arm64",
        run=lambda command, cwd, check: calls.append((command, cwd)),
    )
    assert calls == [
        (["npm", "publish", "--access", "public"], node / "npm" / "linux-x64-gnu"),
        (["npm", "publish", "--access", "public"], node),
    ]


def test_a_dry_run_packs_every_package_without_asking_npm(tmp_path):
    node, addons = node_package(tmp_path)
    packages = PUBLISH.assemble(node, addons)
    calls = []

    def published(name, version):
        raise AssertionError("a dry run does not look up npm")

    PUBLISH.publish(packages, dry_run=True, published=published, run=lambda command, cwd, check: calls.append(cwd))
    assert calls == packages


def gh_runs(runs: dict[int, list[tuple[str, str]]]):
    """A fake `gh` for release_run: run id -> (job name, conclusion), newest first."""
    def out(command):
        if command[:3] == ["gh", "run", "list"]:
            return json.dumps([{"databaseId": run_id} for run_id in runs])
        jobs = runs[int(command[3])]
        return json.dumps({"jobs": [{"name": name, "conclusion": conclusion} for name, conclusion in jobs]})
    return out


def test_the_newest_release_run_whose_node_builds_succeeded_is_taken():
    out = gh_runs({
        3: [("Build Core Node package / addon (macos-latest, aarch64-apple-darwin, true)", "cancelled"),
            ("Build Core Node package / addon (ubuntu-24.04, x86_64-unknown-linux-gnu, true)", "success")],
        2: [("Build Core Node package / addon (macos-latest, aarch64-apple-darwin, true)", "success"),
            ("Build Core Node package / package", "success"), ("Publish Rust crate", "failure")],
        1: [("Build Core Node package / package", "success")],
    })
    assert PUBLISH.release_run("v1.2.3", out) == "2"


def test_a_tag_without_node_builds_stops_before_publishing():
    out = gh_runs({1: [("Publish Rust crate", "success")]})
    with pytest.raises(ValueError, match="no release.yml run of v1.2.3 built the Node addons"):
        PUBLISH.release_run("v1.2.3", out)


def test_an_npm_only_tag_takes_the_addons_of_its_core_node_run():
    out = gh_runs({
        2: [("addon (macos-latest, aarch64-apple-darwin, true)", "failure"), ("package", "skipped")],
        1: [("addon (macos-latest, aarch64-apple-darwin, true)", "success"), ("package", "success")],
    })
    commands = []
    assert PUBLISH.release_run("node-v1.2.3", lambda command: commands.append(command) or out(command)) == "1"
    assert commands[0][commands[0].index("--workflow") + 1] == "core-node.yml"


def fake_download(command):
    """`gh run download`: one subdirectory per `core-node-*` artifact, as gh writes them."""
    artifacts = Path(command[command.index("-D") + 1])
    for platform in PLATFORMS:
        (artifacts / f"core-node-{platform}").mkdir(parents=True)
        (artifacts / f"core-node-{platform}" / f"ark-core.{platform}.node").write_bytes(b"addon")
    return ""


def test_the_addons_of_every_artifact_land_in_one_directory(tmp_path):
    addons = PUBLISH.download_addons("42", tmp_path, fake_download)
    assert sorted(path.name for path in addons.iterdir()) == sorted(f"ark-core.{p}.node" for p in PLATFORMS)


class FakeTag:
    """Stands in for npm, git and gh while publish_tag runs; records every command."""

    def __init__(self, logged_in=True, version="1.2.3"):
        self.logged_in, self.version, self.commands, self.on_npm = logged_in, version, [], set()

    def out(self, command):
        self.commands.append(command)
        if command == ["npm", "whoami"]:
            if not self.logged_in:
                raise subprocess.CalledProcessError(1, command)
            return "owner\n"
        if command[:2] == ["git", "clone"]:
            node = Path(command[-1]) / "ark-core" / "node"
            node.mkdir(parents=True)
            PUBLISH.write(node, {**MAIN, "version": self.version})
            for platform, name in PLATFORMS.items():  # what `napi create-npm-dir` writes
                (node / "npm" / platform).mkdir(parents=True)
                PUBLISH.write(node / "npm" / platform,
                              {"name": name, "version": self.version, "main": f"ark-core.{platform}.node"})
            return ""
        if command[:3] == ["gh", "run", "download"]:
            return fake_download(command)
        raise AssertionError(command)

    def run(self, command, cwd, check):
        self.commands.append(command)
        if command[:2] == ["npm", "publish"]:
            self.on_npm.add(PUBLISH.read(cwd)["name"])

    def published(self, name, version):
        return name in self.on_npm


def test_a_tag_is_cloned_downloaded_and_published_without_a_checkout(tmp_path, capsys):
    fake = FakeTag()
    PUBLISH.publish_tag("v1.2.3", "42", tmp_path, fake.out, fake.run, fake.published)
    names = [" ".join(command[:3]) for command in fake.commands]
    assert names == [
        "npm whoami", "git clone --quiet", "gh run download", "npm ci --no-audit",
        "npx napi create-npm-dir", "npm publish --access", "npm publish --access", "npm publish --access",
    ]
    assert fake.on_npm == {MAIN["name"], *PLATFORMS.values()}
    assert "OK: npm lists 1.2.3 of all 3 packages" in capsys.readouterr().out


class FakeClock:
    """A clock that only moves when the script sleeps."""

    def __init__(self):
        self.now, self.sleeps = 0.0, []

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def clock(self):
        return self.now


def test_the_final_check_waits_until_npm_lists_every_package(capsys):
    # npm lists a new version a few minutes after its publish: here each package after its third look-up.
    asked = {}

    def published(name, version):
        asked[name] = asked.get(name, 0) + 1
        return asked[name] >= 3

    time = FakeClock()
    names = [*PLATFORMS.values(), MAIN["name"]]
    assert PUBLISH.wait_until_listed(names, "1.2.3", published, time.sleep, time.clock) == []
    assert time.sleeps == [15, 15]
    assert "npm does not list 1.2.3 of " + ", ".join(names) + " yet (15 s)" in capsys.readouterr().out


def test_the_final_check_gives_up_after_ten_minutes_with_the_missing_names():
    time = FakeClock()
    names = [*PLATFORMS.values(), MAIN["name"]]
    missing = PUBLISH.wait_until_listed(
        names, "1.2.3", lambda name, version: name != PLATFORMS["darwin-arm64"], time.sleep, time.clock)
    assert missing == [PLATFORMS["darwin-arm64"]]
    assert time.now == 600 and time.sleeps == [15] * 40


def test_a_tag_fails_when_npm_never_lists_a_published_package(tmp_path):
    fake, time = FakeTag(), FakeClock()

    def published(name, version):
        return fake.published(name, version) and name != PLATFORMS["linux-x64-gnu"]

    with pytest.raises(ValueError, match="after 10 minutes npm does not list 1.2.3 of @patronus-protect/ark-core-linux-x64-gnu$"):
        PUBLISH.publish_tag("v1.2.3", "42", tmp_path, fake.out, fake.run, published, time.sleep, time.clock)
    assert time.now == 600


def test_the_repository_url_is_in_the_form_npm_publishes_without_a_warning():
    # npm normalizes any other form and warns on every package it publishes.
    repository = json.loads((ROOT / "ark-core" / "node" / "package.json").read_text())["repository"]
    assert repository["url"] == "git+https://github.com/patronus-protect/patronus-security.git"


def test_publishing_a_tag_needs_an_npm_login(tmp_path):
    fake = FakeTag(logged_in=False)
    with pytest.raises(ValueError, match="run npm login first"):
        PUBLISH.publish_tag("v1.2.3", "42", tmp_path, fake.out, fake.run, fake.published)
    assert fake.commands == [["npm", "whoami"]]


def test_a_tag_that_holds_another_version_is_not_published(tmp_path):
    fake = FakeTag(version="1.2.2")
    with pytest.raises(ValueError, match="v1.2.3 holds @patronus-protect/ark-core 1.2.2"):
        PUBLISH.publish_tag("v1.2.3", "42", tmp_path, fake.out, fake.run, fake.published)


def test_the_repository_package_names_every_platform_core_node_builds():
    workflow = (ROOT / ".github" / "workflows" / "core-node.yml").read_text()
    triples = json.loads((ROOT / "ark-core" / "node" / "package.json").read_text())["napi"]["triples"]["additional"]
    for triple in triples:
        assert f'"target":"{triple}"' in workflow
