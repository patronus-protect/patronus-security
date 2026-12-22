"""Checks for assembling and publishing the npm packages of Ark Core for Node."""

from pathlib import Path
import importlib.util
import json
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


def test_the_repository_package_names_every_platform_core_node_builds():
    workflow = (ROOT / ".github" / "workflows" / "core-node.yml").read_text()
    triples = json.loads((ROOT / "ark-core" / "node" / "package.json").read_text())["napi"]["triples"]["additional"]
    for triple in triples:
        assert f'"target":"{triple}"' in workflow
