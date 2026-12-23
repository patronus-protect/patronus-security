#!/usr/bin/env python3
"""Print the release version after checking that every version source agrees."""

import json
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CARGO_MANIFESTS = (
    "ark-core/Cargo.toml",
    "ark-core/python/Cargo.toml",
    "rust/Cargo.toml",
    "rust/extensions/abi/Cargo.toml",
    "rust/extensions/example/Cargo.toml",
    "python/Cargo.toml",
    "ark-api/Cargo.toml",
    "ark-coordinator/Cargo.toml",
    "ark-distributed-protocol/Cargo.toml",
)
PYPROJECT = "python/pyproject.toml"
# Ark Core for Node has its own Cargo workspace (napi-rs) and ships to npm.
NODE_MANIFEST = "ark-core/node/Cargo.toml"
NODE_PACKAGE = "ark-core/node/package.json"


def versions(root: Path = ROOT) -> dict[str, str]:
    workspace_manifest = tomllib.loads((root / "Cargo.toml").read_text())
    workspace = workspace_manifest["workspace"]
    members = {
        manifest.relative_to(root).as_posix()
        for member in workspace["members"]
        for manifest in root.glob(f"{member}/Cargo.toml")
    }
    members -= {
        manifest.relative_to(root).as_posix()
        for excluded in workspace.get("exclude", [])
        for manifest in root.glob(f"{excluded}/Cargo.toml")
    }
    if "package" in workspace_manifest:
        members.add("Cargo.toml")
    if members != set(CARGO_MANIFESTS):
        missing = sorted(members - set(CARGO_MANIFESTS))
        extra = sorted(set(CARGO_MANIFESTS) - members)
        raise ValueError(
            f"release version sources must cover every workspace package: missing={missing}, extra={extra}"
        )
    found = {}
    for path in CARGO_MANIFESTS:
        found[path] = tomllib.loads((root / path).read_text())["package"]["version"]
        python_manifest = Path(path).with_name("pyproject.toml")
        if (root / python_manifest).is_file():
            found[python_manifest.as_posix()] = tomllib.loads(
                (root / python_manifest).read_text()
            )["project"]["version"]
    project = tomllib.loads((root / PYPROJECT).read_text())["project"]
    found[PYPROJECT] = project["version"]
    # The Ark wheel pins the Ark Core wheel it is built with.
    for dependency in project.get("dependencies", []):
        name, _, pinned = dependency.partition("==")
        if name.strip() == "patronus-ark-core":
            found[f"{PYPROJECT} patronus-ark-core pin"] = pinned.strip()
    found[NODE_MANIFEST] = tomllib.loads((root / NODE_MANIFEST).read_text())["package"]["version"]
    found[NODE_PACKAGE] = json.loads((root / NODE_PACKAGE).read_text())["version"]
    return found


def release_version(root: Path = ROOT) -> str:
    found = versions(root)
    version, node = found[CARGO_MANIFESTS[0]], found[NODE_MANIFEST]
    shared = {value for path, value in found.items() if path not in (NODE_MANIFEST, NODE_PACKAGE)}
    if shared != {version} or found[NODE_PACKAGE] != node or not node_follows(node, version):
        raise ValueError(f"version sources disagree: {found}")
    return version


def node_follows(node: str, version: str) -> bool:
    """Whether the Node package has the release version or a later patch of it (an npm-only release)."""
    (*minor, patch), (*release_minor, release_patch) = (
        [int(part) for part in value.split(".")] for value in (node, version)
    )
    return minor == release_minor and patch >= release_patch


if __name__ == "__main__":
    try:
        print(release_version())
    except ValueError as error:
        sys.exit(str(error))
