#!/usr/bin/env python3
"""Assemble the npm packages of Ark Core for Node from the built addons and publish them.

napi-rs splits `@patronus-protect/ark-core` into a main package and one package per platform that holds
the prebuilt addon. The main package lists the platform packages as optional dependencies, so npm
installs only the one that matches. Platform packages are published first, the main package last.
A version already on npm is skipped, so a release that stopped half way can be repeated.

    python scripts/publish_core_node.py --addons DIR [--dry-run]

DIR holds the `ark-core.<platform>.node` files of every platform build (core-node.yml uploads
them). `--dry-run` assembles and packs everything without uploading; CI runs it on every Release
run. npm asks for a one-time password on every publish, so the release owner runs the script by
hand after `npm login` and npm prompts for the code of each package (RELEASING.md).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
NODE = ROOT / "ark-core" / "node"


def read(directory: Path) -> dict:
    return json.loads((directory / "package.json").read_text())


def write(directory: Path, manifest: dict) -> None:
    (directory / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")


def assemble(node: Path, addons: Path) -> list[Path]:
    """Put each addon into its platform package and list those packages in the main one."""
    main = read(node)
    platforms = sorted(path.parent for path in (node / "npm").glob("*/package.json"))
    if not platforms:
        raise ValueError(f"no platform packages under {node / 'npm'}")
    for platform in platforms:
        manifest = read(platform)
        if manifest["version"] != main["version"]:
            raise ValueError(f"{manifest['name']} is {manifest['version']}, not {main['version']}")
        addon = addons / manifest["main"]
        if not addon.is_file():
            raise ValueError(f"{manifest['name']}: {addon.name} was not built")
        shutil.copy2(addon, platform / addon.name)
        # napi does not copy `repository` and `license` into the platform packages.
        write(platform, {**manifest, "repository": main["repository"], "license": main["license"]})
    write(node, {**main, "optionalDependencies": {read(p)["name"]: main["version"] for p in platforms}})
    return [*platforms, node]


def on_npm(name: str, version: str) -> bool:
    result = subprocess.run(["npm", "view", f"{name}@{version}", "version"], capture_output=True, text=True)
    return result.returncode == 0 and result.stdout.strip() == version


def publish(
    packages: list[Path],
    dry_run: bool,
    published: Callable[[str, str], bool] = on_npm,
    run: Callable[..., object] = subprocess.run,
) -> None:
    for package in packages:
        manifest = read(package)
        if not dry_run and published(manifest["name"], manifest["version"]):
            print(f"{manifest['name']} {manifest['version']} is already on npm")
            continue
        flags = ["--dry-run"] if dry_run else []
        # Not captured: npm prompts on the terminal for the one-time password of each package.
        run(["npm", "publish", "--access", "public", *flags], cwd=package, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--addons", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    # The platform packages (npm/<platform>/package.json) come from the napi section of package.json.
    subprocess.run(["npx", "napi", "create-npm-dir", "-t", "."], cwd=NODE, check=True)
    publish(assemble(NODE, args.addons.resolve()), args.dry_run)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        raise SystemExit(str(error)) from error
