#!/usr/bin/env python3
"""Assemble the npm packages of Ark Core for Node from the built addons and publish them.

napi-rs splits `@patronus-protect/ark-core` into a main package and one package per platform that holds
the prebuilt addon. The main package lists the platform packages as optional dependencies, so npm
installs only the one that matches. Platform packages are published first, the main package last.
A version already on npm is skipped, so a release that stopped half way can be repeated.

npm asks for a one-time password on every publish, so the release owner publishes from a terminal,
after `npm login`, with one command that needs no checkout (only Python 3, git, Node and `gh`):

    python3 <(curl -fsSL https://raw.githubusercontent.com/patronus-protect/patronus-security/main/scripts/publish_core_node.py) \\
        --tag vX.Y.Z [--run ID]

(not `curl ... | python3 -`: npm reads the one-time password from standard input, which must stay
the terminal).

It clones the tag, downloads the `core-node-*` addons of the tag's Release run (the newest one whose
Node builds succeeded, or `--run ID`) and publishes; npm prompts for the code of each package. A
release of the npm packages alone has the tag node-vX.Y.Z and takes its addons from core-node.yml.

    python scripts/publish_core_node.py --dry-run DIR

assembles and packs the packages of this checkout from the `ark-core.<platform>.node` files in DIR
without uploading; core-node.yml runs it on every Release run.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Callable

REPO = "patronus-protect/patronus-security"
MAIN_PACKAGE = "@patronus-protect/ark-core"
NODE_TAG = "node-"
# Job names of core-node.yml as the Release workflow calls it (its `core-node` job).
NODE_JOBS = "Build Core Node package"
# npm lists a new version only a few minutes after its publish ("Your package is being processed").
LIST_INTERVAL_S = 15
LIST_TIMEOUT_S = 600


def read(directory: Path) -> dict:
    return json.loads((directory / "package.json").read_text())


def write(directory: Path, manifest: dict) -> None:
    (directory / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")


def output(command: list[str]) -> str:
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout


def create_npm_dirs(node: Path, run: Callable[..., object] = subprocess.run) -> None:
    # The platform packages (npm/<platform>/package.json) come from the napi section of package.json.
    run(["npx", "napi", "create-npm-dir", "-t", "."], cwd=node, check=True)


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


def wait_until_listed(
    names: list[str],
    version: str,
    published: Callable[[str, str], bool] = on_npm,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> list[str]:
    """Ask npm every LIST_INTERVAL_S seconds until it lists `version` of every package or
    LIST_TIMEOUT_S passed; the names it still does not list."""
    start = clock()
    missing = list(names)
    while True:
        missing = [name for name in missing if not published(name, version)]
        waited = clock() - start
        if not missing or waited >= LIST_TIMEOUT_S:
            return missing
        print(f"npm does not list {version} of {', '.join(missing)} yet ({waited:.0f} s)", flush=True)
        sleep(LIST_INTERVAL_S)


def release_run(tag: str, out: Callable[[list[str]], str] = output) -> str:
    """The newest run of `tag` whose Node addon builds all succeeded: of the Release workflow, or of
    core-node.yml for the tag of an npm-only release."""
    workflow, jobs_prefix = ("core-node.yml", "") if tag.startswith(NODE_TAG) else ("release.yml", NODE_JOBS)
    runs = json.loads(out(["gh", "run", "list", "--repo", REPO, "--workflow", workflow,
                           "--branch", tag, "--limit", "20", "--json", "databaseId"]))
    for run in runs:
        run_id = str(run["databaseId"])
        jobs = json.loads(out(["gh", "run", "view", run_id, "--repo", REPO, "--json", "jobs"]))["jobs"]
        node = [job for job in jobs if job["name"].startswith(jobs_prefix)]
        if node and all(job["conclusion"] == "success" for job in node):
            return run_id
    raise ValueError(f"no {workflow} run of {tag} built the Node addons")


def download_addons(run_id: str, directory: Path, out: Callable[[list[str]], str] = output) -> Path:
    """Download the `core-node-*` artifacts of the run and put their `.node` files into one directory."""
    artifacts, addons = directory / "artifacts", directory / "addons"
    out(["gh", "run", "download", run_id, "--repo", REPO, "-p", "core-node-*", "-D", str(artifacts)])
    addons.mkdir()
    for addon in artifacts.glob("*/*.node"):
        shutil.move(str(addon), str(addons / addon.name))
    return addons


def publish_tag(
    tag: str,
    run_id: str | None,
    directory: Path,
    out: Callable[[list[str]], str] = output,
    run: Callable[..., object] = subprocess.run,
    published: Callable[[str, str], bool] = on_npm,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Publish the Node packages of a release tag from the addons of its Release run."""
    try:
        print(f"npm user: {out(['npm', 'whoami']).strip()}")
    except subprocess.CalledProcessError as error:
        raise ValueError("not logged in to npm: run npm login first") from error
    checkout = directory / "repo"
    out(["git", "clone", "--quiet", "--depth", "1", "--branch", tag,
         f"https://github.com/{REPO}.git", str(checkout)])
    node = checkout / "ark-core" / "node"
    version = read(node)["version"]
    if tag.removeprefix(NODE_TAG) != f"v{version}":
        raise ValueError(f"{tag} holds {MAIN_PACKAGE} {version}")
    run_id = run_id or release_run(tag, out)
    print(f"addons from run {run_id}")
    addons = download_addons(run_id, directory, out)
    run(["npm", "ci", "--no-audit", "--no-fund"], cwd=node, check=True)
    create_npm_dirs(node, run)
    packages = assemble(node, addons)
    publish(packages, dry_run=False, published=published, run=run)
    names = [read(package)["name"] for package in packages]
    missing = wait_until_listed(names, version, published, sleep, clock)
    if missing:
        raise ValueError(f"FAILED: after {LIST_TIMEOUT_S // 60} minutes npm does not list {version} of "
                         f"{', '.join(missing)}")
    print(f"OK: npm lists {version} of all {len(names)} packages")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tag", help="publish this release tag, for example v0.2.0 or node-v0.2.1")
    mode.add_argument("--dry-run", type=Path, metavar="ADDONS", help="pack this checkout without uploading")
    parser.add_argument("--run", help="workflow run to take the addons from (default: newest successful)")
    args = parser.parse_args()
    if args.tag:
        with tempfile.TemporaryDirectory(prefix="ark-core-npm-") as directory:
            publish_tag(args.tag, args.run, Path(directory))
    else:
        node = Path(__file__).resolve().parents[1] / "ark-core" / "node"
        create_npm_dirs(node)
        publish(assemble(node, args.dry_run.resolve()), dry_run=True)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"{error}\n{getattr(error, 'stderr', None) or ''}".strip()) from error
