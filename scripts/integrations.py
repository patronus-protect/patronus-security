#!/usr/bin/env python3
"""Show and raise the Ark Core version that the packages under integrations/ require.

    python scripts/integrations.py status
    python scripts/integrations.py bump --core X.Y.Z [--only pi,mastra] [--pr]
    python scripts/integrations.py publish [--only pi,mastra] [--dry-run]

`status` lists each package with its own version, the Core version it requires and whether that is
behind the newest one on PyPI or npm. `bump` raises the required Core version in the manifests, the
Open WebUI filters and the READMEs; a package whose current version is already published also gets the
next patch version and a changelog entry. It refuses a Core version the registries do not have.
`--pr` commits the change to a branch of its own and opens the pull request (needs `gh`).

`publish` releases what is on `main`, from a fresh clone, so the state of this checkout does not matter.
`--dry-run` packs this checkout, so that a pull request is tested as it is.
First start the workflow `integrations-published-core.yml` on `main`: it tests the packages with the published Core.
It starts the PyPI workflows, publishes to npm (run `npm login` first; npm asks for the one-time password
of each package) and skips versions that are already published, so a stopped run can be repeated.
LM Studio Hub cannot be asked what it has: that plugin is pushed only with `--only lm-studio` (run
`lms login` first). openwebui.com has no publishing API; the files to paste there are listed.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.error
import urllib.request

from publish_core_node import MAIN_PACKAGE as NPM_CORE, REPO, on_npm, publish as publish_npm, wait_until_listed

ROOT = Path(__file__).resolve().parents[1]
PYPI_CORE = "patronus-ark-core"
CORE = re.compile(rf'({PYPI_CORE}>=|"{re.escape(NPM_CORE)}": "\^)(\d+\.\d+\.\d+)')
VERSION = re.compile(r'^(\s*"version": "|version = "|version: )(\d+\.\d+\.\d+)', re.M)
NAME = re.compile(r'^(?:\s*"name": "|name = ")([^"]+)"', re.M)
MANIFESTS = ("pyproject.toml", "package.json", "patronus_*.py")


@dataclass(frozen=True)
class Package:
    folder: str
    path: Path
    name: str
    version: str
    core: str

    @property
    def registry(self) -> str | None:
        """Where the package itself is published; LM Studio Hub and openwebui.com cannot be asked."""
        if self.path.suffix == ".toml":
            return "pypi"
        return "npm" if self.name.startswith("@patronus-protect/") else None


def parts(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def packages(root: Path = ROOT, only: set[str] | None = None) -> list[Package]:
    """Every manifest or filter under integrations/ that requires Ark Core."""
    found = []
    base = root / "integrations"
    for path in sorted(p for pattern in MANIFESTS for p in base.rglob(pattern)):
        folder, text = path.relative_to(base).parts[0], path.read_text()
        core, version = CORE.search(text), VERSION.search(text)
        if "node_modules" in path.parts or not core or not version or (only and folder not in only):
            continue
        name = NAME.search(text)
        found.append(Package(folder, path, name[1] if name and path.suffix != ".py" else path.stem, version[2], core[2]))
    missing = (only or set()) - {p.folder for p in found}
    if missing:
        raise SystemExit(f"no integration requires Ark Core in: {', '.join(sorted(missing))}")
    return found


def pypi(name: str, version: str | None = None) -> str | None:
    """The version of `name` on PyPI (the newest one, unless given), or None."""
    url = "/".join(filter(None, ("https://pypi.org/pypi", name, version, "json")))
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return json.load(response)["info"]["version"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def published(name: str, version: str, registry: str) -> bool:
    return on_npm(name, version) if registry == "npm" else pypi(name, version) is not None


def next_patch(version: str) -> str:
    major, minor, patch = parts(version)
    return f"{major}.{minor}.{patch + 1}"


def raised(text: str, core: str) -> str:
    return CORE.sub(lambda m: m[1] + core if parts(m[2]) < parts(core) else m[0], text)


def add_changelog(path: Path, version: str, core: str) -> None:
    text = path.read_text()
    first = text.index("## ")
    title = f"[{version}]" if text.startswith("## [", first) else version
    # What is listed as unreleased comes out with this version.
    unreleased = re.match(r"## \[?Unreleased\]?\n\n", text[first:])
    rest = text[first + unreleased.end():] if unreleased else f"\n{text[first:]}"
    path.write_text(f"{text[:first]}## {title}\n\n- Requires Ark Core {core} or newer.\n{rest}")


def bump(core: str, root: Path = ROOT, only: set[str] | None = None, is_published=published, run=subprocess.run) -> list[str]:
    """Raise the required Core version to `core`; one line per changed package."""
    selected = packages(root, only)
    behind = [p for p in selected if parts(p.core) < parts(core)]
    for name, registry in ((PYPI_CORE, "pypi"), (NPM_CORE, "npm")):
        if any((p.path.name == "package.json") == (registry == "npm") for p in behind) and not is_published(name, core, registry):
            raise SystemExit(f"{name} {core} is not on {registry}")
    lines = []
    for package in behind:
        text, version = raised(package.path.read_text(), core), package.version
        if package.registry is None or is_published(package.name, version, package.registry):
            version = next_patch(version)
            text = VERSION.sub(lambda m: m[1] + version, text, count=1)
            changelog = package.path.with_name("CHANGELOG.md")
            if changelog.exists():
                add_changelog(changelog, version, core)
        package.path.write_text(text)
        if package.path.with_name("npm-shrinkwrap.json").exists():
            run(["npm", "install", "--package-lock-only", "--no-audit", "--no-fund"], cwd=package.path.parent, check=True)
        lines.append(f"{package.name} {package.version} -> {version}: Ark Core {package.core} -> {core}")
        for readme in {package.path.with_name("README.md"), package.path.parents[1] / "README.md"}:
            if readme.exists():
                readme.write_text(raised(readme.read_text(), core))
    return lines


def open_pr(core: str, lines: list[str], run=subprocess.run) -> None:
    title = f"Integrations: require Ark Core {core}"
    body = "Raised with `scripts/integrations.py bump`:\n\n" + "\n".join(f"- {line}" for line in lines)
    for command in (
        ["git", "switch", "-c", f"integrations-core-{core}"],
        ["git", "commit", "-m", title, "--", "integrations"],
        ["git", "push", "-u", "origin", f"integrations-core-{core}"],
        ["gh", "pr", "create", "--title", title, "--body", body],
    ):
        run(command, cwd=ROOT, check=True)


def publish(root: Path, only: set[str] | None = None, dry_run: bool = False, is_published=published,
            run=subprocess.run, wait=wait_until_listed) -> None:
    """Publish every selected package of the checkout `root` whose version its registry does not have."""
    selected = packages(root, only)
    due = [p for p in selected if p.registry and not is_published(p.name, p.version, p.registry)]
    for package in selected:
        if package.registry and package not in due:
            print(f"{package.name} {package.version} is already published")
    npm = [p for p in due if p.registry == "npm"]
    if npm and not dry_run and run(["npm", "whoami"]).returncode:
        raise SystemExit("not logged in to npm: run npm login first")
    for folder in sorted({p.folder for p in due if p.registry == "pypi"}):
        # PyPI trusts the workflow named after the folder; it tests, builds and uploads.
        command = ["gh", "workflow", "run", f"{folder}.yml", "--repo", REPO, "--ref", "main", "-f", "publish=true"]
        print(" ".join(command), flush=True)
        if not dry_run:
            run(command, check=True)
            print(f"  result: https://github.com/{REPO}/actions/workflows/{folder}.yml")
    for folder in sorted({p.folder for p in npm}):
        run(["npm", "install", "--no-audit", "--no-fund"], cwd=root / "integrations" / folder, check=True)
    publish_npm([p.path.parent for p in npm], dry_run, published=lambda *_: False, run=run)
    unlisted = [] if dry_run else [p.name for p in npm if wait([p.name], p.version)]
    if unlisted:
        raise SystemExit(f"FAILED: npm does not list the new version of {', '.join(unlisted)}")
    for package in selected:
        if package.path.suffix == ".py":
            print(f"paste into openwebui.com by hand: {package.path.relative_to(root)} {package.version}")
        elif package.registry is None and package.folder in (only or ()):
            print(f"{package.name}: lms push -y", flush=True)
            if not dry_run:
                run(["lms", "push", "-y"], cwd=package.path.parent, check=True)
        elif package.registry is None:
            print(f"{package.name} is pushed only with --only {package.folder}")


def publish_main(only: set[str] | None, dry_run: bool) -> None:
    if dry_run:
        publish(ROOT, only, dry_run)
        return
    with tempfile.TemporaryDirectory(prefix="ark-integrations-") as directory:
        root = Path(directory) / "repo"
        subprocess.run(["git", "clone", "--quiet", "--depth", "1", "--branch", "main",
                        f"https://github.com/{REPO}.git", str(root)], check=True)
        publish(root, only)


def status() -> None:
    newest = {"pypi": pypi(PYPI_CORE), "npm": subprocess.check_output(["npm", "view", NPM_CORE, "version"], text=True).strip()}
    print(f"Newest Ark Core: {newest['pypi']} on PyPI, {newest['npm']} on npm\n")
    for p in packages():
        latest = newest["npm" if p.path.name == "package.json" else "pypi"]
        behind = "behind" if parts(p.core) < parts(latest) else "current"
        own = "unknown" if p.registry is None else "published" if published(p.name, p.version, p.registry) else "not published"
        print(f"{p.name:36} {p.version:8} {own:14} Ark Core >= {p.core:8} {behind}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="what each package requires and what is behind")
    raise_core = commands.add_parser("bump", help="raise the required Ark Core version")
    raise_core.add_argument("--core", required=True, metavar="X.Y.Z", help="the published Ark Core version to require")
    raise_core.add_argument("--pr", action="store_true", help="commit to a new branch and open the pull request")
    release = commands.add_parser("publish", help="publish what is on main and not in the registries yet")
    release.add_argument("--dry-run", action="store_true", help="pack and show everything, upload nothing")
    for command in (raise_core, release):
        command.add_argument("--only", type=lambda v: set(v.split(",")), help="folders under integrations/, comma-separated")
    args = parser.parse_args()
    if args.command == "status":
        return status()
    if args.command == "publish":
        return publish_main(args.only, args.dry_run)
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.core):
        parser.error(f"not a version: {args.core}")
    if args.pr and subprocess.check_output(["git", "status", "--porcelain", "-uno"], cwd=ROOT):
        raise SystemExit("commit or stash your changes first")
    lines = bump(args.core, only=args.only)
    print("\n".join(lines) or f"every selected package already requires Ark Core {args.core}")
    if args.pr and lines:
        open_pr(args.core, lines)


if __name__ == "__main__":
    main()
