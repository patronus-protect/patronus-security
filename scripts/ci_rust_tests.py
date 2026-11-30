"""Select Cargo targets without running unchanged PII, DLP or threat suites."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[1]
DOMAINS = ("pii", "dlp", "threat")
# Wrapper tests named after PII or DLP exercise only that domain.
EXCLUSIVE_PREFIXES = ("pii", "dlp")
# Wrapper tests a domain change runs besides the shared set: they read the domain's benchmark
# data or scan its categories. Threat tests stay in the shared set as well.
THREAT_PREFIXES = ("threat", "injection")
DOMAIN_TESTS = {
    # Reads the injection, pii_l1 and dlp_l1 benchmarks; checks L1 model parity on threat classes.
    "synchronous_core": {"pii", "dlp", "threat"},
    "governance_attack_regressions": {"threat"},
    "native_detectors": {"threat"},
    "patronus_cli_regressions": {"threat"},
    "pipeline_routing": {"threat"},
    "pipeline_units": {"threat"},
    "shell_threat_handoff": {"threat"},
    "skillspector_injection_l1": {"threat"},
    "unified_l3": {"threat"},
}


def enabled(changes: dict[str, str], name: str) -> bool:
    return changes.get(name) == "true"


def wrapper_test_selected(stem: str, changes: dict[str, str]) -> bool:
    exclusive = next((name for name in EXCLUSIVE_PREFIXES if stem.startswith(name)), None)
    if exclusive:
        return enabled(changes, exclusive)
    domains = {"threat"} if stem.startswith(THREAT_PREFIXES) else DOMAIN_TESTS.get(stem, set())
    return enabled(changes, "wrapper_base") or any(enabled(changes, domain) for domain in domains)


def domain_skips(changes: dict[str, str]) -> list[str]:
    args = []
    for domain in ("pii", "dlp"):
        if not enabled(changes, domain):
            args.extend(["--skip", f"detectors::{domain}::"])
    return ["--", *args] if args else []


def plan(group: str, changes: dict[str, str], root: Path = ROOT) -> list[list[str]]:
    core = ["cargo", "test", "--locked", "-p", "patronus-ark-core"]
    wrapper = ["cargo", "test", "--locked", "-p", "patronus-ark"]
    if group == "core":
        commands = [[*core, "--no-default-features", *domain_skips(changes)]]
        if enabled(changes, "dlp") and not enabled(changes, "core_features"):
            commands.append([
                *core, "--no-default-features", "--features", "test-util", "--lib",
                *domain_skips(changes),
            ])
        return commands
    if group == "core-features":
        return [[*core, "--features", feature, *domain_skips(changes)] for feature in ("wolf", "download")]
    if group == "core-all-features":
        return [[*core, "--all-features", "--lib", *domain_skips(changes)]]
    if group == "clippy":
        packages = []
        for key, package in (
            ("core", "patronus-ark-core"),
            ("wrapper", "patronus-ark"),
            ("api", "ark-api"),
            ("coordinator", "ark-coordinator"),
            ("protocol", "ark-distributed-protocol"),
            ("bindings", "patronus-ark-python"),
        ):
            if enabled(changes, key):
                packages.extend(["-p", package])
        if enabled(changes, "core") or enabled(changes, "bindings"):
            packages.extend(["-p", "patronus-ark-core-python"])
        return [["cargo", "clippy", "--locked", *packages, "--all-targets", "--", "-D", "warnings"]] if packages else []
    if group == "golden":
        suites = [domain for domain in DOMAINS if enabled(changes, domain)]
        return [["cargo", "run", "--locked", "--example", "13_l1_golden_eval", "--", *suites]] if suites else []
    if group != "wrapper":
        raise ValueError(f"unknown group: {group}")

    commands = []
    if enabled(changes, "wrapper_base"):
        # Preserve all non-domain targets, including binaries, examples and doctests.
        commands.extend([
            [*wrapper, "--lib", "--bins"],
            [*wrapper, "--examples", "--no-run"],
            [*wrapper, "--doc"],
        ])
    elif enabled(changes, "threat"):
        # The pipeline unit tests cover the threat and injection L1 wiring.
        commands.append([*wrapper, "--lib"])
    targets = []
    for path in sorted((root / "rust" / "tests").glob("*.rs")):
        if wrapper_test_selected(path.stem, changes):
            targets.extend(["--test", path.stem])
    if targets:
        commands.append([*wrapper, *targets])
    manifest = tomllib.loads((root / "rust" / "Cargo.toml").read_text())
    for example in manifest.get("example", []):
        if example.get("test", False):
            domain = next((name for name in ("pii", "dlp") if name in example["name"]), None)
            if enabled(changes, domain or "wrapper_base"):
                commands.append([*wrapper, "--example", example["name"]])
    return commands


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=("core", "core-features", "core-all-features", "wrapper", "clippy", "golden"))
    args = parser.parse_args()
    changes = json.loads(os.environ["CI_RUST_CHANGES"])
    # The golden eval reads its fixtures relative to rust/.
    cwd = ROOT / "rust" if args.group == "golden" else ROOT
    for command in plan(args.group, changes):
        print(shlex.join(command), flush=True)
        subprocess.run(command, cwd=cwd, check=True)


if __name__ == "__main__":
    main()
