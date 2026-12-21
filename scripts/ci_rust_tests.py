"""Select Cargo targets without running unchanged PII, DLP, threat or feature-independent suites."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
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


# Wrapper test targets that need a service CI does not run; they run on demand only.
# triton_e2e: a real Triton server (ark-api/deploy/l3-triton/e2e.sh).
ON_DEMAND_TESTS = ("triton_e2e",)

# Wrapper test targets that each take most of a CI shard; `--shard` runs each alone.
SLOW_WRAPPER_TESTS = ("shell_threat_handoff", "synchronous_core")

# rust/examples files that are tools rather than user-facing examples, and the job that covers them.
EXAMPLE_TOOLS = {
    "11_l1_pii_dlp_latency": "l1-latency times it; its tests run in rust-wrapper (test = true)",
    "12_l1_pii_fixture_eval": "its tests run in rust-wrapper (test = true)",
    "13_l1_golden_eval": "rust-golden runs it",
}

# Ark Core features whose gated tests CI runs besides the default-feature suite.
FEATURE_VARIANTS = ("wolf", "download")
MOD = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*([;{])")
FN = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)")


def enabled(changes: dict[str, str], name: str) -> bool:
    return changes.get(name) == "true"


def wrapper_test_selected(stem: str, changes: dict[str, str]) -> bool:
    if stem in ON_DEMAND_TESTS:
        return False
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


def gated(attributes: list[str], feature: str) -> bool:
    return any("cfg(" in attribute and f'feature = "{feature}"' in attribute for attribute in attributes)


def implied_features(feature: str, core: Path) -> set[str]:
    """`feature` and every Ark Core feature it turns on, from Cargo.toml."""
    table = tomllib.loads((core / "Cargo.toml").read_text())["features"]
    found, pending = set(), [feature]
    while pending:
        name = pending.pop()
        if name not in found:
            found.add(name)
            pending.extend(entry for entry in table[name] if entry in table)
    return found


def module_path(path: Path, src: Path) -> list[str]:
    parts = list(path.relative_to(src).with_suffix("").parts)
    return parts[:-1] if parts[-1] in ("lib", "mod") else parts


def gated_lib_tests(feature: str, src: Path) -> list[str]:
    """Libtest filters for the unit tests that only exist with `feature`.

    A filter is a module prefix (`wolf::`) for a module gated as a whole, or a test path for a
    gated test function. Relies on rustfmt layout: a `mod name {` closes at its own indentation.
    """
    filters = []
    for path in sorted(src.rglob("*.rs")):
        base = module_path(path, src)
        lines = path.read_text().splitlines()
        if gated([line for line in lines if line.startswith("#![")], feature):
            filters.append("::".join([*base, ""]))
            continue
        scopes: list[tuple[int, str]] = []
        attributes: list[str] = []
        depth = 0
        for line in lines:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if depth or stripped.startswith("#["):
                # Attributes may span lines; collect them until the brackets close.
                if depth:
                    attributes[-1] += stripped
                else:
                    attributes.append(stripped)
                depth += stripped.count("[") - stripped.count("]")
                continue
            if not stripped or stripped.startswith("//"):
                continue
            if stripped == "}" and scopes and scopes[-1][0] == indent:
                scopes.pop()
            names = [*base, *(name for _, name in scopes)]
            if module := MOD.match(line):
                if gated(attributes, feature):
                    filters.append("::".join([*names, module[1], ""]))
                if module[2] == "{":
                    scopes.append((indent, module[1]))
            elif (function := FN.match(line)) and gated(attributes, feature):
                if any(re.search(r"\btest\]$", attribute) for attribute in attributes):
                    filters.append("::".join([*names, function[1]]))
            attributes = []
    return filters


def gated_targets(feature: str, core: Path) -> list[str]:
    """Integration tests and example test targets that compile differently with `feature`."""
    features = implied_features(feature, core)

    def gates(path: Path) -> bool:
        text = path.read_text()
        return any(f'feature = "{name}"' in text for name in features)

    targets = []
    for path in sorted((core / "tests").glob("*.rs")):
        if gates(path):
            targets.extend(["--test", path.stem])
    manifest = tomllib.loads((core / "Cargo.toml").read_text())
    for example in manifest.get("example", []):
        if example.get("test", False) and gates(core / "examples" / f"{example['name']}.rs"):
            targets.extend(["--example", example["name"]])
    return targets


def example_commands(root: Path) -> list[list[str]]:
    """Run every user-facing Rust and Python example end to end; each exits non-zero on a miss."""
    rust = sorted(path.stem for path in (root / "rust" / "examples").glob("*.rs"))
    return [
        *(
            ["cargo", "run", "--locked", "--release", "-p", "patronus-ark", "--example", name]
            for name in rust
            if name not in EXAMPLE_TOOLS
        ),
        *(
            [sys.executable, path.relative_to(root).as_posix()]
            for path in sorted((root / "python" / "examples").glob("*.py"))
        ),
    ]


def plan(group: str, changes: dict[str, str], root: Path = ROOT) -> list[list[str]]:
    core = ["cargo", "test", "--locked", "-p", "patronus-ark-core"]
    wrapper = ["cargo", "test", "--locked", "-p", "patronus-ark"]
    if group == "examples":
        return example_commands(root)
    if group == "core":
        commands = [[*core, "--no-default-features", *domain_skips(changes)]]
        if enabled(changes, "dlp") and not enabled(changes, "core_features"):
            commands.append([
                *core, "--no-default-features", "--features", "test-util", "--lib",
                *domain_skips(changes),
            ])
        return commands
    if group == "core-features":
        # The default-feature run covers everything else, and the core-features job runs every
        # lib test with all features. Each variant builds all targets so nothing stops compiling,
        # then runs only the tests the feature gates.
        commands = []
        for feature in FEATURE_VARIANTS:
            variant = [*core, "--features", feature]
            commands.append([*variant, "--no-run"])
            if filters := gated_lib_tests(feature, root / "ark-core" / "src"):
                commands.append([*variant, "--lib", "--", *filters])
            if targets := gated_targets(feature, root / "ark-core"):
                commands.append([*variant, *targets])
        return commands
    if group == "core-all-features":
        return [[*core, "--all-features", "--lib", *domain_skips(changes)]]
    if group == "clippy":
        packages = []
        for key, package in (
            ("core", "patronus-ark-core"),
            ("wrapper", "patronus-ark"),
            ("wrapper", "patronus-ark-extension-abi"),
            ("wrapper", "patronus-ark-example-extension"),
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


def shard(commands: list[list[str]], index: int, count: int) -> list[list[str]]:
    """Commands of shard `index` (1-based) out of `count` for the wrapper plan.

    Each slow test target gets a shard of its own; the other test targets and commands are dealt
    round-robin over the remaining shards, so the shards together run exactly `commands`.
    """
    if not 1 <= index <= count or count <= len(SLOW_WRAPPER_TESTS):
        raise ValueError(f"invalid shard {index}/{count}: need 1 <= i <= n and n > {len(SLOW_WRAPPER_TESTS)}")
    rest = count - len(SLOW_WRAPPER_TESTS)
    own: list[list[str]] = []
    targets: list[str] = []
    prefix: list[str] = []
    position = 0
    for command in commands:
        if "--test" not in command:
            if len(SLOW_WRAPPER_TESTS) + position % rest + 1 == index:
                own.append(command)
            position += 1
            continue
        prefix = command[:command.index("--test")]
        for name in command[command.index("--test") + 1::2]:
            if name in SLOW_WRAPPER_TESTS:
                slot = SLOW_WRAPPER_TESTS.index(name)
            else:
                slot = len(SLOW_WRAPPER_TESTS) + position % rest
                position += 1
            if slot + 1 == index:
                targets.extend(["--test", name])
    return [*own, [*prefix, *targets]] if targets else own


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "group", choices=("core", "core-features", "core-all-features", "wrapper", "clippy", "golden", "examples")
    )
    parser.add_argument("--shard", help="run shard i/n of the wrapper plan")
    args = parser.parse_args()
    changes = json.loads(os.environ["CI_RUST_CHANGES"])
    # The golden eval reads its fixtures relative to rust/.
    cwd = ROOT / "rust" if args.group == "golden" else ROOT
    commands = plan(args.group, changes)
    if args.shard:
        if args.group != "wrapper":
            parser.error("--shard applies to the wrapper group only")
        index, count = (int(part) for part in args.shard.split("/"))
        commands = shard(commands, index, count)
    for command in commands:
        print(shlex.join(command), flush=True)
        subprocess.run(command, cwd=cwd, check=True)


if __name__ == "__main__":
    main()
