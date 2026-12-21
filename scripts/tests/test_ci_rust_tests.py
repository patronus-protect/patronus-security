"""Check CI dependency routing and Cargo target coverage without compiling models."""
from fnmatch import fnmatchcase
import importlib.util
import json
from pathlib import Path
import re
import tomllib

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ci_rust_tests", ROOT / "scripts/ci_rust_tests.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
WORKFLOW = yaml.load((ROOT / ".github/workflows/ci.yml").read_text(), Loader=yaml.BaseLoader)
RELEASE = yaml.load((ROOT / ".github/workflows/release.yml").read_text(), Loader=yaml.BaseLoader)
FILTERS = yaml.safe_load((ROOT / ".github/ci-paths.yml").read_text())


def flatten(patterns):
    # paths-filter flattens the nested lists that YAML anchors (*not_threat) insert.
    for pattern in patterns:
        yield from flatten(pattern) if isinstance(pattern, list) else [pattern]


def route(*paths):
    # The filter file uses literal paths, * and **; exclusions veto positive matches.
    def matches(path, pattern):
        return fnmatchcase(path, pattern) or (pattern.startswith("**/") and fnmatchcase(path, pattern[3:]))

    flags = {}
    for name, nested in FILTERS.items():
        patterns = list(flatten(nested))
        positive = [p for p in patterns if not p.startswith("!")]
        negative = [p[1:] for p in patterns if p.startswith("!")]
        flags[name] = any(
            any(matches(path, p) for p in positive) and not any(matches(path, p) for p in negative)
            for path in paths
        )
    outputs = {}
    for name, expression in WORKFLOW["jobs"]["changes"]["outputs"].items():
        inputs = re.findall(r"steps\.scope\.outputs\.(\w+) == 'true'", expression)
        assert inputs, expression
        outputs[name] = "true" if any(flags[key] for key in inputs) else "false"
    return outputs


def targets(commands):
    return {command[i + 1] for command in commands for i, value in enumerate(command) if value == "--test"}


@pytest.mark.parametrize("path,pii,dlp,threat", [
    ("ark-core/src/detectors/pii/de.rs", True, False, False),
    ("ark-core/src/detectors/dlp/rules/credentials.rs", False, True, False),
    ("python/patronus_ark/benchmark_data/pii_l1.jsonl", True, False, False),
    ("python/patronus_ark/benchmark_data/dlp_l1.jsonl", False, True, False),
    ("rust/tests/pii_l1.rs", True, False, False),
    ("rust/tests/dlp_score_model.rs", False, True, False),
    ("rust/tests/fixtures/dlp_synth_vectors.json", False, True, False),
    ("ark-core/src/detectors/pii/context.rs", True, True, False),
    ("ark-core/src/detectors/pii/score.rs", True, True, False),
    ("ark-core/src/detectors/threat/rules.json", False, False, True),
    ("ark-core/src/detectors/threat/toxic_lexicon.rs", False, False, True),
    ("ark-core/src/detectors/injection/rules/ark_native_71ff48e.json", False, False, True),
    ("ark-core/src/detectors/injection/signal.rs", False, False, True),
    ("ark-core/src/injection_l1.rs", False, False, True),
    ("ark-core/src/detectors/anchor_lexicons/toxic_language.json", False, False, True),
    ("python/patronus_ark/benchmark_data/threat_l1.jsonl", False, False, True),
    ("python/patronus_ark/benchmark_data/injection.jsonl", False, False, True),
    ("rust/tests/threat_l1.rs", False, False, True),
    ("rust/tests/injection_rule_catalog.rs", False, False, True),
    ("rust/tests/fixtures/threat_l1_bilingual.json", False, False, True),
    # DLP secret_transfer and sensitive_material call the threat native_requests.
    ("ark-core/src/detectors/threat/mod.rs", False, True, True),
    # Prepared text, anchors, evidence and scanner are shared by every domain.
    ("ark-core/src/threat/prepared.rs", True, True, True),
    ("ark-core/src/threat/patterns.rs", True, True, True),
    ("ark-core/src/detectors/anchor_gate.rs", True, True, True),
    ("ark-core/src/detectors/evidence.rs", True, True, True),
    ("ark-core/src/detectors/word_boundary.rs", True, True, True),
    ("ark-core/src/detectors/anchor_lexicons/context.json", True, True, True),
    ("ark-core/src/scanner.rs", True, True, True),
    ("ark-core/src/normalization.rs", True, True, True),
    ("ark-core/src/detectors/validators/mod.rs", True, True, True),
    ("rust/src/pipeline/security.rs", True, True, True),
    ("rust/examples/13_l1_golden_eval.rs", True, True, True),
    ("Cargo.lock", True, True, True),
    ("Cargo.toml", True, True, True),
    ("ark-api/src/main.rs", False, False, False),
    ("ark-coordinator/src/main.rs", False, False, False),
    ("ark-distributed-protocol/src/lib.rs", False, False, False),
    ("ark-core/src/wolf.rs", False, False, False),
    ("README.md", False, False, False),
    ("scripts/generate_docs.py", False, False, False),
    ("research/l1-threat/taxonomy.yaml", False, False, False),
])
def test_domain_dependencies(path, pii, dlp, threat):
    flags = route(path)
    assert (flags["pii"] == "true") is pii
    assert (flags["dlp"] == "true") is dlp
    assert (flags["threat"] == "true") is threat


def domain_targets(*domains):
    return {
        p.stem for p in (ROOT / "rust/tests").glob("*.rs")
        if p.stem.startswith(MODULE.EXCLUSIVE_PREFIXES) and p.stem.startswith(domains)
        or set(domains) & MODULE.DOMAIN_TESTS.get(p.stem, set())
        or "threat" in domains and p.stem.startswith(MODULE.THREAT_PREFIXES)
    }


def test_pii_fixture_selects_only_pii_targets_and_example_tests():
    flags = route("python/patronus_ark/benchmark_data/pii_l1.jsonl")
    commands = MODULE.plan("wrapper", flags)
    selected = targets(commands)
    assert selected == {p.stem for p in (ROOT / "rust/tests").glob("pii*.rs")} | {"synchronous_core"}
    assert selected == domain_targets("pii")
    assert any(command[-2:] == ["--example", "12_l1_pii_fixture_eval"] for command in commands)
    assert not any("--lib" in command or "--bins" in command for command in commands)
    assert flags["core_features"] == "false"


def test_dlp_fixture_selects_only_dlp_targets():
    flags = route("python/patronus_ark/benchmark_data/dlp_l1.jsonl")
    commands = MODULE.plan("wrapper", flags)
    assert targets(commands) == {p.stem for p in (ROOT / "rust/tests").glob("dlp*.rs")} | {"synchronous_core"}
    assert len(commands) == 1


@pytest.mark.parametrize("path", [
    "ark-core/src/detectors/threat/rules.json",
    "ark-core/src/detectors/injection/rules/source_derived_coverage_0_1_6.json",
    "ark-core/src/detectors/anchor_lexicons/jailbreak.json",
    "python/patronus_ark/benchmark_data/threat_l1.jsonl",
    "rust/tests/threat_l1.rs",
])
def test_threat_only_change_runs_threat_suites_only(path):
    flags = route(path)
    assert flags["rust"] == flags["core"] == flags["threat"] == flags["wrapper"] == "true"
    for key in ("pii", "dlp", "wrapper_base", "core_features", "api", "coordinator", "protocol", "bindings", "licenses"):
        assert flags[key] == "false", key
    (core,) = MODULE.plan("core", flags)
    assert core[core.index("--"):] == ["--", "--skip", "detectors::pii::", "--skip", "detectors::dlp::"]
    wrapper = MODULE.plan("wrapper", flags)
    selected = targets(wrapper)
    assert selected == domain_targets("threat")
    assert {"threat_l1", "injection_rule_catalog", "shell_threat_handoff", "synchronous_core"} <= selected
    assert not any(stem.startswith(("pii", "dlp")) for stem in selected)
    assert not {"hf_e2e", "shell_risk_parity", "ntdb_joint_v3_e2e", "assets_manifest"} & selected
    assert ["cargo", "test", "--locked", "-p", "patronus-ark", "--lib"] in wrapper
    assert not any("--bins" in command or "--doc" in command or "--example" in command for command in wrapper)
    assert MODULE.plan("golden", flags) == [
        ["cargo", "run", "--locked", "--example", "13_l1_golden_eval", "--", "threat"],
    ]
    (clippy,) = MODULE.plan("clippy", flags)
    packages = {clippy[i + 1] for i, value in enumerate(clippy) if value == "-p"}
    assert packages == {
        "patronus-ark-core", "patronus-ark", "patronus-ark-extension-abi",
        "patronus-ark-example-extension", "patronus-ark-core-python",
    }


def ci_targets():
    """Every Ark integration test target but the on-demand ones."""
    return {p.stem for p in (ROOT / "rust/tests").glob("*.rs")} - set(MODULE.ON_DEMAND_TESTS)


def test_on_demand_targets_never_run_in_ci():
    # The Triton end-to-end tests need a real Triton server: e2e.sh runs them on demand.
    assert "triton_e2e" in MODULE.ON_DEMAND_TESTS
    for name in MODULE.ON_DEMAND_TESTS:
        assert (ROOT / "rust/tests" / f"{name}.rs").is_file()


def test_threat_mod_also_runs_dlp_that_reuses_it():
    flags = route("ark-core/src/detectors/threat/mod.rs")
    assert flags["wrapper_base"] == flags["pii"] == "false"
    assert MODULE.plan("golden", flags)[0][-2:] == ["dlp", "threat"]
    assert domain_targets("dlp", "threat") == targets(MODULE.plan("wrapper", flags))


@pytest.mark.parametrize("path,suites", [
    ("ark-core/src/detectors/pii/de.rs", ["pii"]),
    ("python/patronus_ark/benchmark_data/dlp_l1.jsonl", ["dlp"]),
    ("ark-core/src/detectors/pii/context.rs", ["pii", "dlp"]),
    ("ark-core/src/detectors/threat/rules.json", ["threat"]),
    ("ark-core/src/detectors/anchor_gate.rs", ["pii", "dlp", "threat"]),
    ("Cargo.lock", ["pii", "dlp", "threat"]),
])
def test_golden_eval_runs_only_affected_suites(path, suites):
    assert MODULE.plan("golden", route(path)) == [
        ["cargo", "run", "--locked", "--example", "13_l1_golden_eval", "--", *suites],
    ]


def test_golden_eval_is_skipped_without_a_domain_change():
    assert MODULE.plan("golden", route("ark-coordinator/src/main.rs")) == []


@pytest.mark.parametrize("path", [
    "ark-core/src/wolf.rs", "ark-core/src/detectors/mcp/mod.rs", "rust/src/ml/mod.rs", "ark-core/tests/warmup.rs",
])
def test_non_domain_changes_keep_threat_tests_in_the_shared_set(path):
    flags = route(path)
    assert flags["threat"] == "false" and flags["wrapper_base"] == "true"
    selected = targets(MODULE.plan("wrapper", flags))
    assert domain_targets("threat") <= selected
    assert not any(stem.startswith(("pii", "dlp")) for stem in selected)


def test_shared_changes_preserve_all_previous_target_types():
    flags = route("Cargo.lock")
    commands = MODULE.plan("wrapper", flags)
    assert targets(commands) == ci_targets()
    for target in ("--lib", "--bins", "--examples", "--doc"):
        assert any(target in command for command in commands)
    examples = tomllib.loads((ROOT / "rust/Cargo.toml").read_text()).get("example", [])
    expected = {example["name"] for example in examples if example.get("test", False)}
    actual = {command[command.index("--example") + 1] for command in commands if "--example" in command}
    assert actual == expected
    assert all("--locked" in command for command in commands)


def test_core_pii_change_skips_unchanged_dlp_units_and_feature_matrix():
    flags = route("ark-core/src/detectors/pii/de.rs")
    (command,) = MODULE.plan("core", flags)
    assert command[-3:] == ["--", "--skip", "detectors::dlp::"]
    assert "detectors::pii::" not in command
    assert flags["core_features"] == "false"


def test_dlp_only_change_still_checks_test_util_feature():
    flags = route("ark-core/src/detectors/dlp/rules/credentials.rs")
    commands = MODULE.plan("core", flags)
    assert any(command[command.index("--features") + 1] == "test-util" for command in commands if "--features" in command)
    assert all("detectors::pii::" in command for command in commands)
    assert flags["core_features"] == "false"


CORE_TEST = ["cargo", "test", "--locked", "-p", "patronus-ark-core"]


def variant_commands(commands, feature):
    return [command[len(CORE_TEST) + 2:] for command in commands if command[len(CORE_TEST):len(CORE_TEST) + 2] == ["--features", feature]]


def lib_filters(commands):
    (command,) = [command for command in commands if "--lib" in command]
    return command[command.index("--") + 1:]


def test_feature_variants_build_all_targets_and_run_only_gated_tests():
    flags = route("ark-core/src/wolf.rs")
    assert flags["core_features"] == "true"
    commands = MODULE.plan("core-features", flags)
    assert all(command[:len(CORE_TEST)] == CORE_TEST for command in commands)
    assert sum(len(variant_commands(commands, feature)) for feature in ("wolf", "download")) == len(commands)
    gated_targets = ["--test", "text_classifier", "--test", "warmup", "--test", "wolf_profiles",
                     "--test", "wolf_runtime", "--example", "threat_cascade"]
    for feature in ("wolf", "download"):
        variant = variant_commands(commands, feature)
        # A full build with the feature first, so every target still compiles.
        assert variant[0] == ["--no-run"]
        # The Husky and Cat release tests in `blocks` download their blocks.
        blocks = ["--test", "blocks"] if feature == "download" else []
        assert variant[2] == [*blocks, *gated_targets]
    assert {
        "wolf::", "ml::", "onnx::", "model_assets::", "assets::", "warmup::cache::", "control::deadline::",
        "scanner::config_tests::wolf_takes_its_windows_and_bundle_from_the_one_config",
        "warmup::tests::each_wolf_model_has_its_own_bundle_dir",
    } <= set(lib_filters(variant_commands(commands, "wolf")))
    assert {
        "assets::download::", "warmup::cache::tests::",
        "model_assets::tests::marking_current_writes_the_pin_atomically",
        "warmup::tests::the_cache_root_follows_xdg_and_falls_back_to_home",
    } <= set(lib_filters(variant_commands(commands, "download")))
    # The 3-OS core-features job still runs every lib test with all features.
    assert MODULE.plan("core-all-features", flags) == [
        [*CORE_TEST, "--all-features", "--lib", *MODULE.domain_skips(flags)],
    ]


def gated_items(text, feature):
    """Names of the mods and test fns right after a cfg attribute naming `feature`."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not (line.lstrip().startswith("#[cfg(") and f'feature = "{feature}"' in line):
            continue
        rest = lines[index + 1:]
        item = next(other for other in rest if not other.lstrip().startswith(("#[", "//", ")")) and other.strip())
        before = len(lines[:index]) - next(
            (i for i, other in enumerate(reversed(lines[:index])) if not other.lstrip().startswith("#[")), index
        )
        attributes = lines[before:index + 1 + rest.index(item)]
        if match := re.match(r"\s*(?:pub(?:\(\w+\))? )?mod (\w+)", item):
            yield match[1] + "::"
        elif "#[test]" in "".join(attributes) and (match := re.match(r"\s*fn (\w+)", item)):
            yield "::" + match[1]


@pytest.mark.parametrize("feature", ["wolf", "download"])
def test_every_feature_gated_test_is_in_the_feature_plan(feature):
    # Guard: a new #[cfg(feature = ...)] test module, test fn or test file must land in the plan.
    commands = variant_commands(MODULE.plan("core-features", route("ark-core/src/wolf.rs")), feature)
    filters = lib_filters(commands)
    core = ROOT / "ark-core"
    for path in (core / "src").rglob("*.rs"):
        text = path.read_text()
        if any(line.startswith("#![cfg(") and f'feature = "{feature}"' in line for line in text.splitlines()):
            assert any(f.endswith(f"{path.stem}::") for f in filters), path
        for item in gated_items(text, feature):
            matches = [f for f in filters if f.endswith(item) or ("::" + f).endswith("::" + item)]
            assert matches, (path, item)
    features = {feature} | ({"wolf"} if feature == "download" else set())
    for path in list((core / "tests").glob("*.rs")) + list((core / "examples").glob("*.rs")):
        if any(f'feature = "{name}"' in path.read_text() for name in features):
            assert path.stem in commands[-1] or path.parent.name == "examples" and not any(
                example["name"] == path.stem and example.get("test", False)
                for example in tomllib.loads((core / "Cargo.toml").read_text())["example"]
            ), path


def test_ark_core_has_no_doctests_that_the_feature_plan_would_skip():
    # The feature variants run no --doc pass; add one to the plan if Ark Core gains doctests.
    for path in (ROOT / "ark-core/src").rglob("*.rs"):
        assert not re.search(r"^\s*//[/!].*```", path.read_text(), re.M), path


def test_feature_plan_derives_gated_items_from_sources(tmp_path):
    core = tmp_path / "ark-core"
    (core / "src" / "extra").mkdir(parents=True)
    (core / "tests").mkdir()
    (core / "examples").mkdir()
    (core / "Cargo.toml").write_text(
        '[features]\nwolf = ["dep:ort"]\ndownload = ["wolf", "dep:ureq"]\n'
        '[[example]]\nname = "runs"\ntest = true\n[[example]]\nname = "builds"\n'
    )
    (core / "src" / "lib.rs").write_text(
        'pub mod plain;\n#[cfg(feature = "wolf")]\n#[doc(hidden)]\npub mod model;\nmod extra;\n'
    )
    (core / "src" / "extra" / "mod.rs").write_text("\n".join([
        "#[cfg(test)]",
        "mod tests {",
        "    #[test]",
        "    fn plain() {}",
        "    #[cfg(feature = \"download\")]",
        "    #[test]",
        "    fn fetches() {}",
        "    #[test]",
        "    #[cfg(all(",
        "        feature = \"wolf\",",
        "        unix",
        "    ))]",
        "    fn loads() {}",
        "    #[cfg(feature = \"wolf\")]",
        "    fn helper() {}",
        "}",
        "#[cfg(all(test, feature = \"download\"))]",
        "mod download_tests {}",
    ]))
    (core / "src" / "inner.rs").write_text('#![cfg(feature = "download")]\n#[test]\nfn t() {}\n')
    (core / "tests" / "gated.rs").write_text('#![cfg(feature = "wolf")]\n')
    (core / "tests" / "plain.rs").write_text("#[test]\nfn t() {}\n")
    (core / "examples" / "runs.rs").write_text('#[cfg(feature = "wolf")]\nfn f() {}\n')
    (core / "examples" / "builds.rs").write_text('#[cfg(feature = "download")]\nfn f() {}\n')
    commands = MODULE.plan("core-features", {}, root=tmp_path)
    assert commands == [
        [*CORE_TEST, "--features", "wolf", "--no-run"],
        [*CORE_TEST, "--features", "wolf", "--lib", "--", "extra::tests::loads", "model::"],
        [*CORE_TEST, "--features", "wolf", "--test", "gated", "--example", "runs"],
        [*CORE_TEST, "--features", "download", "--no-run"],
        [*CORE_TEST, "--features", "download", "--lib", "--",
         "extra::tests::fetches", "extra::download_tests::", "inner::"],
        # download turns wolf on, so the wolf-gated targets run with it as well.
        [*CORE_TEST, "--features", "download", "--test", "gated", "--example", "runs"],
    ]


def test_coordinator_change_does_not_build_other_crates_or_models():
    flags = route("ark-coordinator/src/main.rs")
    (command,) = MODULE.plan("clippy", flags)
    assert command[command.index("-p") + 1] == "ark-coordinator"
    assert command.count("-p") == 1
    for key in ("core", "core_features", "wrapper", "api", "protocol", "python"):
        assert flags[key] == "false"


def test_api_change_keeps_api_and_entrypoint_validation_only():
    flags = route("ark-api/src/main.rs")
    assert flags["api"] == flags["python"] == "true"
    for key in ("core", "core_features", "wrapper", "coordinator", "protocol"):
        assert flags[key] == "false"


@pytest.mark.parametrize("path", sorted(
    str(path.relative_to(ROOT))
    for path in (ROOT / "ark-api/deploy/l3-triton").iterdir()
    if path.suffix in {".pbtxt", ".sh"}
))
def test_triton_deployment_changes_run_the_ark_tests_that_read_it(path):
    # Ark's lib tests read these files by relative path (the models' queue bounds, the model
    # name the worker asks for), so a change to them alone runs those tests.
    flags = route(path)
    assert flags["wrapper"] == flags["wrapper_base"] == "true"
    assert ["cargo", "test", "--locked", "-p", "patronus-ark", "--lib", "--bins"] in MODULE.plan("wrapper", flags)


def test_triton_deployment_docs_do_not_run_rust_tests():
    flags = route("ark-api/deploy/l3-triton/README.md")
    assert flags["wrapper"] == flags["core"] == "false"


def test_full_clippy_plan_covers_every_workspace_package():
    commands = MODULE.plan("clippy", route("Cargo.lock"))
    selected = {command[i + 1] for command in commands for i, value in enumerate(command) if value == "-p"}
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["members"]
    expected = {tomllib.loads((ROOT / member / "Cargo.toml").read_text())["package"]["name"] for member in workspace}
    assert selected == expected


@pytest.mark.parametrize("changes,expected", [
    ({"core": "true"}, {"patronus-ark-core", "patronus-ark-core-python"}),
    ({"bindings": "true"}, {"patronus-ark-python", "patronus-ark-core-python"}),
    ({"core": "true", "bindings": "true"}, {
        "patronus-ark-core", "patronus-ark-python", "patronus-ark-core-python",
    }),
])
def test_core_python_clippy_follows_core_or_bindings_without_duplicate_packages(changes, expected):
    (command,) = MODULE.plan("clippy", changes)
    selected = [command[i + 1] for i, value in enumerate(command) if value == "-p"]
    assert set(selected) == expected
    assert selected.count("patronus-ark-core-python") == 1


@pytest.mark.parametrize("path", [
    "ark-core/python/src/lib.rs",
    "ark-core/python/patronus_ark_core/types.py",
    "ark-core/python/patronus_ark_core/_patronus_ark_core.pyi",
    "ark-core/python/tests/test_concurrency.py",
])
def test_core_python_paths_select_binding_clippy(path):
    flags = route(path)
    assert flags["rust"] == flags["core"] == flags["bindings"] == "true"
    (command,) = MODULE.plan("clippy", flags)
    assert command.count("patronus-ark-core-python") == 1


def test_core_python_markdown_does_not_select_rust_or_bindings():
    flags = route("ark-core/python/README.md")
    assert flags["rust"] == flags["core"] == flags["bindings"] == "false"
    assert MODULE.plan("clippy", flags) == []


@pytest.mark.parametrize("path", [
    ".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/ci-paths.yml",
    "scripts/ci_rust_tests.py", "scripts/ci_version_changes.py", "scripts/tests/test_ci_version_changes.py",
])
def test_ci_selection_changes_use_lightweight_tests_without_native_builds(path):
    assert set(route(path).values()) == {"false"}


def test_changes_job_runs_selection_and_release_tests_before_reporting():
    steps = WORKFLOW["jobs"]["changes"]["steps"]
    assert any("pytest scripts/tests/test_ci_*.py scripts/tests/test_release_*.py" in step.get("run", "") for step in steps)
    assert any(step.get("id") == "scope" and step["run"] == "python scripts/ci_version_changes.py" for step in steps)


def test_workflow_uses_exclusion_aware_filters_and_conditional_jobs():
    jobs = WORKFLOW["jobs"]
    (filter_step,) = [step for step in jobs["changes"]["steps"] if step.get("id") == "filter"]
    assert filter_step["with"]["predicate-quantifier"] == "some-with-excludes"
    assert filter_step["with"]["filters"] == ".github/ci-paths.yml"
    assert filter_step["with"]["base"] == "${{ github.ref }}"
    assert jobs["changes"]["permissions"]["pull-requests"] == "read"
    for job in (*RUST_JOBS, "core-features", "python"):
        assert jobs[job]["needs"] == "changes"
        assert "needs.changes.outputs." in jobs[job]["if"]
    # Required checks must report on every PR, so only pushes are path-filtered.
    assert not WORKFLOW["on"]["pull_request"]
    assert ".github/ci-paths.yml" in WORKFLOW["on"]["push"]["paths"]


@pytest.mark.parametrize("group,cwd", [("wrapper", ROOT), ("golden", ROOT / "rust"), ("examples", ROOT)])
def test_runner_uses_checked_subprocesses(monkeypatch, group, cwd):
    import json
    calls = []
    monkeypatch.setenv("CI_RUST_CHANGES", json.dumps(route("Cargo.lock")))
    monkeypatch.setattr("sys.argv", ["ci_rust_tests.py", group])
    monkeypatch.setattr(MODULE.subprocess, "run", lambda command, **kwargs: calls.append((command, kwargs)))
    MODULE.main()
    assert calls
    assert all(options == {"cwd": cwd, "check": True} for _, options in calls)


def test_core_matrix_uses_available_minor_series_for_cargo_helper_only():
    job = WORKFLOW["jobs"]["core-features"]
    (setup,) = [step for step in job["steps"] if step.get("uses", "").startswith("actions/setup-python@")]
    assert setup["with"]["python-version"] == "3.12"
    assert setup["with"]["check-latest"] == "true"
    assert not any("pip" in step.get("run", "") for step in job["steps"])
    assert any(step.get("run") == "python scripts/ci_rust_tests.py core-all-features" for step in job["steps"])


def test_ci_token_permissions_are_read_only_except_change_listing():
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert WORKFLOW["jobs"]["changes"]["permissions"] == {"contents": "read", "pull-requests": "read"}
    for job in WORKFLOW["jobs"].values():
        assert all(level == "read" for level in job.get("permissions", {}).values())


@pytest.mark.parametrize("path", [
    "python/patronus_ark/benchmark_data/pii_l1.jsonl",
    "python/patronus_ark/benchmark_data/dlp_l1.jsonl",
    "ark-core/src/detectors/dlp/rules/credentials.rs",
    "ark-core/src/detectors/pii/de.rs",
])
def test_shared_fixture_tests_follow_domain_changes(path):
    # synchronous_core counts the rows of both benchmark fixtures; a domain-only PR must run it.
    assert "synchronous_core" in targets(MODULE.plan("wrapper", route(path)))


RUST_JOBS = (
    "rust-lint", "rust-core", "rust-core-features", "rust-wrapper", "rust-golden", "rust-crates", "rust-examples",
)
WRAPPER_SHARDS = 5


@pytest.mark.parametrize("path", [
    "Cargo.lock",
    "ark-core/src/detectors/pii/de.rs",
    "ark-core/src/detectors/dlp/rules/credentials.rs",
    "ark-core/src/detectors/threat/rules.json",
    "rust/src/lib.rs",
])
def test_wrapper_shards_cover_exactly_the_unsharded_plan(path):
    def units(commands):
        # One unit per non-target command and per test target, as cargo runs them.
        found = []
        for command in commands:
            if "--test" in command:
                found += [("--test", command[i + 1]) for i, value in enumerate(command) if value == "--test"]
            else:
                found.append(tuple(command))
        return found

    full = MODULE.plan("wrapper", route(path))
    sharded = [MODULE.shard(full, index, WRAPPER_SHARDS) for index in range(1, WRAPPER_SHARDS + 1)]
    merged = [unit for commands in sharded for unit in units(commands)]
    assert sorted(merged) == sorted(units(full))
    assert len(merged) == len(set(merged))


def test_slow_wrapper_targets_run_alone():
    full = MODULE.plan("wrapper", route("Cargo.lock"))
    (tests,) = [command for command in full if "--test" in command]
    for slot, name in enumerate(MODULE.SLOW_WRAPPER_TESTS):
        (command,) = MODULE.shard(full, slot + 1, WRAPPER_SHARDS)
        assert command == [*tests[:tests.index("--test")], "--test", name]


@pytest.mark.parametrize("index,count", [(0, 5), (6, 5), (1, 2)])
def test_invalid_shards_are_rejected(index, count):
    with pytest.raises(ValueError):
        MODULE.shard([], index, count)


def test_wrapper_job_runs_every_shard_with_the_bundle_cache():
    job = WORKFLOW["jobs"]["rust-wrapper"]
    assert job["strategy"]["matrix"]["shard"] == [str(i) for i in range(1, WRAPPER_SHARDS + 1)]
    runs = [step.get("run", "") for step in job["steps"]]
    assert f"python scripts/ci_rust_tests.py wrapper --shard ${{{{ matrix.shard }}}}/{WRAPPER_SHARDS}" in runs
    assert any(step.get("uses", "").startswith("actions/cache@") for step in job["steps"])


def test_every_rust_job_caches_its_build():
    for name in (*RUST_JOBS, "core-features", "python"):
        steps = WORKFLOW["jobs"][name]["steps"]
        assert any(step.get("uses") == "Swatinem/rust-cache@v2" for step in steps), name


def test_required_rust_check_aggregates_every_rust_job():
    job = WORKFLOW["jobs"]["rust"]
    assert job["if"] == "${{ always() }}"
    assert set(job["needs"]) == {"changes", *RUST_JOBS}
    assert {name for name in WORKFLOW["jobs"] if name.startswith("rust-")} == set(RUST_JOBS)
    (step,) = job["steps"]
    assert "success|skipped" in step["run"] and "exit 1" in step["run"]


def test_release_runs_the_whole_ci_test_plan_before_publishing():
    job = RELEASE["jobs"]["test"]
    flags = json.loads(job["env"]["CI_RUST_CHANGES"])
    # Every domain counts as changed: Core skips nothing and every Ark test target runs.
    assert MODULE.plan("core", flags) == [["cargo", "test", "--locked", "-p", "patronus-ark-core", "--no-default-features"]]
    assert MODULE.plan("core-all-features", flags) == [["cargo", "test", "--locked", "-p", "patronus-ark-core", "--all-features", "--lib"]]
    targets = {c[i + 1] for c in MODULE.plan("wrapper", flags) for i, value in enumerate(c) if value == "--test"}
    assert targets == ci_targets()
    shards = [f"wrapper --shard {i}/{WRAPPER_SHARDS}" for i in range(1, WRAPPER_SHARDS + 1)]
    assert job["strategy"]["matrix"]["plan"] == ["core", "core-features", "core-all-features", *shards]
    assert "python scripts/ci_rust_tests.py ${{ matrix.plan }}" in [step.get("run") for step in job["steps"]]
    assert RELEASE["env"] == {"CARGO_PROFILE_TEST_OPT_LEVEL": WORKFLOW["env"]["CARGO_PROFILE_TEST_OPT_LEVEL"]}

    def upstream(name):
        needs = RELEASE["jobs"][name].get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        return set(needs).union(*(upstream(need) for need in needs))

    for name in RELEASE["jobs"]:
        if name.startswith("publish-"):
            assert "test" in upstream(name), name


@pytest.mark.parametrize("path", [
    "python/examples/05_dynamic_pii.py",
    "rust/examples/01_basic_scan.rs",
    "rust/examples/14_shell_command.rs",
    "python/patronus_ark/__init__.py",
    # The code the examples run on: engine, detectors, bindings and build inputs.
    "rust/src/pipeline/security.rs",
    "ark-core/src/wolf.rs",
    "ark-core/src/detectors/pii/de.rs",
    "ark-core/src/detectors/threat/rules.json",
    "python/src/lib.rs",
    "ark-core/python/src/lib.rs",
    "Cargo.lock",
])
def test_examples_run_when_they_or_the_code_they_use_change(path):
    assert route(path)["examples"] == "true"


@pytest.mark.parametrize("path", [
    "docs/USAGE.md",
    "README.md",
    "python/examples/README.md",
    "rust/examples/README.md",
    "rust/examples/11_l1_pii_dlp_latency.rs",
    "rust/examples/13_l1_golden_eval.rs",
    "python/patronus_ark/benchmark_data/pii_l1.jsonl",
    "python/patronus_ark/benchmark.py",
    "python/tests/test_public_api.py",
    "research/l1-threat/taxonomy.yaml",
    "scripts/generate_docs.py",
    "ark-api/src/main.rs",
    "ark-coordinator/src/main.rs",
])
def test_examples_skip_docs_tools_and_unrelated_crates(path):
    assert route(path)["examples"] == "false"


def test_examples_plan_runs_every_user_facing_example():
    commands = MODULE.plan("examples", route("python/examples/01_basic_scan.py"))
    rust = {path.stem for path in (ROOT / "rust/examples").glob("*.rs")}
    # Every tool the plan leaves out exists and says which job covers it or why it has no result.
    assert set(MODULE.EXAMPLE_TOOLS) <= rust and all(MODULE.EXAMPLE_TOOLS.values())
    cargo = ["cargo", "run", "--locked", "--release", "-p", "patronus-ark", "--example"]
    assert [command[-1] for command in commands if command[:-1] == cargo] == sorted(rust - set(MODULE.EXAMPLE_TOOLS))
    python = [command for command in commands if command[:-1] != cargo]
    assert all(command[0] == MODULE.sys.executable for command in python)
    assert [command[1] for command in python] == sorted(
        path.relative_to(ROOT).as_posix() for path in (ROOT / "python/examples").glob("*.py")
    )


def test_examples_job_runs_the_plan_on_release_bindings_with_cached_models():
    job = WORKFLOW["jobs"]["rust-examples"]
    assert job["if"] == "needs.changes.outputs.examples == 'true'"
    runs = [step.get("run", "") for step in job["steps"]]
    builds = [run for run in runs if "maturin develop" in run]
    assert len(builds) == 2 and all("--release" in run for run in builds)
    assert runs[-1] == ".venv/bin/python scripts/ci_rust_tests.py examples"
    (models,) = [step for step in job["steps"] if step.get("uses", "").startswith("actions/cache@")]
    assert models["with"]["path"] == "~/.cache/patronus_ark"
    assert "rust/src/assets/**" in models["with"]["key"]


def test_wrapper_tests_and_clippy_run_the_default_ark_features():
    # The early-exit engine (`l3-early-exit`) is a default feature: no command selects features.
    for command in MODULE.plan("wrapper", route("rust/src/lib.rs")):
        assert "--features" not in command
    (clippy,) = MODULE.plan("clippy", route("rust/src/lib.rs"))
    assert "--features" not in clippy
