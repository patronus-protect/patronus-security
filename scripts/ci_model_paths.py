"""The nightly model job: which pinned public models download without a token, their files in the
CI model cache, the test variables that point at them, and the `#[ignore]` tests and L3 examples
that run on them.

`probe` lists every Wolf, Tiger Guard, Cat (shell risk), Tool Call and Ark L3 repository pinned in
the source files below and asks the Hub for each pin without a token; `fetch` downloads the files
the tests read into the cache; `env` writes the test variables to `$GITHUB_ENV`; `run` runs every
step whose models are public and names each skipped step with its reason in the job summary. No
step reads a token: the Hub requests send no `Authorization` header and Cargo runs without
`HF_TOKEN`. GLiNER never runs here.
"""

from __future__ import annotations

import argparse
import dataclasses
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
HUB = "https://huggingface.co"
# The pins the job reads; the workflow keys its model cache on these files.
PIN_FILES = (
    "ark-core/src/wolf/models.rs",
    "ark-core/src/warmup.rs",
    "rust/src/assets/specs.rs",
    # The NTDB L2 packages the gateway examples load next to their L3.
    "ark-core/src/model_assets.rs",
)
# The Wolf Small revision the published-reference tests compare against.
WOLF_REFERENCE = "ark-core/tests/fixtures/wolf_published_reference.json"
TOKEN_VARIABLES = ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN", "HUGGINGFACE_HUB_TOKEN")
SUPPORT_FILES = ("config.json", "tokenizer.json", "tokenizer_config.json", "POOLING.json")
BLOCK_FILES = ("block.safetensors", "config.json")

WOLF_STRUCT = re.compile(
    r'id:\s*"(?P<id>[^"]+)",\s*repository:\s*"(?P<repository>[^"]+)",\s*revision:\s*"(?P<revision>[0-9a-f]{40})"'
)
BLOCK_CONST = re.compile(r'pub const (?P<name>\w+)_(?P<field>MODEL|REPOSITORY|REVISION): &str =\s*"(?P<value>[^"]+)"')
NTDB_PACKAGE = re.compile(
    r'ntdb_package\(\s*"(?P<id>[^"]+)",\s*"(?P<repository>[^"]+)",\s*"(?P<revision>[0-9a-f]{40})"'
)
MODEL_SPEC = re.compile(
    r'ModelSpec::new\(\s*"(?P<id>[^"]+)",\s*"(?P<repository>[^"]+)",\s*"(?P<revision>[0-9a-f]{40})"'
)


@dataclass(frozen=True)
class Model:
    id: str
    repository: str
    revision: str
    family: str
    source: str


@dataclass(frozen=True)
class Bundle:
    """Files of one model the job downloads into `<cache>/bundles/<name>`."""

    name: str
    model: str
    files: tuple[str, ...]
    # Another revision than the model's pin (the reference tests' test data).
    revision: str | None = None


@dataclass(frozen=True)
class Step:
    name: str
    models: tuple[str, ...]
    command: tuple[str, ...]
    env: tuple[tuple[str, str], ...] = ()


def family(repository: str) -> str:
    name = repository.rsplit("/", 1)[-1]
    if name.startswith("wolf-defender-prompt-injection"):
        return "Wolf"
    if name.startswith("tiger-guard"):
        return "Tiger Guard"
    if name.startswith("cat-shell"):
        return "Cat (shell risk)"
    if name.startswith("husky-tool-call"):
        return "Tool Call"
    return "Ark L3 (examples)"


def pinned_models(root: Path = ROOT) -> list[Model]:
    """Every repository pinned in [`PIN_FILES`], in file order."""
    models: list[Model] = []
    wolf, warmup, specs, assets = (root / path for path in PIN_FILES)
    for match in WOLF_STRUCT.finditer(wolf.read_text(encoding="utf-8")):
        models.append(Model(**match.groupdict(), family=family(match["repository"]), source=PIN_FILES[0]))
    blocks: dict[str, dict[str, str]] = {}
    for match in BLOCK_CONST.finditer(warmup.read_text(encoding="utf-8")):
        blocks.setdefault(match["name"], {})[match["field"]] = match["value"]
    for fields in blocks.values():
        if fields.keys() == {"MODEL", "REPOSITORY", "REVISION"}:
            repository = fields["REPOSITORY"]
            models.append(Model(fields["MODEL"], repository, fields["REVISION"], family(repository), PIN_FILES[1]))
    for match in MODEL_SPEC.finditer(specs.read_text(encoding="utf-8")):
        models.append(Model(**match.groupdict(), family=family(match["repository"]), source=PIN_FILES[2]))
    for match in NTDB_PACKAGE.finditer(assets.read_text(encoding="utf-8")):
        model = Model(**match.groupdict(), family="Ark L2 (examples)", source=PIN_FILES[3])
        models.append(dataclasses.replace(model, id=ntdb(model.id)))
    return models


def ntdb(model_id: str) -> str:
    """The id of a model's NTDB L2 package in the probe (packages share their L3's id)."""
    return f"{model_id} (NTDB L2)"


def wolf_reference_revision(root: Path = ROOT) -> str:
    return json.loads((root / WOLF_REFERENCE).read_text(encoding="utf-8"))["revision"]


def bundles(root: Path = ROOT) -> list[Bundle]:
    return [
        # Test data of the published-reference tests, in the published layout.
        Bundle(
            "wolf-small-reference",
            "wolf-defender-small",
            ("onnx/onnx_fp16/model_fp16.onnx", *SUPPORT_FILES),
            wolf_reference_revision(root),
        ),
        # The full mmBERT tokenizer at Wolf Small's pin.
        Bundle("wolf-small", "wolf-defender-small", ("tokenizer.json",)),
        Bundle("wolf-edge", "wolf-defender-edge", ("onnx/onnx_fp32/model.onnx", *SUPPORT_FILES)),
        Bundle(
            "tiger-guard",
            "tiger-guard-content-moderation-small",
            ("onnx/onnx_int8_x86/model_int8.onnx", *SUPPORT_FILES),
        ),
        Bundle("husky", "husky-tool-call-commander", BLOCK_FILES),
    ]


VENV_PYTHON = ROOT / ".venv/bin/python"


def test_env(cache: Path) -> dict[str, str]:
    """The variables the `#[ignore]` tests and the examples read: model paths inside `cache`."""
    root = cache / "bundles"
    return {
        "ARK_WOLF_BUNDLE": str(root / "wolf-small-reference"),
        "ARK_WOLF_PRECISION": "fp16",
        "ARK_WOLF_EDGE_BUNDLE": str(root / "wolf-edge"),
        "PATRONUS_TEST_MMBERT_TOKENIZER_JSON": str(root / "wolf-small/tokenizer.json"),
        "PATRONUS_TEST_MMBERT_TOKENIZER_MMBPE": str(root / "wolf-small/tokenizer.mmbpe"),
        "ARK_TIGER_GUARD_BUNDLE": str(root / "tiger-guard"),
        "ARK_TOOL_BLOCK": str(root / "husky/block.safetensors"),
        # The tokenizer parity texts come from the repository's Python generator, which needs the
        # Core Python module (the first steps build it into this venv).
        "PATRONUS_TEST_PYTHON": str(VENV_PYTHON),
        # Temporary bundles hard-link from the cache, so they live on its file system.
        "TMPDIR": str(cache.with_name(cache.name + "-tmp")),
        # The examples and the gateway download test prepare their own pins in one managed cache:
        # the default cache root below `XDG_CACHE_HOME`.
        "XDG_CACHE_HOME": str(cache / "xdg"),
        "PATRONUS_HF_E2E_MODEL_DIR": str(cache / "xdg/patronus_ark"),
        "PATRONUS_RUN_HF_L3_E2E": "1",
    }


def steps() -> list[Step]:
    core = ("cargo", "test", "-p", "patronus-ark-core", "--features")
    example = ("cargo", "run", "--release", "-p", "patronus-ark", "--example")
    wolf = ("wolf-defender-small", "wolf-defender-edge")
    ark_l3 = ("wolf-defender-small", "unified-multitask-model-augmented-v3")
    return [
        Step("Python venv", (), (sys.executable, "-m", "venv", str(ROOT / ".venv"))),
        Step("Python TLS bootstrap", (), (str(VENV_PYTHON), "scripts/bootstrap_python_tls.py")),
        Step("Python test requirements", (), (str(VENV_PYTHON), "-m", "pip", "install", "-r", "requirements-test.txt")),
        Step(
            "Core Python module",
            (),
            (str(VENV_PYTHON), "-m", "maturin", "develop", "--manifest-path", "ark-core/python/Cargo.toml"),
            (("VIRTUAL_ENV", str(ROOT / ".venv")),),
        ),
        Step(
            "Wolf, Edge and tokenizer tests",
            wolf,
            (*core, "wolf", "--lib", "--", "--ignored", "wolf::", "ml::mmbert_tokenizer", "ml::pruned_vocab"),
        ),
        Step(
            "Wolf export profiles",
            ("wolf-defender-small",),
            (*core, "wolf", "--test", "wolf_profiles", "--", "--ignored"),
        ),
        Step(
            "Wolf download (every size, FP16 and the CPU default)",
            ("wolf-defender-base", *wolf),
            (*core, "download", "--test", "warmup", "--", "--ignored", "official_download"),
        ),
        Step(
            "Injection L2 and L3 download (Wolf and Lion Warden)",
            ark_l3,
            (
                "cargo", "test", "-p", "patronus-ark", "--test", "hf_e2e", "--",
                "--ignored", "hf_injection_promotion_runs_on_the_pinned_assets",
            ),
        ),
        Step(
            "Tiger Guard",
            ("tiger-guard-content-moderation-small",),
            (*core, "wolf", "--lib", "--", "--ignored", "tiger_guard::"),
        ),
        Step(
            "Tool Call (Husky)",
            ("husky-tool-call-commander",),
            (*core, "wolf", "--test", "blocks", "--", "--ignored"),
        ),
        Step("Example 03_l2_l3_promotion", ark_l3[:1], (*example, "03_l2_l3_promotion")),
        Step(
            "Example 06_multi_l3_speedup",
            (*ark_l3, "orca-sonar-document-classifier", ntdb("orca-sonar-document-classifier")),
            (*example, "06_multi_l3_speedup"),
        ),
        Step(
            "Example 08_l3_pipeline_policies",
            (
                "wolf-defender-small",
                *(f(model) for model in ("unified-v3-threat", "unified-v3-routing") for f in (str, ntdb)),
            ),
            (*example, "08_l3_pipeline_policies"),
        ),
        Step("Example 14_shell_command", ("cat-shell-risk-commander",), (*example, "14_shell_command")),
    ]


# Ignored tests the job leaves out on purpose, with the reason the job summary names.
NOT_RUN = (
    ("dynamic_pii (GLiNER)", "GLiNER does not run in CI"),
    ("hf_e2e::hf_l3_download_warmup_and_cache_smoke_with_local_ntdb_l2", "needs local NTDB packages outside the Hub"),
    ("unified_l3 (PATRONUS_TEST_UNIFIED_DIR)", "not a Wolf, Tiger Guard, Cat or Tool Call test"),
)


def hub_get(url: str, timeout: float = 30.0) -> tuple[int, bytes]:
    """GET without credentials: the answer an anonymous runner gets."""
    request = urllib.request.Request(url, headers={"User-Agent": "patronus-ark-ci"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, b""


def access(model: Model, get=hub_get) -> str | None:
    """`None` when the pin downloads without a token, else the reason it does not."""
    status, body = get(f"{HUB}/api/models/{model.repository}/revision/{model.revision}")
    if status in (401, 403):
        return f"needs a token (HTTP {status})"
    if status == 404:
        return "repository or revision not visible without a token (HTTP 404)"
    if status != 200:
        return f"Hub answered HTTP {status}"
    info = json.loads(body or b"{}")
    if info.get("private"):
        return "private repository: needs a token"
    if info.get("gated"):
        return f"gated repository ({info['gated']}): needs a token"
    return None


def probe(models: list[Model], get=hub_get) -> dict[str, str | None]:
    return {model.id: access(model, get) for model in models}


def download(url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "patronus-ark-ci"})
    with urllib.request.urlopen(request, timeout=120) as response, partial.open("wb") as out:
        while chunk := response.read(1 << 20):
            out.write(chunk)
    partial.replace(target)


def fetch(cache: Path, models: dict[str, Model], available: dict[str, str | None], fetcher=download) -> list[str]:
    """Download each public bundle's missing files; returns the names of the bundles in the cache."""
    ready = []
    for bundle in bundles():
        model = models[bundle.model]
        if available.get(model.id) is not None:
            continue
        revision = bundle.revision or model.revision
        directory = cache / "bundles" / bundle.name
        for name in bundle.files:
            target = directory / name
            if not target.is_file():
                fetcher(f"{HUB}/{model.repository}/resolve/{revision}/{name}", target)
        (directory / ".patronus-revision").write_text(revision, encoding="utf-8")
        ready.append(bundle.name)
    return ready


# Bundles whose tests read the compact tokenizer a managed cache writes next to `tokenizer.json`.
COMPACT_TOKENIZERS = ("wolf-small-reference", "wolf-small", "wolf-edge")


def compact_tokenizers(cache: Path, ready: list[str], runner=subprocess.run) -> None:
    """Write `tokenizer.mmbpe` next to each ready bundle's `tokenizer.json` that has none yet."""
    missing = [
        cache / "bundles" / name / "tokenizer.json"
        for name in COMPACT_TOKENIZERS
        if name in ready and not (cache / "bundles" / name / "tokenizer.mmbpe").is_file()
    ]
    if missing:
        runner(
            (
                "cargo", "run", "--release", "-p", "patronus-ark-core", "--features", "wolf",
                "--example", "compact_tokenizer", "--", *map(str, missing),
            ),
            cwd=ROOT,
            env=clean_env(),
            check=True,
        )


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key not in TOKEN_VARIABLES}
    env.update(extra or {})
    return env


def model_table(models: list[Model], available: dict[str, str | None]) -> str:
    lines = [
        "## Models: download without a token",
        "",
        "| Family | Model | Repository | Revision | Source | Status |",
        "|---|---|---|---|---|---|",
    ]
    for model in models:
        reason = available.get(model.id)
        status = "public, runs" if reason is None else f"skipped: {reason}"
        lines.append(
            f"| {model.family} | {model.id} | `{model.repository}` | `{model.revision[:12]}` | "
            f"`{model.source}` | {status} |"
        )
    return "\n".join(lines) + "\n"


def step_table(results: list[tuple[str, str]]) -> str:
    lines = ["", "## Steps", "", "| Step | Result |", "|---|---|"]
    lines += [f"| {name} | {result} |" for name, result in results]
    lines += ["", "## Not run here", ""]
    lines += [f"- {name}: {reason}" for name, reason in NOT_RUN]
    return "\n".join(lines) + "\n"


def run_steps(available: dict[str, str | None], env: dict[str, str], runner=subprocess.run) -> list[tuple[str, str]]:
    results = []
    for step in steps():
        blocked = [f"{model} {available[model]}" for model in step.models if available.get(model) is not None]
        missing = [model for model in step.models if model not in available]
        if missing:
            results.append((step.name, f"skipped: no pin for {', '.join(missing)}"))
            continue
        if blocked:
            results.append((step.name, f"skipped: {'; '.join(blocked)}"))
            continue
        start = time.monotonic()
        code = runner(step.command, cwd=ROOT, env=clean_env({**env, **dict(step.env)})).returncode
        minutes = (time.monotonic() - start) / 60
        results.append((step.name, f"{'passed' if code == 0 else f'FAILED (exit {code})'} in {minutes:.1f} min"))
    return results


def write_github(name: str, text: str) -> None:
    path = os.environ.get(name)
    if path:
        with open(path, "a", encoding="utf-8") as out:
            out.write(text)
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("probe", "fetch", "env", "run"))
    parser.add_argument("--cache", type=Path, default=ROOT / ".ci-models")
    args = parser.parse_args(argv)
    args.cache = args.cache.resolve()
    models = pinned_models()
    Path(test_env(args.cache)["TMPDIR"]).mkdir(parents=True, exist_ok=True)
    if args.command == "env":
        write_github("GITHUB_ENV", "".join(f"{key}={value}\n" for key, value in test_env(args.cache).items()))
        return 0
    available = probe(models)
    if args.command == "probe":
        write_github("GITHUB_STEP_SUMMARY", model_table(models, available))
        return 0
    by_id = {model.id: model for model in models}
    ready = fetch(args.cache, by_id, available)
    compact_tokenizers(args.cache, ready)
    if args.command == "fetch":
        print(f"bundles in {args.cache}: {', '.join(ready)}")
        return 0
    results = run_steps(available, test_env(args.cache))
    write_github("GITHUB_STEP_SUMMARY", step_table(results))
    return 1 if any(result.startswith("FAILED") for _, result in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
