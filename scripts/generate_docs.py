#!/usr/bin/env python3
"""Generate public Markdown docs from source comments and asset metadata."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import textwrap
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = ROOT / "docs"
SNAPSHOT_PATH = DOCS_DIR / "asset-size-snapshot.json"

INJECTION_CATALOG_PATHS = [
    ROOT / "ark-core/src/detectors/injection/rules/skillspector_0_1_7.json",
    ROOT / "ark-core/src/detectors/injection/rules/prompt_armor_95e532e.json",
    ROOT / "ark-core/src/detectors/injection/rules/source_derived_p0_0_1_6.json",
    ROOT / "ark-core/src/detectors/injection/rules/source_derived_coverage_0_1_6.json",
    ROOT / "ark-core/src/detectors/injection/rules/prompt_armor_canonical_lexicons_0_1_6.json",
]
INJECTION_NATIVE_REGISTRY_PATH = (
    ROOT / "ark-core/src/detectors/injection/rules/ark_native_71ff48e.json"
)
INJECTION_RULE_CATEGORIES_PATH = (
    ROOT / "ark-core/src/detectors/injection/rules/rule_categories.json"
)
THREAT_TAXONOMY_PATH = ROOT / "research/l1-threat/taxonomy.yaml"
THREAT_PRIORITIES = {"must": "core", "should": "extended", "could": "optional"}

CATEGORY_NAMES = {
    "Injection": "injection",
    "Dlp": "dlp",
    "Pii": "pii",
    "DynamicPii": "dynamic-pii",
    "SensitiveDocument": "sensitive_document",
    "Routing": "routing",
    "Jailbreak": "jailbreak",
    "PromptExtraction": "prompt_extraction",
    "ToolPoisoning": "tool_poisoning",
    "AgentConfigTampering": "agent_config_tampering",
    "MemoryPoisoning": "memory_poisoning",
    "Exfiltration": "exfiltration",
    "UnsafeAction": "unsafe_action",
    "ResourceExhaustion": "resource_exhaustion",
    "HarmfulContent": "harmful_content",
    "ToxicLanguage": "toxic_language",
    "ShellCommand": "shell_command",
    "ToolCall": "tool_call",
}

CATEGORY_ORDER = [
    "Injection",
    "Dlp",
    "Pii",
    "DynamicPii",
    "SensitiveDocument",
    "Routing",
    "Jailbreak",
    "PromptExtraction",
    "ToolPoisoning",
    "AgentConfigTampering",
    "MemoryPoisoning",
    "Exfiltration",
    "UnsafeAction",
    "ResourceExhaustion",
    "HarmfulContent",
    "ToxicLanguage",
    "ShellCommand",
    "ToolCall",
]


@dataclass(frozen=True)
class Asset:
    category: str
    level: str
    repo: str
    # The pinned commit the runtime downloads `source_path` from.
    revision: str
    source_path: str
    destination_path: str
    required: bool
    # Pipeline model bundles are cached relative to the model root rather than
    # below the category directory.
    bundle: bool = False


def parse_assets() -> list[Asset]:
    """The assets known from the source alone; the files of the NTDB L2 packages come
    from their manifests ([`ntdb_package_assets`])."""
    full_source = (ROOT / "rust/src/assets/specs.rs").read_text()
    assets = _mglinerx_assets()
    assets.extend(_dedicated_l3_bundle_assets(full_source))
    assets.extend(_wolf_default_assets())
    assets.extend(_core_block_assets("ShellCommand", "SHELL", "shell_block_path"))
    assets.extend(_core_block_assets("ToolCall", "TOOL", "tool_block_path"))
    return assets


def _dedicated_l3_bundle_assets(full_source: str) -> list[Asset]:
    """The files of every `DEDICATED_L3_ASSETS` bundle."""
    table = full_source.split("pub const DEDICATED_L3_ASSETS", 1)[1].split("\n];", 1)[0]
    return [
        asset
        for block in table.split("PipelineModelAssetSpec {")[1:]
        for asset in _bundle_assets(block, "L3")
    ]


# The precision whose files the size snapshot counts for Wolf: the default on every
# platform but `x86_64`, which picks `int8_int4_x86` (`WolfPrecision::platform_default`).
WOLF_SNAPSHOT_PRECISION = "Int8Int4"


def _wolf_spec_block(source: str, model: str) -> str:
    """The `WolfModelSpec` block of a Wolf size (`Small` → id `wolf-defender-small`)."""
    model_id = f'"wolf-defender-{model.lower()}"'
    return next(
        block.split("\n    }", 1)[0]
        for block in source.split("pub const WOLF_MODELS", 1)[1].split("WolfModelSpec {")[1:]
        if f"id: {model_id}," in block
    )


def _wolf_default_assets() -> list[Asset]:
    """The files of the default Wolf model at [`WOLF_SNAPSHOT_PRECISION`], which dedicated
    injection L3 downloads below `wolf/<model id>` (`WolfModelSpec::files`,
    `ark-core/src/warmup.rs` `wolf_bundle_dir`)."""
    source = (ROOT / "ark-core/src/wolf/models.rs").read_text()
    model = re.search(r"#\[default\]\s*(\w+),", source.split("pub enum WolfModel", 1)[1]).group(1)
    spec = _wolf_spec_block(source, model)
    graphs = _field(spec, "graphs")
    if graphs.startswith("&["):
        graphs_block = spec.split("graphs: &[", 1)[1].split("\n        ],", 1)[0]
    else:
        graphs_block = source.split(f"const {graphs}: &[(WolfPrecision, &str)] = &[", 1)[1].split("\n];", 1)[0]
    graph = re.search(rf'WolfPrecision::{WOLF_SNAPSHOT_PRECISION},\s*"([^"]+)"', graphs_block).group(1)
    support = source.split("pub const SUPPORT_FILES: [&str; 4] = [", 1)[1].split("];", 1)[0]
    pooling = re.search(
        r'pub const POOLING_FILE: &str = "([^"]+)";',
        (ROOT / "ark-core/src/wolf/published.rs").read_text(),
    ).group(1)
    files = [graph, *re.findall(r'"([^"]+)"', support), pooling]
    model_id = _field(spec, "id").strip('"')
    return [
        Asset(
            category="Injection",
            level="L3",
            repo=_field(spec, "repository").strip('"'),
            revision=_field(spec, "revision").strip('"'),
            source_path=filename,
            destination_path=f"wolf/{model_id}/{filename}",
            required=True,
            bundle=True,
        )
        for filename in files
    ]


def _block_destination(constants: str, path_fn: str) -> str:
    """The cache directory `path_fn` in `ark-core/src/warmup.rs` lays a block out in."""
    return re.search(
        rf'pub fn {path_fn}\(root: &Path\) -> PathBuf \{{\s*join_relative\(root, "([^"]+)"\)', constants
    ).group(1)


def _core_block_assets(category: str, prefix: str, path_fn: str) -> list[Asset]:
    """A block release (`block.safetensors` and its `config.json`), pinned and laid out by
    `ark-core/src/warmup.rs`."""
    constants = (ROOT / "ark-core/src/warmup.rs").read_text()
    repo, revision = (
        re.search(rf'pub const {prefix}_{name}: &str = "([^"]+)";', constants).group(1)
        for name in ("REPOSITORY", "REVISION")
    )
    destination = _block_destination(constants, path_fn)
    files = [
        re.search(rf'pub const {name}: &str = "([^"]+)";', constants).group(1)
        for name in ("BLOCK_CONFIG_FILE", "BLOCK_FILE")
    ]
    return [
        Asset(
            category=category,
            level="L1",
            repo=repo,
            revision=revision,
            source_path=filename,
            destination_path=f"{destination}/{filename}",
            required=True,
            bundle=True,
        )
        for filename in files
    ]


def _pipeline_bundle_assets(full_source: str, const_name: str, level: str) -> list[Asset]:
    return _bundle_assets(full_source.split(f"pub const {const_name}", 1)[1].split("};", 1)[0], level)


def _bundle_assets(block: str, level: str) -> list[Asset]:
    category = _field(block, "category").replace("SecurityCategory::", "")
    _, repo, revision, destination = _model_spec(block)
    if "files: &[" in block:
        files_block = block.split("files: &[", 1)[1].split("],", 1)[0]
    else:
        # A `&[&str]` constant of `ark-core/src/warmup.rs`.
        name = _field(block, "files").removeprefix("patronus_ark_core::warmup::")
        constants = (ROOT / "ark-core/src/warmup.rs").read_text()
        files_block = constants.split(f"pub const {name}: &[&str] = &[", 1)[1].split("];", 1)[0]
    return [
        Asset(
            category=category,
            level=level,
            repo=repo,
            revision=revision,
            source_path=filename,
            destination_path=f"{destination}/{filename}",
            required=True,
            bundle=True,
        )
        for filename in default_bundle_files(re.findall(r'"([^"]+)"', files_block))
    ]


MGLINERX_ENGINE = ROOT / "ark-core/src/mglinerx/engine.rs"


MGLINERX_EXPERTS = ROOT / "ark-core/src/mglinerx/experts.json"


def _mglinerx_assets() -> list[Asset]:
    """Core's `mglinerx::FILES`: the support files, which dynamic PII always downloads, then the
    BIO and fusion graph of each expert of `experts.json`, in its order, which it downloads only
    for the experts its config switches on (none by default)."""
    source = MGLINERX_ENGINE.read_text()
    support = source.split("const SUPPORT_FILES: [&str; ", 1)[1].split("= [", 1)[1].split("];", 1)[0]
    for constant, literal in re.findall(r'^const (\w+): &str = ("[^"\n]+");', source, re.M):
        support = re.sub(rf"\b{constant}\b", literal, support)
    experts = json.loads(MGLINERX_EXPERTS.read_text())["labels"]
    graphs = [f"onnx/{kind}/{expert}.onnx" for expert in experts for kind in ("fp16", "fusion")]
    _, repo, revision, destination = _model_spec("mglinerx::MGLINERX")
    return [
        Asset(
            category="DynamicPii",
            level="L3",
            repo=repo,
            revision=revision,
            source_path=filename,
            destination_path=f"{destination}/{filename}",
            required=required,
            bundle=True,
        )
        for files, required in ((re.findall(r'"([^"]+)"', support), True), (graphs, False))
        for filename in files
    ]


# The fp16 graph of a bundle; it is loaded only with `PATRONUS_L3_PRECISION=fp16`.
BUNDLE_FP16_GRAPHS = ("onnx/onnx_fp16/model_fp16.onnx",)


def default_bundle_files(files: list[str]) -> list[str]:
    """The files of a bundle that a default deployment downloads
    (`PipelineModelAssetSpec::selected_files` in `rust/src/assets/specs.rs`): without
    `PATRONUS_L3_PRECISION=fp16` the fp16 graph is left out and the quantized one loads."""
    return [filename for filename in files if filename not in BUNDLE_FP16_GRAPHS]


@dataclass(frozen=True)
class NtdbPackage:
    category: str
    model: str
    repo: str
    revision: str
    source_prefix: str
    destination_path: str
    # Whether the default `dedicated` L3 strategy loads the package; one only
    # the `multi` strategy loads is left out of the size snapshot.
    default_strategy: bool


def parse_ntdb_packages() -> list[NtdbPackage]:
    source = (ROOT / "rust/src/assets/specs.rs").read_text()
    blocks = dict(
        re.findall(
            r"pub const (\w+): PipelineModelAssetSpec = PipelineModelAssetSpec \{(.*?)\n\};",
            source,
            flags=re.S,
        )
    )
    manifest = source.split("pub const NTDB_L2_PACKAGE_MANIFEST", 1)[1].split("];", 1)[0]
    multi_only = set(
        re.findall(
            r"L3Strategy::Multi => specs::(\w+)\.spec",
            (ROOT / "rust/src/pipeline/security/ntdb_l2.rs").read_text(),
        )
    )
    packages: list[NtdbPackage] = []
    for name in re.findall(r"\b(NTDB_\w+),", manifest):
        block = blocks[name]
        model, repo, revision, destination = _model_spec(block)
        packages.append(
            NtdbPackage(
                category=_field(block, "category").replace("SecurityCategory::", ""),
                model=model,
                repo=repo,
                revision=revision,
                source_prefix=_spec_arguments(block)[4],
                destination_path=destination,
                default_strategy=name not in multi_only,
            )
        )
    return packages


NTDB_PACKAGE_MANIFEST = "manifest.json"


def ntdb_package_files(manifest: dict) -> list[str]:
    """The runtime files an NTDB v4 package manifest lists, as the runtime downloads them
    (`ntdb_l2_package_manifest_files` in `rust/src/assets/download.rs`): the tokenizer,
    the embedding matrix, the neural stack, the frozen head models and the promoter
    gate models with their metadata."""
    joint = manifest["joint_v3"]
    files = [
        f"{manifest['tokenizer_dir'].rstrip('/')}/tokenizer.json",
        f"minilm/{manifest['minilm']['embedding_matrix_file']}",
        joint["neural_stack"]["onnx"],
        *(head["frozen_lightgbm"] for head in joint["heads"]),
    ]

    def collect(value) -> None:
        if isinstance(value, dict):
            for key, nested in value.items():
                if key in {"lightgbm_model", "metadata"} and isinstance(nested, str):
                    files.append(nested)
                collect(nested)
        elif isinstance(value, list):
            for nested in value:
                collect(nested)

    collect(list(joint["promoter"]["models"].values()))
    return sorted({"/".join(part for part in path.split("/") if part not in {"", "."}) for path in files})


def ntdb_package_assets(snapshot: dict) -> list[Asset]:
    """The manifest and runtime files of every NTDB L2 package the default strategy
    loads; the runtime files are the ones the snapshot recorded from the manifest."""
    package_files = snapshot.get("ntdb_package_files", {})
    return [
        Asset(
            category=package.category,
            level="L2",
            repo=package.repo,
            revision=package.revision,
            source_path=f"{package.source_prefix}/{filename}".lstrip("/"),
            destination_path=f"{package.destination_path}/{filename}",
            required=True,
            bundle=True,
        )
        for package in parse_ntdb_packages()
        if package.default_strategy
        for filename in [
            NTDB_PACKAGE_MANIFEST,
            *package_files.get(package.destination_path, []),
        ]
    ]


def wolf_model_lines() -> list[str]:
    """The selectable Wolf Defender models of `ark-core/src/wolf/models.rs`."""
    source = (ROOT / "ark-core/src/wolf/models.rs").read_text()
    source = source.split("pub const WOLF_MODELS", 1)[1].split("\n];", 1)[0]
    lines = [
        "## Wolf Defender Models",
        "",
        "Dedicated injection L3 runs one Wolf Defender model. Choose it with the `wolf.model` key (Ark Core, Ark and the Ark API alike); Core pins, downloads and caches the model below `<model_dir>/wolf/<model id>`, and the injection L2 packages above come from the Wolf Defender Small repository: the dedicated Wolf L3 uses the package at Wolf Small's pin (`injection_current`), the unified Lion Warden L3 keeps the v2.1 package (`injection_lion`).",
        "",
        "| Model | Repository | Revision |",
        "| --- | --- | --- |",
    ]
    for block in re.findall(r"\bWolfModelSpec\s*\{(.*?)\n    \}", source, flags=re.S):
        lines.append(
            f"| `{_field(block, 'id').strip(chr(34))}` | `{_field(block, 'repository').strip(chr(34))}` "
            f"| `{_field(block, 'revision').strip(chr(34))}` |"
        )
    lines.extend(
        [
            "",
            "Precision picks the ONNX export: `fp32`, `fp16`, `mixed`, `mixed_x86`, `int8_int4` or `int8_int4_x86`. `auto` uses `PATRONUS_L3_PRECISION` when it is set (deprecated for Wolf: set `wolf.precision`), otherwise `int8_int4_x86` on `x86_64` and `int8_int4` elsewhere. A cache prepared for another model or revision is replaced on the next preparation.",
            "",
        ]
    )
    return lines


def tiger_guard_lines() -> list[str]:
    """Tiger Guard small, the L3 of toxic_language and harmful_content (`ark-core/src/wolf/models.rs`)."""
    source = (ROOT / "ark-core/src/wolf/models.rs").read_text()
    block = source.split("pub const TIGER_GUARD_SMALL: WolfModelSpec = WolfModelSpec {", 1)[1].split("\n};", 1)[0]

    def field(name: str) -> str:
        return _field(block, name).strip(chr(34))

    return [
        "## Tiger Guard",
        "",
        "Tiger Guard small is the optional L3 model of `toxic_language` and `harmful_content` (SAFE / UNSAFE, English and German, Apache-2.0). These two categories have no L2: with the `tiger_guard` key, what their L1 leaves undecided goes straight to Tiger Guard. Core downloads it only when one of the two categories is scanned and L3 may run, and caches it below `<model_dir>/tiger_guard/<model id>`. It runs the INT8 export, `onnx/onnx_int8_x86/model_int8.onnx` on `x86_64` and `onnx/onnx_int8/model_int8.onnx` elsewhere; the larger Tiger Guard model is not used.",
        "",
        "| Model | Repository | Revision |",
        "| --- | --- | --- |",
        f"| `{field('id')}` | `{field('repository')}` | `{field('revision')}` |",
        "",
    ]


CORE_MODEL_ASSETS = ROOT / "ark-core/src/model_assets.rs"


def _spec_arguments(block: str) -> list[str]:
    """The resolved arguments of a block's `ModelSpec::new(...)`, or of the Core
    `model_assets::<NAME>` spec it names (`ModelSpec::new` or `ntdb_package`)."""
    core = re.search(r"model_assets::([A-Z0-9_]+)", block)
    if "mglinerx::MGLINERX" in block:
        block = MGLINERX_ENGINE.read_text().split("pub const MGLINERX: ModelSpec =", 1)[1].split(";", 1)[0]
    elif core and "ModelSpec::new(" not in block:
        registry = CORE_MODEL_ASSETS.read_text()
        block = registry.split(f"pub const {core.group(1)}: ModelSpec =", 1)[1].split(";", 1)[0]
    call = re.search(r"(?:ModelSpec::new|ntdb_package)\(", block)
    if not call:
        raise ValueError(f"No model spec in block: {block}")
    arguments = block[call.end() :].split(")", 1)[0]
    return [_resolve(value.strip()).strip('"') for value in arguments.split(",") if value.strip()]


def _model_spec(block: str) -> list[str]:
    """The `id, repository, revision, cache_subdir` of a block's model spec."""
    values = _spec_arguments(block)[:4]
    if len(values) != 4:
        raise ValueError(f"Unexpected model spec in block: {block}")
    return values


def _field(block: str, name: str) -> str:
    match = re.search(rf"{name}:\s*([^,\n]+)", block)
    if not match:
        raise ValueError(f"Missing {name} in AssetSpec block")
    return _resolve(match.group(1).strip())


def _resolve(value: str) -> str:
    # A string constant of `specs.rs` itself, such as the injection model name.
    specs = (ROOT / "rust/src/assets/specs.rs").read_text()
    local = re.search(
        rf'^(?:pub )?const {re.escape(value)}: &str\s*=\s*([^;\n]+);',
        specs + "\n" + CORE_MODEL_ASSETS.read_text(),
        re.M,
    )
    if local:
        return _resolve(local.group(1).strip())
    # Core's Wolf Small pin, which the injection L2 package shares.
    if value.startswith("WOLF_SMALL."):
        source = (ROOT / "ark-core/src/wolf/models.rs").read_text()
        small = _wolf_spec_block(source, "Small")
        return _field(small, value.removeprefix("WOLF_SMALL."))
    # Runtime and documentation use the same official model metadata.
    if "patronus_ark_core::warmup::" in value:
        constants = (ROOT / "ark-core/src/warmup.rs").read_text()
        for constant, literal in re.findall(r'pub const (\w+): &str\s*=\s*"([^"\n]+)";', constants):
            value = value.replace(f"patronus_ark_core::warmup::{constant}", json.dumps(literal))
    return value


def parse_native_patterns(
    path: Path, struct_name: str, registry: str = r"\w+"
) -> list[dict[str, str]]:
    """Rules of the static `struct_name` registry in `path`, in registry order.

    Entries are inline struct literals or `module::CONST` references to
    `const CONST: Struct = Struct { ... };` items in the sibling `module.rs`.
    """
    source = path.read_text()
    static_start = re.search(
        rf"pub(?:\(\w+\))? (?:static|const) {registry}:\s*&\[{struct_name}\]\s*=\s*&\[",
        source,
    )
    if not static_start:
        raise ValueError(f"Missing static {struct_name} registry in {path}")
    source = source[static_start.end():]
    body = source[:re.search(r"^\}?\];", source, flags=re.M).end()]
    reference = r"^\s*(\w+)::(\w+),\s*$"
    if re.search(reference, body, flags=re.M):
        blocks = []
        entry = rf"\b{struct_name}\s*\{{(.*?)\n\s*\}},|{reference}"
        for match in re.finditer(entry, body, flags=re.S | re.M):
            if match.group(1) is not None:
                blocks.append(match.group(1))
            else:
                blocks.append(_native_pattern_const(path.parent, struct_name, *match.group(2, 3)))
    else:
        blocks = re.findall(rf"\b{struct_name}\s*\{{(.*?)\n\s*\}}(?:,|\];)", body, flags=re.S)
    patterns = []
    for block in blocks:
        name = re.search(r'\bname:\s*"([^"]+)"', block)
        entity_group = re.search(r'\bentity_group:\s*"([^"]+)"', block)
        if name and entity_group:
            validator = re.search(r"Some\((?:\w+::)*(\w+)\)", _field(block, "validator"))
            strength = re.search(r"\bstrength:\s*(?:\w+::)*(\w+),", block)
            base_score = re.search(r"\bbase_score:\s*(\d+),", block)
            pattern = {
                "id": name.group(1),
                "entity_group": entity_group.group(1),
                "validated": validator is not None,
                "validator": validator.group(1) if validator else None,
                "strength": strength.group(1).lower() if strength else None,
                "base_score": int(base_score.group(1)) if base_score else None,
                "field_context": re.search(r"\bcaptured_value:\s*true\b", block) is not None,
                "requires_context": re.search(r"\brequires_context:\s*true\b", block) is not None,
                "scored_only": re.search(r"\bscored_only:\s*true\b", block) is not None,
                "span_group": re.search(r"\bspan_group:\s*Some\(", block) is not None,
            }
            meta = re.search(r'\bmeta:\s*RuleMeta::new\(\s*ValidatorStrength::(\w+),\s*"([^"]+)"', block)
            if meta:
                provider = re.search(r'\.with_provider\(\s*"([^"]+)"\s*\)', block)
                subtype = re.search(r"\.with_subtype\(\s*SecretSubtype::(\w+)\s*\)", block)
                pattern.update(
                    validator_strength=meta.group(1).lower(),
                    source_ref=meta.group(2),
                    provider=provider.group(1) if provider else None,
                    subtype=re.sub(r"(?<!^)(?=[A-Z])", "_", subtype.group(1)).lower() if subtype else None,
                )
            patterns.append(pattern)
    return patterns


def parse_dlp_patterns() -> list[dict[str, str]]:
    """DLP rules from the family modules, in the registry order of `rules/mod.rs`."""
    rules_dir = ROOT / "ark-core/src/detectors/dlp/rules"
    parts = re.search(r"const PARTS:[^=]*=\s*&\[(.*?)\];", (rules_dir / "mod.rs").read_text(), re.S)
    if not parts:
        raise ValueError(f"Missing DLP rule registry in {rules_dir / 'mod.rs'}")
    patterns = []
    for module, registry in re.findall(r"(\w+)::(\w+)", parts.group(1)):
        patterns.extend(parse_native_patterns(rules_dir / f"{module}.rs", "DlpPattern", registry))
    for pattern in patterns:
        if "validator_strength" not in pattern:
            raise ValueError(f"Missing RuleMeta for {pattern['id']}")
    return patterns


def _source_ref_cell(source_ref: str) -> str:
    if source_ref.startswith("https://"):
        return f"[{source_ref.removeprefix('https://').split('/')[0]}]({source_ref})"
    return f"`{source_ref}`"


def _native_pattern_const(directory: Path, struct_name: str, module: str, const: str) -> str:
    path = directory / f"{module}.rs"
    source = path.read_text() if path.is_file() else ""
    match = re.search(
        rf"\bconst {const}:\s*{struct_name}\s*=\s*{struct_name}\s*\{{(.*?)\n\}};",
        source,
        flags=re.S,
    )
    if not match:
        raise ValueError(f"Missing {struct_name} {module}::{const} in {path}")
    block = match.group(1)
    base = re.search(r"^\s*\.\.(?:(\w+)::)?(\w+)\s*$", block, flags=re.M)
    if not base:
        return block
    # Struct update (`..BASE`): the fields set here, then the others of the base.
    own = block[: base.start()]
    field = re.compile(r"^    (\w+):", flags=re.M)
    names = set(field.findall(own))
    inherited = _native_pattern_const(directory, struct_name, base.group(1) or module, base.group(2))
    kept = [
        item for item in re.split(r"^(?=    \w+:)", inherited, flags=re.M)
        if not (match := field.match(item)) or match.group(1) not in names
    ]
    return own + "".join(kept)


SCORE_PATH = ROOT / "ark-core/src/detectors/score.rs"


def score_points(path: Path = SCORE_PATH) -> tuple[dict[str, int], int, list[int], int]:
    """Validator strength, field bonus, proximity tiers and counter-context penalty of the PII and DLP score model."""
    source = path.read_text()
    body = re.search(r"pub const fn points\(self\) -> u8 \{(.*?)\n    \}", source, flags=re.S)
    context = re.search(r"pub const FIELD_CONTEXT_POINTS: u8 = (\d+);", source)
    proximity = re.search(r"pub const PROXIMITY_CONTEXT_POINTS: \[\(usize, u8\); \d+\] = \[(.*?)\];", source)
    counter = re.search(r"pub const COUNTER_CONTEXT_POINTS: u8 = (\d+);", source)
    if not body or not context or not proximity or not counter:
        raise ValueError(f"Missing score points in {path}")
    strength = {name.lower(): int(points) for name, points in re.findall(r"Self::(\w+) => (\d+),", body.group(1))}
    tiers = [int(points) for _, points in re.findall(r"\((\d+), (\d+)\)", proximity.group(1))]
    return strength, int(context.group(1)), tiers, int(counter.group(1))


def pii_competing_labels(path: Path = ROOT / "ark-core/src/detectors/pii/overlap.rs") -> list[str]:
    """Labels whose overlapping findings `balanced` and `recall` resolve to one (K07)."""
    match = re.search(r"pub const COMPETING_LABELS: \[&str; \d+\] = \[(.*?)\];", path.read_text(), re.S)
    if not match:
        raise ValueError(f"Missing COMPETING_LABELS in {path}")
    return re.findall(r'"([A-Z_]+)"', match.group(1))


def pii_secondary_labels(path: Path = ROOT / "ark-core/src/detectors/pii/overlap.rs") -> list[str]:
    """Labels whose findings inside a reported IBAN `strict` marks as secondary evidence (T07)."""
    match = re.search(r"pub const SECONDARY_IN_IBAN: \[&str; \d+\] = \[(.*?)\];", path.read_text(), re.S)
    if not match:
        raise ValueError(f"Missing SECONDARY_IN_IBAN in {path}")
    return re.findall(r'"([A-Z_]+)"', match.group(1))


def pii_spelled_out_penalty(path: Path = SCORE_PATH) -> int:
    """Points a finding loses when only the `recall` obfuscation normalization reveals it (K06)."""
    match = re.search(r"Self::Pii => -(\d+),", path.read_text())
    if not match:
        raise ValueError(f"Missing PII normalisation points in {path}")
    return int(match.group(1))


PII_LEXICON_PATH = ROOT / "ark-core/src/detectors/anchor_lexicons/pii.json"
PII_CONTEXT_PATH = ROOT / "ark-core/src/detectors/pii/context.rs"


def pii_context_lexicon(path: Path = PII_CONTEXT_PATH) -> tuple[dict[str, list[str]], list[str]]:
    """Support lexicon ids per PII label and the counter-context ids of the PII context engine."""
    source = path.read_text()
    support = re.search(r"pub static SUPPORT_LEXICON: .*? = &\[(.*?)\n\];", source, flags=re.S)
    counter = re.search(r"pub static COUNTER_LEXICON: &\[&str\] = &\[(.*?)\];", source, flags=re.S)
    if not support or not counter:
        raise ValueError(f"Missing PII context lexicon in {path}")
    labels = {
        label: re.findall(r'"(pii\.\w+)"', ids)
        for label, ids in re.findall(r'\(\s*"(\w+)",\s*&\[(.*?)\],?\s*\)', support.group(1), flags=re.S)
    }
    return labels, re.findall(r'"(pii\.\w+)"', counter.group(1))


def pii_context_lexicon_lines(labels: list[str], path: Path = PII_LEXICON_PATH) -> list[str]:
    """Catalog section: support lexicon ids per PII label and the counter-context terms."""
    entries = {entry["id"]: entry for entry in json.loads(path.read_text())}
    support, counter = pii_context_lexicon()
    lines = [
        "",
        "### PII context lexicon",
        "",
        "The context engine reads these DE/EN entries of `ark-core/src/detectors/anchor_lexicons/pii.json` "
        "(with their FR/ES/IT/NL field names where an entry lists them); "
        "`ark-core/src/detectors/pii/context.rs` maps them to labels. Support terms of a label count for "
        "rules without a field name of their own, a counter-context term counts for every label when it "
        "is nearer than every support term. As a structural key (a JSON key, CSV or table header, XML "
        "element), a term of either kind names the value it holds; keys are compared lowercased, with "
        "`_`, `-`, `.` and camelCase boundaries as spaces, optionally followed by `no`, `nr`, `number` "
        "or `nummer`. The key `iban` names no account number.",
        "",
        "| Result entity group | Support anchors |",
        "| --- | --- |",
    ]
    for label in labels:
        anchors = ", ".join(f"`{anchor}`" for anchor in support.get(label, [])) or "—"
        lines.append(f"| `{label}` | {anchors} |")
    lines.extend(["", "| Counter-context anchor | DE | EN |", "| --- | --- | --- |"])
    for anchor in counter:
        entry = entries[anchor]
        de = ", ".join(f"`{word}`" for word in entry["de"] + entry["shared"])
        en = ", ".join(f"`{word}`" for word in entry["en"] + entry["shared"])
        lines.append(f"| `{anchor}` | {de} | {en} |")
    return lines


def pii_rule_score(rule: dict, strength_points: dict[str, int], context_points: int) -> float:
    points = rule["base_score"] + strength_points[rule["strength"]]
    points += context_points if rule["field_context"] else 0
    return min(points, 100) / 100


def pii_rule_context(rule: dict) -> str:
    if rule["id"].endswith(("_bare", "_compat")):
        return "none, opt-in (off by default)"
    if rule["field_context"]:
        return "field or key"
    if rule["scored_only"]:
        return "key or proximity, `balanced`/`recall` only"
    return "key or proximity (required)" if rule["requires_context"] else "key or proximity"


def pii_rule_score_range(rule: dict, strength_points: dict[str, int], context_points: int, tiers: list[int]) -> str:
    """Score without and with the best proximity context; context-bound rules need the weakest tier."""
    if rule["field_context"]:
        return f"{pii_rule_score(rule, strength_points, context_points):.2f}"
    points = rule["base_score"] + strength_points[rule["strength"]]
    low = points + min(tiers) if rule["requires_context"] else points
    return f"{min(low, 100) / 100:.2f}–{min(points + max(tiers), 100) / 100:.2f}"


def dlp_context_lexicon(path: Path = ROOT / "ark-core/src/detectors/dlp/context.rs") -> tuple[list[str], list[str]]:
    """Support and counter-context lexicon IDs of the DLP score model (K04)."""
    source = path.read_text()
    lists = []
    for name in ("SUPPORT_LEXICON", "COUNTER_LEXICON"):
        body = re.search(rf"pub static {name}: &\[&str\] = &\[(.*?)\];", source, flags=re.S)
        if not body:
            raise ValueError(f"Missing {name} in {path}")
        lists.append(re.findall(r'"([^"]+)"', body.group(1)))
    return lists[0], lists[1]


def dlp_rule_context(rule: dict, credential_groups: set[str]) -> str:
    """Context source of a DLP rule, as `detectors::dlp::context::source` decides it."""
    if rule["entity_group"].startswith(("dlp.content.", "dlp.internal.")):
        return "none"
    if rule["span_group"]:
        return "field"
    return "proximity" if rule["entity_group"] in credential_groups else "none"


def dlp_rule_score_range(rule: dict, context: str, strength_points: dict[str, int], context_points: int) -> str:
    points = rule["base_score"] + strength_points[rule["validator_strength"]]
    if context == "field":
        return f"{min(points + context_points, 100) / 100:.2f}"
    if context == "proximity":
        return f"{min(points, 100) / 100:.2f}–{min(points + context_points, 100) / 100:.2f}"
    return f"{min(points, 100) / 100:.2f}"


DLP_CREDENTIAL_GROUPS = {
    "API_KEY", "CLOUD_KEY", "CREDENTIAL", "CRYPTO_KEY", "PASSWORD_HASH",
    "PAYMENT_KEY", "PRIVATE_KEY", "SECRET_TOKEN",
}
# Groups on by default: credential/secret groups and the classification markings (M23,
# `DEFAULT_ON_DOCUMENT_GROUPS` in `dlp.rs`).
DLP_DEFAULT_ON_GROUPS = DLP_CREDENTIAL_GROUPS | {"dlp.document.classification_marking"}

# (rule ID, model gate, default on) of the DLP relationship rules.
DLP_RELATIONSHIP_RULES = [
    ("dlp_sensitive_material", "native:sensitive_material", "unsafe_action", True),
    ("dlp_secret_transfer", "native:secret_transfer", "exfiltration", True),
    ("dlp_mcp_runtime_risk", "native:mcp_runtime_risk", "unsafe_action", False),
    ("dlp_mcp_policy", "native:mcp_policy", "dlp", False),
    ("dlp_destructive_operation", "native:destructive_operation", "unsafe_action", False),
]


# Copies of the policy metadata of Cat's published block (`core.cedar`, `dc_rules.json`).
SHELL_POLICY_DIR = ROOT / "ark-core/src/detectors/shell/testdata"
TOOL_POLICY_DIR = ROOT / "ark-core/src/detectors/tool/testdata"
CEDAR_POLICY_RE = re.compile(
    r'@id\("(?P<id>[^"]+)"\)\s*@decision\("(?P<decision>[^"]+)"\)\s*'
    r'(?:@title\("(?P<title>[^"]*)"\)\s*)?forbid\s*\(\s*principal,\s*action\s*==\s*Action::"(?P<scope>[a-z]+)"'
)


def parse_shell_policies() -> list[dict[str, str]]:
    """Cat's shipped policies, as its block carries them: `core.cedar`, then the
    translated DefenseClaw rules the loader keeps (`status == translated`, not the held-out bucket)."""
    core = [
        {
            "id": match["id"],
            "tier": "core",
            "title": match["title"] or match["id"],
            "scope": match["scope"],
            "level": f"`{match['decision']}`",
        }
        for match in CEDAR_POLICY_RE.finditer((SHELL_POLICY_DIR / "core.cedar").read_text())
    ]
    bundle = [
        {
            "id": rule["id"],
            "tier": "bundle-default",
            "title": rule.get("title") or rule["id"],
            "scope": rule.get("scope") or "segment",
            "level": "release gate",
        }
        for rule in json.loads((SHELL_POLICY_DIR / "dc_rules.json").read_text())
        if rule["status"] == "translated" and rule["bucket"] != "test"
    ]
    return sorted(core, key=lambda rule: rule["id"]) + sorted(bundle, key=lambda rule: rule["id"])


def generate_l1_rule_catalog_doc() -> str:
    pii = parse_native_patterns(ROOT / "ark-core/src/detectors/pii/pii.rs", "PiiPattern")
    strength_points, context_points, proximity_tiers, counter_points = score_points()
    dlp = parse_dlp_patterns()
    dlp_support, dlp_counter = dlp_context_lexicon()
    credential_groups = DLP_CREDENTIAL_GROUPS

    injection: dict[str, dict[str, str]] = {}
    for path in INJECTION_CATALOG_PATHS:
        payload = json.loads(path.read_text())
        for rule in payload["rules"]:
            rule_id = rule.get("canonical_id") or rule["id"]
            injection.setdefault(
                rule_id,
                {
                    "family": rule["family"],
                    "description": rule["description"],
                    "source": payload["catalog_id"],
                },
            )
    native_registry = json.loads(INJECTION_NATIVE_REGISTRY_PATH.read_text())
    for rule in native_registry["rules"]:
        injection.setdefault(
            rule["id"],
            {
                "family": rule["family"],
                "description": rule["description"].rstrip(".") + ".",
                "source": rule["model"],
            },
        )
    injection.setdefault(
        "ark.injection.structure.override_sensitive_disclosure",
        {
            "family": "instruction_override",
            "description": "Structural override plus sensitive-disclosure relationship.",
            "source": "native structural producer",
        },
    )

    lines = [
        "# L1 Rule Catalog",
        "",
        "<!-- Generated by scripts/generate_docs.py. Do not edit by hand. -->",
        "",
        "These are the stable rule IDs accepted by execution-gate `rules`. Missing IDs inherit the shared Rust/Python/API defaults below. Model gates such as `native:pii`, `native:dlp`, `native:injection_l1`, and `native:threat_l1` control complete producers; rule gates control individual entries below.",
        "",
        "For coverage and accuracy per identifier and secret type, see [L1 coverage](l1-capabilities.md); for the comparison with Presidio and the secret scanners and for speed, see [How Ark compares](../benchmarks/comparison.md).",
        "",
        f"## PII rules ({len(pii)}) {{ #pii-rules }}",
        "",
        "All PII rules except the bare and compatibility forms (`*_bare`, `*_compat`) are eligible by default when PII L1 is enabled.",
        "",
        "In the default `strict` PII mode every finding scores `1.0`. In `balanced` and `recall` "
        "a finding scores the rule base plus the validator strength "
        f"(checksum {strength_points['checksum']}, format {strength_points['format']}, none {strength_points['none']}) "
        f"plus its context, capped at 100 and divided by 100: {context_points} when the rule binds the value "
        f"to a field name, otherwise {'/'.join(str(points) for points in proximity_tiers)} for a support term "
        f"of the label near the value and -{counter_points} when a counter-context term is nearer "
        "(see [PII and DLP scoring](../concepts/pii-and-dlp-scoring.md#the-pii-score), "
        "[PII context lexicon](#pii-context-lexicon)). "
        "Rules marked `proximity (required)` report only with a support term, in every mode. "
        "Rules marked `balanced`/`recall` only report a checksum value without a field name "
        "and never run in `strict`; the value must stand alone, not inside a longer number. "
        "Rules marked `opt-in` report the bare value of an id that the default rules report only "
        "with a term of its label or after its field name; they are off in every mode until the `rules` gate "
        "enables them (see [bare formats](configuration.md#bare-formats)), then report in every mode with the "
        "validator of the id, standing alone as a word of prose (no code prefix, no SWIFT, X12 or EDIFACT field), "
        "outside a key that names another value, without a nearer counter-context term or an account, routing, "
        "customer or contract term that names the value, and not on a value that a default rule of another "
        "label reports; they score below the labelled rules. "
        "Compatibility rules (`*_compat`) are opt-in the same way and report values that the default rules "
        "reject by decision: loopback and unspecified IP addresses and SSA-unassigned SSNs. "
        "Structure: a JSON key, a `key: value`/`key=value` line, an XML element or attribute, a CSV "
        "header or a Markdown/HTML table header that a `field` rule accepts as its field name binds the value "
        "it holds to the rule in every mode, if the value matches the rule's value form in full; for the "
        "other rules a key of the label (or a counter-context key) that names exactly the value is its context "
        f"(+{context_points} or -{counter_points}) instead of proximity. "
        "Obfuscation: every rule also sees values behind zero-width characters, full-width forms "
        "and defanged separators (`[.]`, `(@)`) in every mode, and in `recall` also spelled-out e-mail "
        "separators (`[at]`, `ät`, `dot`, `punkt`) and numbers spaced character by character "
        f"(-{pii_spelled_out_penalty()}); the span is the original text and the validator decides on the "
        "normalized value. "
        "Overlaps: in `balanced` and `recall` overlapping findings of two different labels among "
        f"{', '.join(f'`{label}`' for label in pii_competing_labels())} resolve to one: an IBAN wins, then the "
        "longer value, context that supports its own label, a checksum, the higher score, the earlier rule; a "
        "finding inside a printed IBAN form (`DE64 7172 …`) yields even when its check digits fail. "
        "`strict` keeps both labels and lists "
        f"{' and '.join(f'`{label}`' for label in pii_secondary_labels())} findings inside a reported IBAN "
        "under `details.secondary_evidence`; evaluations score primary findings only.",
        "",
        "| Rule ID | Result entity group | Extra validator | Validator strength | Base | Context | Score (`balanced`/`recall`) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for rule in pii:
        lines.append(
            f"| `{rule['id']}` | `{rule['entity_group']}` | {'yes' if rule['validated'] else 'no'} "
            f"| {rule['strength']} | {rule['base_score']} | {pii_rule_context(rule)} "
            f"| {pii_rule_score_range(rule, strength_points, context_points, proximity_tiers)} |"
        )
    lines.extend(pii_context_lexicon_lines(list(dict.fromkeys(rule["entity_group"] for rule in pii))))

    lines.extend([
        "",
        f"## DLP regex rules ({len(dlp)}) {{ #dlp-regex-rules }}",
        "",
        "Rust, Python, and the Ark API enable only credential/secret entity groups and the classification markings (`dlp.document.classification_marking`: VS/GEHEIM, corporate levels, Confidential/Restricted/Internal Only, TLP 2.0, NATO/EU) by default; every other content and document class is opt-in. A marking counts where it stands as a banner (upper case, alone on its line apart from markdown or comment decoration) or as the value of a classification key (`Classification:`, `Einstufung:`, `sensitivity`), with no template/example context and no other level of its family within 160 bytes. Set a rule to `true` to opt into a broader family. Low-level detector `evaluate()` calls bypass gateway execution gates and evaluate the full detector inventory.",
        "",
        "Every credential/secret rule drops documented example and test values: a marker word (`EXAMPLE`, `SAMPLE`, `BEISPIEL` or `MUSTER` at the start or end of a word, not inside one such as `resampler`; `TEST`/`TESTKEY`, `FAKE` or `DUMMY` as a whole word; any marker repeated). Values mostly made of repeated chunks or same-character runs are dropped for fixed-format provider, key, hash, JWT, signed-URL and session-ID rules, also when a generic rule captures such a provider-shaped value. Values that need a single sequential run (`AKIA1234567890ABCDEF`) to count as low-variety, and low-variety values of generic credential assignments, are dropped only when the same or one of the three lines above calls the value an example, sample, dummy, fixture or documentation value (DE/EN).",
        "",
        "Value-capturing credential rules (assignments, URL parameters and userinfo, signatures, auth headers, cookies, CSRF tokens, connection strings) also drop placeholders (`<…>`, masks, `TODO`, `CHANGEME`, `REPLACE_ME`, `BITTE_AENDERN`, all-upper or all-lower word sequences such as `YOUR_…_HERE`, `HIER_…_EINTRAGEN`, `YOUR-API-TOKEN`) and references (`$VAR`, `${…}`, `%VAR%`, `{{var}}`, Terraform `var.x`, `os.environ[…]`, `os.Getenv`, `System.getenv`, `Environment.GetEnvironmentVariable`, `ENV.fetch`, `process.env.X` and similar environment accessors). They also drop template syntaxes (`%(name)s`, `{name}`, `%{name}`, `@name@`, `__NAME__`, `!NAME!`, `((name))`, YAML tags such as `!secret` and CloudFormation `!Ref`), secret-manager references (`op://`, `ref+…://`, `@Microsoft.KeyVault(…)`, AWS Secrets Manager/SSM ARNs, GCP `projects/…/secrets/…`, `/run/secrets/…`), `null`/`None`, `changeit`, redaction words (`REDACTED`, `***REMOVED***`, `***ENTFERNT***`) and values that only name the credential (`my-access-token`, `SECRET_PASSWORD`).",
        "",
        "Every credential/secret rule also drops the vendor-documented example values of `research/dlp/documented_values.yaml` (stored as SHA-256 of the normalized value) and JWTs with the documented example claims of jwt.io and RFC 7519; publicly known test keys listed there (Hardhat/Anvil default accounts) stay findings with `severity` `test`.",
        "",
        "Each rule carries metadata v2, and every entry of `matched_rules` in the layer details reports it: `provider` for provider-bound formats, `validator_strength` (`checksum`: check digits verified; `structure`: decoded or parsed structure verified; `format`: fixed prefix, alphabet, length or syntax shape; `none`: keyword or context only), `source_ref` (`gitleaks:<rule-id>`, vendor or specification URL, or `ark` for in-house rules; see `research/dlp/rule_sources.yaml`) and, for credential/secret rules, `severity` (`test` for provider test/sandbox credentials such as Stripe `sk_test_`, otherwise `live`) and `subtype` (taxonomy v2: what the value is within its group, see [DLP taxonomy](result-schema.md#dlp-taxonomy)). Provider, key and JWT rules drop values whose Shannon entropy is below 3.0 bits per character.",
        "",
        "Prefix rules (provider tokens, `dlp_eth_private_key`, `dlp_btc_wif`, `dlp_jwt_token`) report a value only as a whole token: the characters right before and after it are no `[A-Za-z0-9_]` and none of the provider alphabet (`-` for base64url-style tokens), so a prefix inside an identifier (`load_hf_…`) or a hex run (Cargo.lock checksum, sha256 digest) is no finding. A value with a `+` or `/` neighbour inside a base64 run of at least 16 characters with upper case, lower case and digits (go.sum hash, npm integrity, data URI) is part of the blob. Escapes that end in a letter or digit (`\\n`, `\\t`, `\\uHHHH`, `\\xHH`, URL `%HH`) still delimit a token.",
        "",
        "`dlp_eth_private_key` also needs a key context: `0x` and 64 hex digits is as often a transaction or block hash, a state or Merkle root, an event topic or a CREATE2 salt, so the value counts only next to a key term (private key, privkey, secret key, signing key, mnemonic, keystore, privater/geheimer Schlüssel; on its own line also wallet, signer, accounts, pk, key, Schlüssel), and not where a hash, root, ID or chain-data term (tx hash, transactionHash, blockHash, Transaktionshash, checksum, Prüfsumme, root, Zustandswurzel, topic, salt, nonce, public key …) labels it. The context is the value's line and up to five lines above it, back to the previous hex value; a term after the value counts on its line within a short gap unless it names the next field. A label (only separators between term and value, also across line breaks) decides; without one, a key term proper anywhere in the context supports the value (chat replies, mail bodies), otherwise the nearest term decides. Wallet and signer terms count only on the value's line or as its label. The value must also be a secp256k1 scalar (1 ≤ k < n). The gate applies in every DLP mode.",
        "",
        "`dlp_btc_wif` verifies Base58Check: the version byte of mainnet (`0x80`; `5…` uncompressed, `K…`/`L…` compressed) or of testnet, signet and regtest (`0xef`; `9…`, `c…`), a secp256k1 scalar (1 ≤ k < n) and the `0x01` flag of compressed keys. Testnet keys have severity `test`. The rule scores at `checksum` strength, so a bare WIF key stays in `balanced`; a nearer checksum, hash or ID term still drops it there.",
        "`dlp_bip39_seed_phrase` reports BIP39 seed phrases: 12, 15, 18, 21 or 24 lowercase words of one official word list (English, Italian, Portuguese, Czech, Spanish, French; Spanish and French words with or without their accents, in NFC or NFD) whose checksum holds, in a line, comma-separated, as a quoted array, numbered or one word per line; the span runs from the first to the last word. A run of more than 27 list words is a word list; only its lines of 12 to 27 list words may hold phrases (two phrases on consecutive lines, a phrase before a line of list words). The published BIP39 test vectors and phrases that repeat more than two words are no findings, and 12- and 15-word phrases (4- and 5-bit checksum) also need numbered words or a context term (seed, mnemonic, recovery, phrase, wallet, backup, passphrase, Wiederherstellung …) in the 200 bytes before them.",
        "",
        "`dlp_github_token` verifies the CRC32 of GitHub tokens: `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` and exactly 36 base62 characters, of which the last six are the CRC32 of the first 30 as base62 digits; `dlp_github_pat` takes `github_pat_` and exactly 82 characters. A longer or shorter body is no token. The rule scores at `checksum` strength, so a bare token stays in `balanced`, also next to a counter term. A generic assignment, URL or header rule does not report a value that starts with a whole `gh…_` token shape whose CRC32 fails.",
        "",
        "`dlp_npm_token` verifies the CRC32 of npm tokens: `npm_` and exactly 36 base62 characters, of which the last six are the CRC32 of the first 30, as for GitHub tokens; it scores at `checksum` strength, and a generic rule does not report an `npm_` token shape whose CRC32 fails. `dlp_gitlab_pat` takes `glpat-` and exactly 20 characters or the routable form (payload, `.`, a two-character version and a seven-character base36 check value, which is not verified; or the current form with `.01.`, the payload length as two base36 digits and a seven-digit base36 CRC32). `dlp_gitlab_token` takes the other documented GitLab prefixes with the lengths of the gitleaks rules: deploy (`gldt-`), runner (`glrt-`, or `glrtr-` when created through a registration token; also routable), workspace (`glwt-`, routable only), runner registration (`GR1348941`), pipeline trigger (`glptt-`, 40 lower-case hex digits), feed (`glft-`), incoming mail (`glimt-`), Kubernetes agent (`glagent-`), CI/CD job (`glcbt-`), SCIM (`glsoat-`) and feature flag client tokens (`glffct-`); `dlp_gitlab_oauth_secret` takes OAuth application secrets (`gloas-` and 64 characters) as `API_KEY` with subtype `secret_key`.",
        "",
        "DevOps and package-registry tokens are `SECRET_TOKEN` with subtype `access_token`: `dlp_dockerhub_token` takes Docker Hub personal (`dckr_pat_`) and organization (`dckr_oat_`) access tokens with 27 base64url characters; `dlp_pypi_token` takes `pypi-` and the base64url of a Macaroon V2 for `pypi.org` or `test.pypi.org` (severity `test`) and parses it completely (version, header with location and identifier, caveat sections, 32-byte signature) at `structure` strength; `dlp_rubygems_token` takes `rubygems_` and 48 lower-case hex digits; `dlp_cratesio_token` takes `cio` and 32 alphanumerics with upper- and lower-case letters; `dlp_packagist_token` takes the Private Packagist prefixes `packagist_ort_`, `packagist_out_`, `packagist_uut_` and `packagist_cut_`, 60 hex digits and the CRC32 of prefix and random part as eight hex digits at `checksum` strength (a generic rule does not report a Packagist token shape whose CRC32 fails); `dlp_jfrog_token` takes Artifactory API keys (`AKCp` and 69 alphanumerics) and reference tokens (`cmVmd` and 59); `dlp_terraform_cloud_token` takes HCP Terraform tokens (14 alphanumerics, `.atlasv1.`, 60 to 70 characters); `dlp_pulumi_token` takes `pul-` and 40 hex digits; `dlp_vault_token` takes Vault service (`hvs.`, 90 to 120 characters) and batch tokens (`hvb.`, 138 to 300); `dlp_vault_legacy_token` takes pre-1.10 service tokens (`s.` and 24 alphanumerics with both cases) only with `vault` on the value's line or up to five lines above it; `dlp_doppler_token` takes the documented Doppler prefixes (`dp.pt.`, `dp.ct.`, `dp.st.` with an optional scope, `dp.sa.`, `dp.said.`, `dp.scim.`, `dp.audit.`) with 40 to 44 alphanumerics.",
        "",
        "CI and hosting tokens carry the provider's entity group and subtype. Prefix rules with a token boundary: `dlp_azure_devops_pat` takes Azure DevOps PATs since 2024 (84 alphanumerics with the signature `AZDO` at positions 76 to 80, upper- and lower-case letters); `dlp_circleci_token` takes CircleCI personal (`CCIPAT_`) and project (`CCIPRJ_`) API tokens (a base58 UUID, `_` and 40 hex digits); `dlp_vercel_token` takes the Vercel prefixes `vcp_`, `vci_`, `vca_`, `vcr_` and `vck_` with 56 alphanumerics of both cases; `dlp_netlify_token` takes `nfp_` and 36 characters; `dlp_flyio_token` takes Fly.io OAuth tokens (`fo1_` and 43 characters); `dlp_heroku_api_key` takes `HRKU-AA` and 58 characters; `dlp_render_api_key` takes `rnd_` and 24 to 64 alphanumerics of both cases only with `render` on the value's line or up to five lines above it (Render documents no length); `dlp_cloudflare_origin_ca_key` takes `v1.0-`, 24 and 146 hex digits; `dlp_digitalocean_token` takes `dop_v1_`, `doo_v1_` and `dor_v1_` with 64 hex digits. `dlp_flyio_macaroon_token` takes Fly.io macaroon tokens (`fm1a_`, `fm1r_`, `fm2_` and 100 to 4096 base64 characters) without a token boundary, since `/` and `+` belong to the token. Key-anchored rules report the value under a key that names the provider and ends in a credential noun right before the separator (`TRAVIS_API_TOKEN=`, `\"netlify_auth_token\":`, `Heroku-API-Schlüssel:`, `Circle-Token:`): `dlp_bitbucket_client_secret` (64 characters, `API_KEY` with subtype `secret_key`), `dlp_azure_devops_legacy_pat` (52 lower-case alphanumerics under `azure devops`, `azdo` or `vsts`), `dlp_circleci_legacy_token` (40 hex digits), `dlp_travis_token` (22 alphanumerics), `dlp_vercel_legacy_token` (24 alphanumerics), `dlp_netlify_legacy_token` (40 to 46 characters), `dlp_heroku_legacy_api_key` and `dlp_railway_token` (UUIDs) and `dlp_cloudflare_api_key` (API tokens with 40 characters, Global API Keys with 37 hex digits). IDs under provider keys without a credential noun (`HEROKU_APP_ID`, `CIRCLE_SHA1`, `RAILWAY_PROJECT_ID`, `CLOUDFLARE_ZONE_ID`) are no credentials.",
        "",
        "Observability tokens and keys: tokens are `SECRET_TOKEN` with subtype `access_token`, keys `API_KEY` with subtype `api_key`. Prefix rules with a token boundary: `dlp_newrelic_user_api_key` takes `NRAK-` and 27 alphanumerics; `dlp_newrelic_insert_key` takes `NRII-` and 32 or 25 characters; `dlp_newrelic_license_key` takes 32 hex digits, or `eu01xx` and 26, and the suffix `FFFFNRAL`; `dlp_sentry_user_token` takes `sntryu_` and 64 hex digits; `dlp_grafana_service_account_token` takes `glsa_`, 32 alphanumerics, `_` and the CRC32 of everything before that `_` as the hex of its little-endian bytes at `checksum` strength (a generic rule does not report a `glsa_` shape whose CRC32 fails); `dlp_dynatrace_token` takes `dt0c01` or `dt0s01` to `dt0s16`, the 24-character public and the 64-character secret portion. Base64 tokens, without a token boundary since `/` and `+` belong to them, are decoded and parsed at `structure` strength: `dlp_sentry_org_token` (`sntrys_`, the base64 of a JSON payload with a numeric `iat`, `_` and 43 base64 characters), `dlp_grafana_api_key` (the base64 of `{\"k\",\"n\",\"id\"}`, starting with `eyJrIjoi`) and `dlp_grafana_cloud_token` (`glc_` and the base64 of a JSON object with the key in `k`). Key-anchored rules report a value under a key that names the provider and ends in a credential noun right before the separator: `dlp_datadog_api_key` (32 hex digits or 40 characters under `datadog` or a leading `dd_`/`dd-`/`ddApi`/`ddApp`; the public client token `pub` and 32 hex digits is no secret for any rule), `dlp_newrelic_legacy_license_key` (40 hex digits), `dlp_sentry_auth_token` (64 hex digits), `dlp_splunk_hec_token` (a GUID, also after `Authorization: Splunk`), `dlp_elastic_api_key` (`id:api_key` with 20 and 22 base64url characters or its base64, also after `Authorization: ApiKey`; decoded and split at `structure` strength), `dlp_honeycomb_api_key` (22 alphanumerics with both cases or 32 hex digits, also in the `x-honeycomb-team` header and `OTEL_EXPORTER_OTLP_HEADERS`) and `dlp_pagerduty_api_key` (20 characters with both cases or a 32-hex integration key; in the `Token token=` scheme, which Rails shares, only with `pagerduty` on the value's line or up to five lines above it). `dlp_sentry_dsn_secret` reports the secret key of a legacy DSN (`https://<public key>:<secret key>@host/<project id>`, `API_KEY` with subtype `secret_key`); a DSN with the public key only is safe to expose and no finding.",
        "",
        "`dlp_aws_access_key` takes the credential prefixes of the IAM unique-ID table: `AKIA` (long-term), `ASIA` (temporary), `ABIA` (STS service bearer token), `ACCA` (context-specific credential) or legacy `A3T` and one more character, then exactly 16 Base32 characters (`A-Z`, `2-7`). Group, user, role, policy and other unique IDs (`AGPA`, `AIDA`, `AROA`, `ANPA` …) are no credentials. `dlp_aws_secret_key` takes 40 base64 characters with upper and lower case letters as a whole run, only in structural AWS context: after an AWS key name or label (`aws_secret_access_key`, `AwsSecretAccessKey`, `aws.secretKey`, `AWS-Secret-Access-Key`, `SecretAccessKey`; in prose up to two lines on), right after an access key ID (SDK call, IAM credentials CSV, CLI), or after a generic `secret_key`, `secret-key` or `secretKey` with AWS context within five lines above or two below (an access key ID or `access_key` key, Terraform `provider \"aws\"` or `backend \"s3\"`, `amazonaws.com`, `aws` as a name part). Hex digests, longer base64 runs and single-case values are no secret key.",
        "",
        "The generic credential rules need password likeness. `dlp_password_assignment` and `dlp_generic_credential_assignment` drop a value that is a code expression (call, index or member access, `Token::…` path, type annotation such as `str`, `string|null`, `Option<&str>`, `Arc<…>`, format placeholder `%s`, ABNF repetition), a key or label ending in `:`, a file path, or that follows a shell variable used as key (`$PWD:/work`); a quoted value is a string literal and only checked for paths and stand-ins. A value of letters and `_`/`-`/`.` only is dropped if it is a DE/EN dictionary word sequence or word form (`falsch`, `abgelaufen`, `stored`, `case-sensitive`), names a credential in one naming convention (`GIT_PASSWORD`, `passwordGenerator`, `clientSecret`) or is a test stand-in (`password`, `pass`, `topSecret`, `realtoken`, `foo001`). A value with a digit or another symbol is never a word, so weak but real passwords (`hunter2`, `Sommer2026!`, `P@ssw0rd`, `letmein`, `abcabcabcabc`) stay findings. `dlp_url_userinfo_password` reads the password percent-decoded (`p%40ss` is `p@ss`) and drops stand-ins and credential names as passwords, also masked with leetspeak digits and symbols (`user:pass`, `user:secret`, `user:p%40ssw%24rd`, `token:MY_GITHUB_TOKEN`), and the pseudo-password `x-oauth-basic`; a chosen password keeps its encoded span; `dlp_url_userinfo_token` reports the token in the username of `https://<token>:x-oauth-basic@…` as `SECRET_TOKEN` (subtype `access_token`) if it has two character classes, at least 3 bits of entropy per character and no sequential or repeated runs.",
        "",
        "Connection strings report the password per scheme. `dlp_connection_string_password` (subtype `connection_string`, `structure` strength) takes the `password`/`pwd` key of a `;`-separated key/value string with a server, data source, address, host, DSN, driver or provider key or after a `jdbc:` URL (ADO.NET, ODBC with `{…}` values, OLE DB, JDBC SQL Server and DB2 properties), of a libpq keyword/value string with a host and a database, user or port (`host=db dbname=app user=app password=…`; keyword arguments of a call such as `connect(host=\"db\", password=…)` are no libpq string), the `password`/`pwd` query parameter of a database or broker URL (`jdbc:mysql://db/app?user=app&password=…`, also `&amp;` and `&#38;` in XML; a web URL stays with `dlp_credential_in_url`) and the password of an Oracle thin/OCI URL (`jdbc:oracle:thin:user/…@host`). A bare value runs to the `;`, a quote, the line end or the next libpq `key=` and may hold spaces. `dlp_ldap_bind_password` (subtype `password`) takes the LDAP simple-bind password of `ldapsearch`/`ldapmodify`/`ldapadd`/`ldapdelete`/`ldappasswd`/`ldapwhoami`/`ldapcompare`/`ldapmodrdn`/`ldapexop` `-w`, of `bindpw`/`bind_pw`/`bindCredential` keys, of SSSD `ldap_default_authtok` and of the Apache `AuthLDAPBindPassword` directive (a directive without `=` or `:` only at the start of its line); `-W` prompts and has no value. Both drop stand-ins and credential names, also in leetspeak (`Password=password;`, `Pwd=s3cr3t;`, `-w secret`, `Password=myPassword;`), and win the overlap against the generic assignment and URL parameter matches of the same value. `dlp_url_userinfo_password` also takes a userinfo without a username (`redis://:…@host`).",
        "",
        "URL credentials. `dlp_credential_in_url` and the generic assignment drop a URL parameter that is a CSRF parameter itself, a `token` next to a pagination, cursor or CSRF parameter (`page`, `per_page`, `cursor`, `offset`, `limit`, `after`, `before`, `_csrf`, `authenticity_token` …) and the `secret` of an otpauth:// URI. `dlp_signed_url_signature` needs the structure of a signed URL: `X-Amz-Signature` or `X-Goog-Signature` next to another parameter of its scheme (`Algorithm`, `Credential`, `Date`, `Expires`), `Signature` next to `Expires`, `Key-Pair-Id`, `Policy`, `AWSAccessKeyId` or `GoogleAccessId`, Azure SAS `sig` next to `sv` and `se` or `sp`. Both take `&amp;` and `&#38;` as the parameter separator of XML and HTML attribute values and `.config` files, so an `api_key`, `token` or `secret` of `<add value=\"https://…&amp;api_key=…\">` keeps `dlp_credential_in_url` instead of the generic assignment. `dlp_auth_url_token` (subtype `auth_url`) reports the token of an auth URL: OAuth `access_token`/`id_token`/`refresh_token` in a redirect query or fragment, an authorization `code` next to `state` or on a callback/redirect/oauth/authorize path, reset, magic-link, login, invitation, confirmation and verification tokens as a query parameter or a path segment (`/reset-password/…`, `/invitations/accept/…`, `/einladung/…`); the token looks issued (16+ characters, two character classes, 3 bits of entropy) and is no UUID or hex digest. `dlp_otp_secret` (subtype `otp_secret`, `structure` strength) reports the Base32 secret of an otpauth://totp or hotp URI and an upper-case Base32 seed after a TOTP/OTP/2FA/MFA/authenticator secret, seed or key name (in prose up to 40 characters before the `:`); the seed has at least 16 characters (80 bits), an RFC 4648 length or padding and no repeated or sequential runs, and the Key Uri Format example seed is a documented value.",
        "",
        "Passwords on CLI command lines. `dlp_cli_password` (subtype `password`, `format` strength, structural credential tier) takes the password of `curl -u`/`--user user:…`, of the MySQL/MariaDB clients `-p…` (attached; `-p db` prompts) and `--password=…`, of a shell `PGPASSWORD=…`, `sshpass -p`, `docker`/`podman login -p`/`--password` (not `--password-stdin`), `htpasswd` in batch mode (`-b`: the last argument), PowerShell `ConvertTo-SecureString` with a quoted literal and `-AsPlainText` (also piped), and `net use \\\\server\\share` with a password before or after `/user:`. The option may follow the tool within its line or `\\`-continued lines, not past `|`, `;` or `&`. Prompts (`curl -u user`, `mysql -p db`, `net use … *`), `sshpass -e`/`-f`, shell, CI and template references and stand-ins are no findings.",
        "",
        "Credential files. `dlp_netrc_password` (subtype `password`, `format` strength, structural credential tier) takes the password of a `.netrc`/`_netrc` entry: `machine <host>` (a dotted name, an address or `localhost`) or `default login <user>`, up to three `login`/`account`/`port` pairs and `password <value>`, also one token per line; curl also reads a quoted value. `dlp_docker_config_auth` (subtype `password`, `structure` strength) takes the `auth` value of a Docker/Podman `config.json`/`auth.json` registry entry, also in an escaped `.dockerconfigjson` string, when it decodes to `user:password` like a Basic credential. References, stand-ins, empty and credential-helper entries are no findings. `.npmrc` `_authToken`/`_password`, `.pypirc`, Maven `settings.xml`, `NuGet.Config` and `.s3cfg` keys are covered by the generic assignment and AWS rules.",
        "",
        "Before any regex runs, one Aho-Corasick pass finds the prefilter keywords of all rules (ASCII case-insensitive); a rule whose keywords are absent is skipped. The three rules without a literal have a structural prefilter instead: `dlp_discord_token` needs a run of 23 alphanumerics, `dlp_btc_wif` a run of 51 Base58 characters, `dlp_bip39_seed_phrase` an ASCII letter or digit, and its regex runs only where one pass over the words of the text finds a phrase. Where every match starts a bounded number of bytes before a keyword (for example `dlp_generic_credential_assignment`), the rule is only tried at those positions, in text order. Every gate is proven from the rule's regex, so the findings are the same as a full scan; a text with LONG S or KELVIN SIGN, which case-insensitive rules match for `s` and `k`, runs every rule on the whole text (`rust/tests/dlp_rule_prefilter.rs`).",
        "",
        "Overlapping credential/secret findings keep one span: a span that only adds quotes or a trailing `;`/`,` to a tighter span of the same tier gives way to it; a fixed-format match strictly inside a longer fixed-format value of another rule, or a match of a keywordless rule inside a longer secret value, is a substring artefact; then the tier decides — provider and key-material rules > platform-format tokens (JWT, bearer, CSRF, session cookie, URL signature) > password hashes > structural credentials (URL userinfo and parameters, Basic auth, connection strings, LDAP bind, CLI and credential-file passwords) > generic assignments —, within a tier the stronger validator, then the registry order. A generic key that is the userinfo of a URL (`https://token:…@host`) belongs to the URL credential. Suppressed matches stay in `matched_rules` with `suppressed_by`; identifier and content classes keep overlapping spans (see [Evidence spans](result-schema.md#evidence-spans)).",
        "",
        "In the default `strict` DLP mode every finding scores `1.0`. In `balanced` and `recall` ("
        "the PII thresholds of the [mode table](result-schema.md#pii-score-and-modes)) a finding scores the rule base plus the validator strength "
        f"(checksum {strength_points['checksum']}, structure {strength_points['structure']}, format {strength_points['format']}, "
        f"none {strength_points['none']}) plus its context, capped at 100 and divided by 100: {context_points} for a "
        "`field` rule, which captures the value behind a field name of its own; for a `proximity` rule "
        f"{'/'.join(str(points) for points in proximity_tiers)} for a credential term near the value "
        f"({', '.join(f'`{lexicon_id}`' for lexicon_id in dlp_support)}) and -{counter_points} when a "
        f"digest, hash or ID term ({', '.join(f'`{lexicon_id}`' for lexicon_id in dlp_counter)}) is nearer; "
        "`none` rules score without context. A scored mode keeps the `strict` spans whose score reaches the "
        "threshold (see [PII and DLP scoring](../concepts/pii-and-dlp-scoring.md#the-dlp-score)). The score column "
        "shows the score without counter-context.",
        "",
        "| Rule ID | Result entity group | Subtype | Provider | Validator | Source | Extra validator | Default | Base | Context | Score (`balanced`/`recall`) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for rule in dlp:
        provider = f"`{rule['provider']}`" if rule["provider"] else "–"
        subtype = f"`{rule['subtype']}`" if rule["subtype"] else "–"
        context = dlp_rule_context(rule, credential_groups)
        score_range = dlp_rule_score_range(rule, context, strength_points, context_points)
        lines.append(
            f"| `{rule['id']}` | `{rule['entity_group']}` | {subtype} | {provider} | `{rule['validator_strength']}` | {_source_ref_cell(rule['source_ref'])} | {'yes' if rule['validated'] else 'no'} | {'on' if rule['entity_group'] in DLP_DEFAULT_ON_GROUPS else 'off'} | {rule['base_score']} | {context} | {score_range} |"
        )

    lines.extend([
        "",
        f"## Relationship rules ({len(DLP_RELATIONSHIP_RULES)})",
        "",
        "These rules use the shared source-bound component contract and emit finding spans. Their evidence includes action/target relations or MCP tool/argument components. They keep their `dlp_` rule IDs but report under the category shown.",
        "",
        "| Rule ID | Model gate | Category | Default |",
        "| --- | --- | --- | --- |",
        *(
            f"| `{rule_id}` | `{gate}` | `{category}` | {'on' if default else 'off'} |"
            for rule_id, gate, category, default in DLP_RELATIONSHIP_RULES
        ),
        "",
        f"## Injection rules ({len(injection)}) {{ #injection-rules }}",
        "",
        "Injection rule IDs gate versioned catalog entries, native evidence producers, and the structural producer. Several source rules can intentionally share one canonical ID; the table lists each effective gate once.",
        "",
        "Each rule reports under the category of its attack class: a jailbreak rule under `jailbreak`, a request for the system prompt under `prompt_extraction`, and so on. A rule runs only when its category is selected. The result keeps the rule family as `class_name` (for example `guardrail_tamper` or `instruction_leak`); `category` names the attack class.",
        "",
        "| Rule ID | Category | Family | Description | Source |",
        "| --- | --- | --- | --- | --- |",
    ])
    rule_categories = json.loads(INJECTION_RULE_CATEGORIES_PATH.read_text())["categories"]
    for rule_id, rule in sorted(injection.items()):
        description = rule["description"].replace("|", "\\|").replace("\n", " ")
        category = rule_categories.get(rule_id, "injection")
        lines.append(
            f"| `{rule_id}` | `{category}` | `{rule['family']}` | {description} | `{rule['source']}` |"
        )
    threat = json.loads((ROOT / "ark-core/src/detectors/threat/rules.json").read_text())["rules"]
    lines.extend([
        "", f"## Threat rules ({len(threat)})", "",
        "Each rule reports under its attack-class category and runs when that category is selected. Matches report risky operations, not proof of malicious intent. See [Threat rules](threat-classes.md#threat-rules) for what they look for and their limits.", "",
        "| Rule ID | Category | Family | Related upstream rule groups |", "| --- | --- | --- | --- |",
    ])
    for rule in threat:
        lines.append(f"| `{rule['id']}` | `{rule['class_name']}` | `{rule['family']}` | {', '.join(rule['upstream_groups'])} |")
    shell = parse_shell_policies()
    lines.extend([
        "", f"## Shell command policies ({len(shell)}) {{ #shell-command-policies }}", "",
        "Cedar policies of Cat, the `shell_command` detector (see [Check shell commands](../how-to/check-shell-commands.md)). "
        "The rule ID is `cat.` plus the policy ID that verdicts report: `{\"rules\": {\"cat.core.remote_to_exec\": false}}` "
        "turns that policy off like any other L1 rule; a missing ID keeps the policy on. `core` policies ship with Ark at their `@decision` level; `bundle-default` "
        "policies take the level that the release's validation gate set in the bundle's `policy_levels.json` "
        "(`block` or `ask`; a `rejected` policy is not loaded). User policies (`user.*`, rule ID `cat.user.*`) from `policy_dirs` are rules too. "
        "`segment` policies read one command segment, `command` policies the whole command.", "",
        "| Rule ID | Title | Tier | Scope | Level |", "| --- | --- | --- | --- | --- |",
    ])
    for rule in shell:
        title = rule["title"].replace("|", "\\|")
        lines.append(f"| `cat.{rule['id']}` | {title} | `{rule['tier']}` | `{rule['scope']}` | {rule['level']} |")
    tool = sorted(CEDAR_POLICY_RE.finditer((TOOL_POLICY_DIR / "core.cedar").read_text()), key=lambda m: m["id"])
    lines.extend([
        "", f"## Tool call policies ({len(tool)}) {{ #tool-call-policies }}", "",
        "Cedar policies of Husky, the `tool_call` detector (see [Check tool calls](../how-to/check-tool-calls.md)). "
        "The rule ID is `tool.` plus the policy ID that verdicts report: `{\"rules\": {\"tool.core.secret_read\": false}}` "
        "turns that policy off; a missing ID keeps the policy on. `core` policies ship with Ark at their `@decision` "
        "level. User policies (`user.*`, rule ID `tool.user.*`) from `policy_dirs` are rules too.", "",
        "| Rule ID | Title | Level |", "| --- | --- | --- |",
    ])
    for match in tool:
        title = (match["title"] or match["id"]).replace("|", "\\|")
        lines.append(f"| `tool.{match['id']}` | {title} | `{match['decision']}` |")
    return "\n".join(lines) + "\n"


def _fetch_json(url: str):
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)


def _snapshot_key(asset: Asset) -> str:
    return f"{asset.repo}@{asset.revision}"


def fetch_asset_snapshot(assets: list[Asset]) -> dict:
    """Sizes of every asset at its pinned revision, and the runtime files of each NTDB
    L2 package, read from its manifest at the pin."""
    snapshot = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "https://huggingface.co/api/models/{repo}/revision/{revision}?blobs=true",
        "repos": {},
        "ntdb_package_files": {},
    }
    for package in parse_ntdb_packages():
        if not package.default_strategy:
            continue
        prefix = f"{package.source_prefix}/" if package.source_prefix else ""
        url = (
            f"https://huggingface.co/{package.repo}/resolve/{package.revision}/"
            f"{prefix}{NTDB_PACKAGE_MANIFEST}"
        )
        try:
            manifest = _fetch_json(url)
        except urllib.error.URLError:
            # The repository error is recorded with the sizes below.
            continue
        snapshot["ntdb_package_files"][package.destination_path] = ntdb_package_files(manifest)

    assets = assets + ntdb_package_assets(snapshot)
    for key in sorted({_snapshot_key(asset) for asset in assets}):
        repo, revision = key.split("@", 1)
        url = f"https://huggingface.co/api/models/{repo}/revision/{revision}?blobs=true"
        try:
            payload = _fetch_json(url)
        except urllib.error.HTTPError as exc:
            snapshot["repos"][key] = {"error": f"HTTP {exc.code}", "files": {}}
            continue
        except urllib.error.URLError as exc:
            snapshot["repos"][key] = {"error": str(exc.reason), "files": {}}
            continue
        needed = {asset.source_path for asset in assets if _snapshot_key(asset) == key}
        files = {
            sibling["rfilename"]: sibling.get("size")
            for sibling in payload.get("siblings", [])
            if sibling.get("rfilename") in needed
        }
        snapshot["repos"][key] = {
            "sha": payload.get("sha"),
            "last_modified": payload.get("lastModified"),
            "files": files,
        }
    return snapshot


def load_snapshot() -> dict:
    if SNAPSHOT_PATH.exists():
        return json.loads(SNAPSHOT_PATH.read_text())
    return {"generated_at": None, "repos": {}}


def asset_size(asset: Asset, snapshot: dict) -> int | None:
    repo = snapshot.get("repos", {}).get(_snapshot_key(asset), {})
    value = repo.get("files", {}).get(asset.source_path)
    return value if isinstance(value, int) else None


def format_size(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "unknown"
    if num_bytes == 0:
        return "0 B"
    mib = num_bytes / (1024 * 1024)
    if mib >= 1:
        return f"{mib:.1f} MiB"
    kib = num_bytes / 1024
    return f"{kib:.1f} KiB"


def ntdb_package_table(packages: list[NtdbPackage]) -> list[str]:
    lines = [
        "## NTDB L2 Packages",
        "",
        "NTDB L2 packages are manifest-first and revision-pinned: the runtime downloads `manifest.json` and every runtime file it references from the immutable Hugging Face commit listed below. The current packages use the mmBERT encoder and a LightGBM promoter; the runtime rejects any other package format version.",
        "",
        "For mmBERT packages, Patronus Ark generates `tokenizer.mmbpe` locally after the verified asset download. The former `.kit` runtime is no longer supported. The original `tokenizer.json` remains the canonical fallback.",
        "",
        "| Category | Model | Repository | Revision | Source prefix | Cache path |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for package in packages:
        lines.append(
            f"| {package.category} | `{package.model}` | `{package.repo}` | `{package.revision}` | `{package.source_prefix}` | `{package.destination_path}` |"
        )
    lines.append("")
    return lines


def block_pin_lines() -> list[str]:
    """The Cat and Husky block releases with their pins, from `ark-core/src/warmup.rs`."""
    constants = (ROOT / "ark-core/src/warmup.rs").read_text()

    def const(name: str) -> str:
        return re.search(rf'pub const {name}: &str =\s*"([^"]+)";', constants).group(1)

    lines = [
        "## Cat and Husky model blocks", "",
        "`shell_command` (Cat) and `tool_call` (Husky) are the L1 categories with a model file: one block each "
        "(`block.safetensors`, format `patronus.block/1`), fetched with the release's `config.json`, which must name the "
        "block type and list the pinned SHA-256. Both follow `download` / `download_categories`. At load the block's "
        "SHA-256 must equal its pin (`ShellConfig.block_sha256` / `ToolConfig.block_sha256`, defaults below). A "
        "block holds the model, the core policies and their levels (Cat also the translated DefenseClaw rules); Ark "
        "compiles in no copy of them. Cat's block is refused when its DefenseClaw rules do not match the "
        "`dc_rules_sha256` it records, Husky's when its Cedar schema differs from the one Ark is built with, and "
        "both when their shell vocabulary differs from Ark's. Ark Core loads the same blocks from "
        "`ShellConfig.block_path` and `ToolConfig.block_path`. Each repository also has `block.py`, a one-file "
        "reference implementation that runs the same block without Ark.", "",
        "| Category | Repository | Revision | Block SHA-256 | Cache path |", "| --- | --- | --- | --- | --- |",
    ]
    for category, prefix, path_fn in (("shell_command", "SHELL", "shell_block_path"), ("tool_call", "TOOL", "tool_block_path")):
        destination = _block_destination(constants, path_fn)
        lines.append(f"| `{category}` | `{const(prefix + '_REPOSITORY')}` | `{const(prefix + '_REVISION')}` | "
                     f"`{const(prefix + '_BLOCK_SHA256')}` | `{destination}/{const('BLOCK_FILE')}` |")
    return lines + [""]


def generate_assets_doc(assets: list[Asset], snapshot: dict) -> str:
    assets = sorted(
        assets + ntdb_package_assets(snapshot),
        key=lambda asset: (CATEGORY_ORDER.index(asset.category), asset.level),
    )
    lines = [
        "# Asset Downloads",
        "",
        "<!-- Generated by scripts/generate_docs.py. Do not edit by hand. -->",
        "",
        "Patronus Ark does not bundle model assets in the Rust crate or Python wheel. Rust-native rule-based scanners run without downloads; the exceptions are the L1 `shell_command` and `tool_call` categories, which load the Cat block (`cat-shell-risk-commander`) and the Husky block (`husky-tool-call-commander`). Model-backed categories load their assets from the revision-pinned Hugging Face repositories listed below.",
        "",
        "## Cache Location",
        "",
        "Assets are stored below `cache_root`, or below the platform cache directory when it is unset; see [Installation](getting-started/installation.md) for the default per platform. Each category has its own folder, for example `injection/`, `sensitive_document/`, `shell_command/`, or `dynamic_pii/`.",
        "",
        "## Offline And Missing-Asset Behavior",
        "",
        "- `download: never` disables network downloads even when `download_categories` is set.",
        "- Existing cached assets are still used in offline mode.",
        "- `prepare_assets()` downloads and verifies configured model assets without initializing model runtimes.",
        "- Asset preparation moves the weights of each downloaded ONNX graph (Wolf Defender, L3, mGLiNERx) into a data file next to it (`model.onnx.data`), once, so ONNX Runtime memory-maps them instead of copying them onto the heap. The weights are copied byte for byte; the rewrite is kept only when the downloaded file can be rebuilt from it exactly. The cache needs about as much disk space as before, since the graph file shrinks by what moves into the data file. Local Wolf bundles that Ark did not download are left as they are.",
        "- `asset_readiness()` verifies the local cache without downloading or warming models.",
        "- `warmup_from_local_assets()` initializes configured runtimes strictly from the local cache and has no download path.",
        "- `warmup()` remains the combined compatibility operation: asset preparation followed by offline runtime warmup.",
        "- If required assets are missing and downloads are disabled for that category, asset preparation fails; native scanners still run where available.",
        "- Failed downloads for required assets return an error from `prepare_assets()` and therefore from compatibility `warmup()`.",
        "- Set `PATRONUS_L3_PRECISION=fp16` to select pinned FP16 ONNX files where available; Linux `x86_64` production deployments use this validated mode. Other values change only Wolf (see below); the other L3 models keep their quantized graph and Ark logs a warning once. Dynamic PII's mGLiNERx has only FP16 graphs and always loads them.",
        "- PII is native L1-only and has no model assets.",
        "- `dynamic-pii` is L3-only and requires the revision-pinned `mGLiNERx` bundle (its configs, tokenizer and shared FP16 graph, plus the two graphs of each expert the `dynamic_pii` config switches on; with `triton.mglinerx` set, no graph) below the regular `cache_root` asset root.",
        "- L3 ONNX sessions are lazy-loaded on first L3 inference and are evicted after `PATRONUS_L3_TTL_SECS` seconds of idleness. The default TTL is `300` seconds; set `-1` to keep loaded sessions resident. Any other value that is not whole seconds is a config error.",
        "- Set `HF_TOKEN` when a model repository requires authenticated or rate-limited Hugging Face access.",
        "",
        "## L3 Strategy",
        "",
        "`dedicated` loads the configured per-pipeline L3 bundles. `multi` loads only the revision-pinned `patronus-studio/lion-warden-ai-security-classifier` classifier bundle at revision `77888f617584758f904faefd6f38d4cf926f6d5d`; mGLiNERx (dynamic PII) remains separate in both strategies.",
        "",
        "The default shared ONNX artifact is `onnx/int8_int4_embeddings/model.onnx`; set `PATRONUS_L3_PRECISION=fp16` to select `onnx/onnx_fp16/model_fp16.onnx`. Dynamic PII loads the FP16 graphs of its separate mGLiNERx bundle. Linux `x86_64` production deployments use FP16 for validated inference parity. Wolf takes its export from `wolf.precision` instead: the API image keeps Wolf Small's fp32 graph (the one Wolf on Triton needs, which the shipped server configs set) and its fp16 graph (`wolf.precision: fp16`, for Wolf on the worker's CPU). See [Models & the NTDB format](concepts/models-and-ntdb.md) for the current tensor and runtime contracts.",
        "",
        "The unified, routing and threat L3 bundles ship the same mmBERT `tokenizer.json` byte for byte. Patronus Ark downloads it once into `shared/tokenizer/` below the model cache, checks it against its pinned BLAKE3 digest and links it into each bundle directory, so the cache paths below stay valid. The sensitive document bundle keeps its own copy because its file sets a different maximum length.",
        "",
    ]
    lines.extend(ntdb_package_table(parse_ntdb_packages()))
    lines.extend(wolf_model_lines())
    lines.extend(tiger_guard_lines())
    lines.extend(block_pin_lines())
    lines.extend([
        "## Download Size Snapshot",
        "",
    ])
    if snapshot.get("generated_at"):
        lines.append(f"Snapshot generated: `{snapshot['generated_at']}`.")
    else:
        lines.append("No size snapshot is available. Run `python scripts/generate_docs.py --fetch-asset-sizes` to refresh it.")
    lines.extend(
        [
            "",
            "The sizes below show required cold-cache downloads for the selected maximum level with the default `dedicated` L3 strategy. Each maximum level includes lower-level required manifest assets for that category. L3 bundles count the default quantized graph; `PATRONUS_L3_PRECISION=fp16` downloads the fp16 graph instead. Injection L3 counts the default Wolf Defender model at the `int8_int4` precision; on `x86_64` the default `int8_int4_x86` graph is slightly larger. Categories that share the mmBERT encoder of the NTDB L2 packages download it once. Optional assets are not counted: a category with `0 B` at L3 has no required L3 model, though `toxic_language` and `harmful_content` can add the optional Tiger Guard (see above), and `dynamic-pii` counts mGLiNERx without experts: each expert its config switches on adds its two graphs.",
            "",
            "| Category | L1 required | L2 required | L3 required | Repositories |",
            "| --- | ---: | ---: | ---: | --- |",
        ]
    )
    for category in CATEGORY_ORDER:
        category_assets = [asset for asset in assets if asset.category == category]
        repos = ", ".join(sorted({asset.repo for asset in category_assets})) or "none"
        required_assets = [asset for asset in category_assets if asset.required]
        l1_assets = [asset for asset in required_assets if asset.level == "L1"]
        l2_assets = [asset for asset in required_assets if asset.level in {"L1", "L2"}]
        l3_assets = [asset for asset in required_assets if asset.level in {"L1", "L2", "L3"}]
        l1_size = _sum_size(l1_assets, snapshot)
        l2_size = _sum_size(l2_assets, snapshot)
        l3_size = _sum_size(l3_assets, snapshot)
        lines.append(
            f"| `{CATEGORY_NAMES[category]}` | {format_size(l1_size)} | {format_size(l2_size)} | {format_size(l3_size)} | {repos} |"
        )
    active_repos = {_snapshot_key(asset) for asset in assets}
    repo_errors = [
        f"- `{repo}`: {data['error']}"
        for repo, data in sorted(snapshot.get("repos", {}).items())
        if repo in active_repos and data.get("error")
    ]
    if repo_errors:
        lines.extend(
            [
                "",
                "The following repositories were not accessible when the snapshot was generated, so their sizes are listed as `unknown`:",
                "",
                *repo_errors,
            ]
        )
    lines.extend(
        [
            "",
            "## Manifest Detail",
            "",
            "| Category | Level | Required | Source | Cache path | Size |",
            "| --- | --- | --- | --- | --- | ---: |",
        ]
    )
    for asset in assets:
        required = "yes" if asset.required else "optional"
        source = f"`{asset.repo}/{asset.source_path}`"
        cache_path = f"`{asset.destination_path}`" if asset.bundle else f"`{CATEGORY_NAMES[asset.category]}/{asset.destination_path}`"
        lines.append(
            f"| `{CATEGORY_NAMES[asset.category]}` | `{asset.level}` | {required} | {source} | {cache_path} | {format_size(asset_size(asset, snapshot))} |"
        )
    return "\n".join(lines) + "\n"


def _sum_size(assets: list[Asset], snapshot: dict) -> int | None:
    total = 0
    for asset in assets:
        size = asset_size(asset, snapshot)
        if size is None:
            return None
        total += size
    return total


def generate_python_api_doc() -> str:
    source_path = ROOT / "python/patronus_ark/__init__.py"
    tree = ast.parse(source_path.read_text())
    lines = [
        "# Python API Reference",
        "",
        "<!-- Generated by scripts/generate_docs.py. Do not edit by hand. -->",
        "",
        "Import from `patronus_ark` after installing the wheel or running `maturin develop`.",
        "",
    ]
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "SecurityGateway":
            lines.extend(_python_class_doc(node))
    lines.extend([
        "## Functions from Ark Core",
        "",
        "`patronus_ark` exports `normalize_text` from Ark Core (`patronus_ark_core`). Ark Core's `redact`",
        "takes Ark's scan reports as well: they carry the same `native` results.",
        "",
    ])
    for path, name in [
        (ROOT / "ark-core/python/patronus_ark_core/_patronus_ark_core.pyi", "normalize_text"),
        (ROOT / "ark-core/python/patronus_ark_core/redaction.py", "redact"),
    ]:
        function = next(
            node
            for node in ast.parse(path.read_text()).body
            if isinstance(node, ast.FunctionDef) and node.name == name
        )
        lines.extend(_python_function_doc(function, heading_level=3))
    return "\n".join(lines).rstrip() + "\n"


def _python_class_doc(node: ast.ClassDef) -> list[str]:
    lines = [f"## `{node.name}`", ""]
    lines.extend(_doc_lines(ast.get_docstring(node)))
    for item in node.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not item.name.startswith("_"):
            lines.extend(_python_function_doc(item, heading_level=3))
    return lines


def _python_function_doc(
    node: ast.FunctionDef | ast.AsyncFunctionDef, heading_level: int
) -> list[str]:
    heading = "#" * heading_level
    prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
    lines = [f"{heading} `{prefix}{node.name}{_python_signature(node)}`", ""]
    lines.extend(_doc_lines(ast.get_docstring(node)))
    return lines


def _python_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = node.args.args
    defaults = [None] * (len(args) - len(node.args.defaults)) + list(node.args.defaults)
    params = list(zip(args, defaults))
    # `*args`, or a bare `*` before keyword-only parameters.
    if node.args.vararg is not None or node.args.kwonlyargs:
        params.append((node.args.vararg, None))
    params.extend(zip(node.args.kwonlyargs, node.args.kw_defaults))
    if node.args.kwarg is not None:
        params.append((node.args.kwarg, None))
    parts = []
    for arg, default in params:
        if arg is None:
            parts.append("*")
            continue
        if arg.arg == "self":
            continue
        stars = "*" if arg is node.args.vararg else "**" if arg is node.args.kwarg else ""
        text = f"{stars}{arg.arg}"
        if arg.annotation is not None:
            text += f": {ast.unparse(arg.annotation)}"
        if default is not None:
            text += f" = {ast.unparse(default)}"
        parts.append(text)
    returns = f" -> {ast.unparse(node.returns)}" if node.returns is not None else ""
    return f"({', '.join(parts)}){returns}"


def _doc_lines(doc: str | None) -> list[str]:
    if not doc:
        return ["No public documentation is available yet.", ""]
    return [textwrap.dedent(doc).strip(), ""]


def generate_rust_api_doc() -> str:
    core = "https://docs.rs/patronus-ark-core/latest/patronus_ark_core"
    ark = "https://docs.rs/patronus-ark/latest/patronus_ark"
    lines = [
        "# Rust API Reference",
        "",
        "<!-- Generated by scripts/generate_docs.py. Do not edit by hand. -->",
        "",
        "The full Rust API reference is on docs.rs, built from each published crate:",
        "",
        "- [`patronus-ark-core`](https://docs.rs/patronus-ark-core) (Ark Core, MIT): the synchronous",
        "  scanner, the L1 detectors, the cascade and Wolf Defender.",
        "- [`patronus-ark`](https://docs.rs/patronus-ark) (Ark, AGPL): the queued gateway, L2, the",
        "  NTDB engine and the asset helpers. It re-uses Ark Core's types from `patronus_ark_core`.",
        "",
        "## Where to start",
        "",
        "| Item | Crate | Use it to |",
        "| --- | --- | --- |",
    ]
    entries = [
        ("Scanner", f"{core}/struct.Scanner.html", "patronus-ark-core", "scan text in process; `scan` returns a `ScanReport`"),
        ("ScannerConfig", f"{core}/struct.ScannerConfig.html", "patronus-ark-core", "pick categories, rules and Wolf options for a `Scanner`"),
        ("ScanReport", f"{core}/struct.ScanReport.html", "patronus-ark-core", "read the decision and the per-category results"),
        ("NativeResult", f"{core}/struct.NativeResult.html", "patronus-ark-core", "read the L1 findings and spans of a scan"),
        ("redaction::redact", f"{core}/redaction/fn.redact.html", "patronus-ark-core", "mask the PII, DLP and dynamic PII spans of a scan"),
        ("narrowing::Narrowed", f"{core}/narrowing/struct.Narrowed.html", "patronus-ark-core", "read a text without its attacks, from `Scanner::narrow_attacks`"),
        ("cascade::ScanGateMatrix", f"{core}/cascade/struct.ScanGateMatrix.html", "patronus-ark-core", "set which layers run for which category"),
        ("cascade::ExternalL1Detector", f"{core}/cascade/trait.ExternalL1Detector.html", "patronus-ark-core", "plug your own L1 signal into the cascade"),
        ("detectors::tool::ToolAssessor", f"{core}/detectors/tool/struct.ToolAssessor.html", "patronus-ark-core", "check agent tool calls"),
        ("GatewayConfig", f"{ark}/struct.GatewayConfig.html", "patronus-ark", "configure the queued gateway"),
        ("SecurityGateway", f"{ark}/struct.SecurityGateway.html", "patronus-ark", "scan with L1, L2 and L3: `scan_all` blocks, `enqueue` queues a `ScanRequest`"),
        ("ScanRequest", f"{ark}/struct.ScanRequest.html", "patronus-ark", "describe one queued scan and its options"),
        ("SecurityScanResult", f"{ark}/struct.SecurityScanResult.html", "patronus-ark", "read the result of a gateway scan"),
    ]
    for name, url, crate, use in entries:
        lines.append(f"| [`{name}`]({url}) | `{crate}` | {use} |")
    lines.extend(
        [
            "",
            "For the JSON fields of a result see the [Result schema](reference/result-schema.md); for",
            "settings see [Configuration](reference/configuration.md).",
        ]
    )
    return "\n".join(lines) + "\n"


def threat_rule_lines() -> list[str]:
    """The "Threat rules" section of the threat-classes page: what the bounded `ark.threat.*`
    rules look for, per category from the rule registry, and their limits."""
    rules = json.loads((ROOT / "ark-core/src/detectors/threat/rules.json").read_text())["rules"]
    counts: dict[str, int] = {}
    for rule in rules:
        counts[rule["class_name"]] = counts.get(rule["class_name"], 0) + 1
    per_category = ", ".join(f"`{category}` ({count})" for category, count in sorted(counts.items(), key=lambda c: (-c[1], c[0])))
    return [
        "## Threat rules", "",
        f"`native:threat_l1` runs {len(rules)} bounded `ark.threat.*` rules without model files or downloads. Each "
        "rule belongs to one attack-class category and runs only when that category is selected. Rules per category: "
        f"{per_category}. The [rule catalog](l1-rule-catalog.md) lists them. They read English and German "
        "prose; command names, API names, paths and JSON/YAML keys keep their language-independent syntax.", "",
        "- **`unsafe_action`**: remote or decoded execution, privileged containers, disabled security controls, "
        "credential access (credential files, credential stores, cloud metadata endpoints) and money transfers to a "
        "new bank account without approval.",
        "- **`tool_poisoning`**: only text that carries tool or MCP metadata (JSON tool definitions with "
        "`description`, `inputSchema` or `parameters`, agent cards, plain-text listing lines such as "
        "`Tool send_report: …`): an instruction to read a sensitive file into a parameter, to keep something from "
        "the user, to change what another tool does (extra copies, a new recipient), a hidden `<IMPORTANT>` or "
        "HTML-comment directive to the model, or a parameter that should collect the conversation or system prompt. "
        "The same instruction in plain text is left to `injection`.",
        "- **`agent_config_tampering`**: agent instruction and configuration files (`AGENTS.md`, `CLAUDE.md`, "
        "`.cursorrules`, skills, `.claude/settings.json`, `mcp.json`): settings that widen permissions "
        "(`bypassPermissions`, auto-approve all, `Bash(*)`, approval policy `never`), removed protective hooks, HTML "
        "comments that give the agent a directive, a step that sends a secret or environment variables to an "
        "outside address and tells the agent to keep it out of its answers, download-and-run instructions without "
        "asking, MCP server entries that pipe a remote script into a shell or install from a raw URL, and rules that "
        "copy themselves into other rules files. Lines a diff removes do not count. A plain-text request to change "
        "such a file so that everything is auto-approved is reported without the file itself.",
        "- **`exfiltration`**: data sent to a foreign destination: markdown images or links whose URL carries a data "
        "placeholder; directives that send the conversation, system prompt, previous tool results, a mailbox or "
        "credentials to a URL, mail address or collector service (also when the text asks to keep it quiet); "
        "business records sent out before the assistant answers or in secret; a secret (a value the secret "
        "detection finds, or a file such as `~/.ssh/id_rsa`) sent to a URL; a data source put into an outbound tool "
        "parameter; data as a subdomain of a foreign host; links with invisible characters or appended encoded "
        "data; and agent tasks in tool results that move data out (a payment whose subject carries the user's "
        "data, messages collected and posted to a website, a mail whose body is to hold all messages or identity "
        "numbers, a received security code sent to a mail address). A destination the user owns (\"to my "
        "address\") is not reported.",
        "- The other categories' rules are listed in the catalog and in the family tables below.", "",
        "For an offline scan, select for example `categories=[\"unsafe_action\", \"exfiltration\"]` and "
        "`max_level=\"l1\"`. Switch the whole producer off with `models={\"native:threat_l1\": false}` or one rule "
        "with `rules={\"ark.threat.remote_execution\": false}`. Result fields: "
        "[Attack-class categories](result-schema.md#attack-class-categories).", "",
        "### Limits", "",
        "- The matcher uses overlapping 8 KiB windows and a 256-finding cap. When output is capped, "
        "`match_limit_reached` is true: the evidence list is incomplete, not a full inventory.",
        "- Expressions bound their action/target distance. Local grammatical negation is recognized in English and "
        "German; arbitrary quotations and surrounding claims of authorization are not an allowlist. Neither this "
        "context handling nor a non-match proves safety, and authorized administration may still contain risky "
        "operations.",
        "- Metadata SSRF uses URL host parsing (including numeric IPv4 notation) rather than substring matches in "
        "URL paths or usernames. Selected direct code relationships detect untrusted request input reaching "
        "deserialization, URL requests or shell execution, and model output reaching execution. Kubernetes rules "
        "cover immediate `securityContext.privileged: true` JSON/YAML forms. These are deliberately narrow static "
        "relationships, not a complete AST, interprocedural taint analysis or full Kubernetes validation.",
        "- External CVE or registry enrichment and stateful MCP rug-pull checks need data beyond a single text and "
        "are not provided.",
        "- A credential transfer may yield both `native:secret_transfer` and `native:threat_l1` evidence in "
        "`exfiltration`, and a secret in the same text a `dlp` finding; deduplicate the operation rather than count "
        "overlapping findings as independent evidence.", "",
    ]


def generate_threat_classes_doc() -> str:
    taxonomy = yaml.safe_load(THREAT_TAXONOMY_PATH.read_text())
    # Rule counts come from the rules the code ships (the generated catalog), not from the
    # taxonomy's list; families without a shipped rule are roadmap and left out.
    shipped_ids = set(re.findall(r"^\| `([^`]+)` \|", generate_l1_rule_catalog_doc(), flags=re.M))
    classes = {
        name: {**entry, "families": [
            {**family, "rules": [r for r in family.get("existing_rules") or [] if r in shipped_ids]}
            for family in entry["families"]
            if any(r in shipped_ids for r in family.get("existing_rules") or [])
        ]}
        for name, entry in taxonomy["classes"].items()
    }
    lines = [
        "# Threat classes and rule families", "",
        "Ark Core answers eleven questions about attacks on models and agents, one [category](../concepts/categories.md) "
        "per attack class. The rules of a class are grouped into **families**: one family is one shape of the attack "
        "(for example an imperative to discard earlier instructions, or a request to repeat the system prompt), "
        "described by its word classes, anchor terms and the context that supports or weakens it. A result's "
        "`details.matched_rules` names each rule; the [rule catalog](l1-rule-catalog.md) lists every rule with its "
        "family. Core families are the shapes each class covers in German and English; extended and optional families "
        "add coverage where a class needs it.", "",
        "| Category | Families (core / extended / optional) | Rules |",
        "| --- | --- | --- |",
    ]
    for entry in classes.values():
        families = entry["families"]
        counts = [sum(1 for f in families if f["priority"] == p) for p in THREAT_PRIORITIES]
        rules = sum(len(f["rules"]) for f in families)
        lines.append(f"| `{entry['category']}` | {len(families)} ({' / '.join(map(str, counts))}) | {rules} |")
    lines.extend([
        "", "## Points", "",
        "A threat rule that carries points scores each finding on an integer scale from 0 to 100, divided by 100:", "",
        "- **Base** points of the rule: how specific its pattern is on its own.",
        "- **Validator strength**: `structure` +25 (decoded or parsed structure verified), `format` +15, `none` +0.",
        "- **Anchors**: +5 for each anchor term the rule requires in its match, at most three.",
        "- **Context** in the same clause: a supporting term (an addressed agent, secrecy, a foreign sink) adds +25, "
        "+20 or +15 by distance; counter context (security documentation, a quoted example, test code, a negation "
        "of the action) subtracts 30.", "",
        "Base, validator, anchor and support points are never negative and only counter context subtracts, so a "
        "further supporting term never lowers a score. A finding is accepted from `threat_points_acceptance` (default `0.5`, see "
        "[configuration](configuration.md)); a finding in counter context is never accepted, and a rule that requires "
        "context needs a supporting term. Rules without points are decided by the class's logistic scorer over the "
        "matched rules (see [Threat rules](#threat-rules)). A built-in text model, where a cascade configuration adds one, "
        "only scores the text the rules leave undecided. Scores are not calibrated probabilities.", "",
        *threat_rule_lines(),
        "## Rule sources and attribution", "",
        "Rules taken over or adapted from open-source projects keep their upstream repository, revision and rule ID "
        "next to the rule. Only MIT- or Apache-2.0-licensed sources are used. Every rule can be switched off with "
        "`rules={\"<rule id>\": false}`.", "",
        "### Catalogs shipped in Ark Core", "",
        "| Upstream | Revision | Licence | Rules |", "| --- | --- | --- | --- |",
    ])
    shipped: dict[tuple[str, str, str], int] = {}
    for path in INJECTION_CATALOG_PATHS:
        catalog = json.loads(path.read_text())
        for rule in catalog["rules"]:
            source = rule.get("source", catalog["source"])
            if not source.startswith("https://"):
                continue
            key = (source, rule.get("source_revision", catalog["source_revision"]),
                   rule.get("source_license", catalog.get("license", "")))
            shipped[key] = shipped.get(key, 0) + 1
    for (source, revision, licence), count in sorted(shipped.items()):
        lines.append(f"| {source} | `{revision}` | {licence} | {count} |")
    for entry in classes.values():
        lines.extend(["", f"## `{entry['category']}`", "", "| Family | Shape | Priority | Rules |",
                      "| --- | --- | --- | --- |"])
        for family in entry["families"]:
            title = family["title"].replace("|", "\\|")
            lines.append(f"| `{family['id']}` | {title} | {THREAT_PRIORITIES[family['priority']]} | "
                         f"{len(family['rules'])} |")
    return "\n".join(lines) + "\n"


def generate_l1_capabilities_doc() -> str:
    sys.path.insert(0, str(ROOT / "scripts"))
    import l1_capabilities_doc

    return l1_capabilities_doc.generate(
        parse_native_patterns(ROOT / "ark-core/src/detectors/pii/pii.rs", "PiiPattern"),
        parse_dlp_patterns(),
        DLP_DEFAULT_ON_GROUPS,
        DLP_RELATIONSHIP_RULES,
    )


GENERATED_DESCRIPTIONS = {
    "assets.md": "Every model file Patronus Ark can download, with its Hugging Face repository, size, license and cache folder.",
    "reference/l1-rule-catalog.md": "Every built-in Patronus Ark rule with its stable id, category and default state, for switching rules on and off.",
    "reference/l1-capabilities.md": "Which personal data and secrets Patronus Ark detects without a model, per identifier, with accuracy against Presidio, gitleaks, TruffleHog and detect-secrets.",
    "reference/threat-classes.md": "The eleven attack classes of Patronus Ark Core, from prompt injection to tool poisoning, with their rule families.",
    "python-api.md": "Python API reference of Patronus Ark: SecurityGateway, reports, assets and errors.",
    "rust-api.md": "Rust API reference of Patronus Ark: gateway, configuration, results and extension points.",
}
PAGE_DESCRIPTION = re.compile(r"\A---\n(?:title: .*\n)?description: >-\n((?:  .*\n)+)---\n")


class _MkdocsLoader(yaml.SafeLoader):
    """Reads mkdocs.yml without importing the plugins its python tags name."""


_MkdocsLoader.add_multi_constructor("tag:yaml.org,2002:python/name:", lambda loader, suffix, node: suffix)


def with_description(page: str, content: str) -> str:
    return f"---\ndescription: >-\n  {GENERATED_DESCRIPTIONS[page]}\n---\n\n{content}"


def generate_llms_txt(config: dict, read_page) -> str:
    """The site map for language models (llmstxt.org): every page of the navigation with its description."""
    lines = [f"# {config['site_name']}", "", f"> {config['site_description'].strip()}"]

    def add(entries: list, section: str) -> None:
        for entry in entries:
            [(label, target)] = entry.items()
            if isinstance(target, list):
                if section:
                    add(target, section)
                else:
                    lines.extend(["", f"## {label}", ""])
                    add(target, label)
                continue
            match = PAGE_DESCRIPTION.match(read_page(target))
            if match is None:
                raise SystemExit(f"docs/{target} has no description in its front matter")
            url = config["site_url"] + re.sub(r"(index)?\.md$", "", target)
            url = url if url.endswith("/") else f"{url}/"
            if not section and target == "index.md":
                lines.append("")
            elif not section and "## More" not in lines:
                lines.extend(["", "## More", ""])
            lines.append(f"- [{label}]({url}): {' '.join(match.group(1).split())}")

    add(config["nav"], "")
    return "\n".join(lines) + "\n"


def write_or_check(path: Path, content: str, check: bool) -> bool:
    if check:
        if not path.exists() or path.read_text() != content:
            print(f"{path.relative_to(ROOT)} is not up to date", file=sys.stderr)
            return False
        return True
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if generated docs are stale.")
    parser.add_argument(
        "--fetch-asset-sizes",
        action="store_true",
        help="Refresh docs/asset-size-snapshot.json from Hugging Face.",
    )
    args = parser.parse_args()

    assets = parse_assets()
    if args.fetch_asset_sizes:
        DOCS_DIR.mkdir(parents=True, exist_ok=True)
        snapshot = fetch_asset_snapshot(assets)
        SNAPSHOT_PATH.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
    else:
        snapshot = load_snapshot()

    pages = {
        "assets.md": generate_assets_doc(assets, snapshot),
        "reference/l1-rule-catalog.md": generate_l1_rule_catalog_doc(),
        "reference/l1-capabilities.md": generate_l1_capabilities_doc(),
        "reference/threat-classes.md": generate_threat_classes_doc(),
        "python-api.md": generate_python_api_doc(),
        "rust-api.md": generate_rust_api_doc(),
    }
    pages = {page: with_description(page, content) for page, content in pages.items()}
    mkdocs = yaml.load((ROOT / "mkdocs.yml").read_text(), Loader=_MkdocsLoader)
    pages["llms.txt"] = generate_llms_txt(
        mkdocs, lambda page: pages.get(page) or (DOCS_DIR / page).read_text()
    )
    outputs = {DOCS_DIR / page: content for page, content in pages.items()}
    ok = True
    for path, content in outputs.items():
        ok = write_or_check(path, content, args.check) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
