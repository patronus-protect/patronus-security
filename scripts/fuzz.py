"""Build and run the ark-core cargo-fuzz targets (the fuzz workflow only calls this script).

`seed` writes the seed corpus (golden texts and the decoders' unit-test strings) into the corpus
directory, `build` builds every target, `run` fuzzes each target for a time budget and copies the
crashing inputs into the artifact directory. Fuzzing needs the nightly toolchain and cargo-fuzz;
the repository's pinned toolchain stays unchanged.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
CRATE_DIR = ROOT / "ark-core"
FUZZ_DIR = CRATE_DIR / "fuzz"
TARGETS = ("l1_scan", "dlp_decoded_view", "text_views_decode")
# A text that takes longer than this many seconds to scan counts as a crash (a hang).
TIMEOUT_SECONDS = 2
# The golden texts: every line's `text` field.
GOLDEN_FILES = (
    *sorted((ROOT / "python" / "patronus_ark" / "benchmark_data").glob("*.jsonl")),
    *sorted((ROOT / "ark-core" / "tests" / "fixtures").glob("*.jsonl")),
)
# The unit tests whose string literals seed the corpus.
UNIT_TEST_FILES = (
    ROOT / "ark-core" / "src" / "detectors" / "dlp" / "decoder.rs",
    ROOT / "ark-core" / "src" / "detectors" / "text_views" / "decode.rs",
    ROOT / "ark-core" / "src" / "detectors" / "text_views" / "mod.rs",
    ROOT / "ark-core" / "tests" / "l1_properties.rs",
)
# dlp_decoded_view reads a view range from its first four bytes: the whole view.
TARGET_PREFIX = {"dlp_decoded_view": b"\x00\x00\xff\xff"}
# Targets that decode base64 also get each text base64-encoded once and twice.
ENCODED_SEEDS = {"dlp_decoded_view"}
# Longest seed; libFuzzer mutates longer inputs slowly.
MAX_SEED_BYTES = 16 * 1024
# Golden texts per file: libFuzzer runs the whole corpus before its time budget starts counting.
MAX_GOLDEN_TEXTS = 200
# The targets are safe Rust: without AddressSanitizer the L1 scan runs several times faster and
# panics and failed assertions are still crashes.
CARGO_FUZZ_FLAGS = ["-O", "--sanitizer", "none"]

STRING_LITERAL = re.compile(r'(?<![\w#\'])"((?:[^"\\\n]|\\.)*)"')
RUST_ESCAPE = re.compile(r"\\(u\{([0-9A-Fa-f]{1,6})\}|x([0-9A-Fa-f]{2})|.)", re.S)
SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", '"': '"', "'": "'"}


def unescape_rust(literal: str) -> str | None:
    """The value of a Rust string literal body, or None for an escape this does not read."""
    unknown = False

    def replace(match: re.Match[str]) -> str:
        nonlocal unknown
        if match.group(2):
            return chr(int(match.group(2), 16))
        if match.group(3):
            return chr(int(match.group(3), 16))
        if match.group(1) in SIMPLE_ESCAPES:
            return SIMPLE_ESCAPES[match.group(1)]
        unknown = True
        return ""

    value = RUST_ESCAPE.sub(replace, literal)
    return None if unknown else value


def unit_test_strings(source: str) -> list[str]:
    """The string literals of a Rust file's tests: after `#[cfg(test)]`, or all of a test file."""
    marker = source.find("#[cfg(test)]")
    tests = source[marker:] if marker >= 0 else source
    values = (unescape_rust(match.group(1)) for match in STRING_LITERAL.finditer(tests))
    return [value for value in values if value]


def golden_texts(path: Path) -> list[str]:
    """The `text` of every line, thinned to `MAX_GOLDEN_TEXTS` evenly spaced lines."""
    texts = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        text = json.loads(line).get("text")
        if isinstance(text, str) and text:
            texts.append(text)
    step = -(-len(texts) // MAX_GOLDEN_TEXTS)
    return texts[::step]


def seed_texts() -> list[str]:
    texts = [text for path in GOLDEN_FILES for text in golden_texts(path)]
    for path in UNIT_TEST_FILES:
        texts.extend(unit_test_strings(path.read_text(encoding="utf-8")))
    return texts


def seed_variants(target: str, text: bytes) -> list[bytes]:
    if target not in ENCODED_SEEDS:
        return [text]
    once = base64.b64encode(text)
    return [text, b"data: " + once, b"value=" + base64.b64encode(once)]


def write_seeds(corpus: Path, texts: list[str], targets=TARGETS) -> dict[str, int]:
    """Adds each text to every target's corpus under its SHA-1 name (libFuzzer's naming), so a
    cached corpus keeps its entries and a seed is stored once; returns the new files per target."""
    added = {}
    for target in targets:
        directory = corpus / target
        directory.mkdir(parents=True, exist_ok=True)
        added[target] = 0
        for text in texts:
            for variant in seed_variants(target, text.encode("utf-8")):
                data = TARGET_PREFIX.get(target, b"") + variant
                if len(data) > MAX_SEED_BYTES:
                    continue
                path = directory / hashlib.sha1(data).hexdigest()
                if not path.exists():
                    path.write_bytes(data)
                    added[target] += 1
    return added


def build_command() -> list[str]:
    return ["cargo", "+nightly", "fuzz", "build", *CARGO_FUZZ_FLAGS]


def run_command(target: str, corpus: Path, artifacts: Path, seconds: int) -> list[str]:
    return [
        "cargo", "+nightly", "fuzz", "run", *CARGO_FUZZ_FLAGS, target, str(corpus / target), "--",
        f"-max_total_time={seconds}",
        f"-timeout={TIMEOUT_SECONDS}",
        f"-artifact_prefix={artifacts / target}/",
        "-print_final_stats=1",
    ]


def run_targets(corpus: Path, artifacts: Path, seconds: int, targets=TARGETS, runner=subprocess.run) -> list[str]:
    """Fuzzes every target (also after one fails) and returns the failed ones; their crashing
    inputs stay in `artifacts/<target>/`."""
    failed = []
    for target in targets:
        (corpus / target).mkdir(parents=True, exist_ok=True)
        (artifacts / target).mkdir(parents=True, exist_ok=True)
        print(f"::group::fuzz {target} for {seconds}s", flush=True)
        result = runner(run_command(target, corpus, artifacts, seconds), cwd=CRATE_DIR, check=False)
        print("::endgroup::", flush=True)
        if result.returncode != 0:
            crashes = sorted(path.name for path in (artifacts / target).iterdir())
            print(f"::error::fuzz target {target} failed (exit {result.returncode}); inputs: {crashes}")
            failed.append(target)
    # An empty artifact directory means no crash: remove it so only crashes upload.
    for target in targets:
        directory = artifacts / target
        if directory.is_dir() and not any(directory.iterdir()):
            directory.rmdir()
    return failed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    seed = commands.add_parser("seed", help="write the seed corpus")
    seed.add_argument("--corpus", type=Path, default=FUZZ_DIR / "corpus")
    commands.add_parser("build", help="build every fuzz target")
    run = commands.add_parser("run", help="fuzz every target for a time budget")
    run.add_argument("--corpus", type=Path, default=FUZZ_DIR / "corpus")
    run.add_argument("--artifacts", type=Path, default=FUZZ_DIR / "artifacts")
    run.add_argument("--seconds", type=int, default=300)
    run.add_argument("--target", choices=TARGETS, action="append")
    args = parser.parse_args(argv)

    if args.command == "seed":
        added = write_seeds(args.corpus, seed_texts())
        print(", ".join(f"{target}: {count} new seeds" for target, count in added.items()))
        return 0
    if shutil.which("cargo-fuzz") is None:
        print("cargo-fuzz is missing: cargo install cargo-fuzz --locked", file=sys.stderr)
        return 2
    if args.command == "build":
        return subprocess.run(build_command(), cwd=CRATE_DIR, check=False).returncode
    failed = run_targets(args.corpus.resolve(), args.artifacts.resolve(), args.seconds, tuple(args.target or TARGETS))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
