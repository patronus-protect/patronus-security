from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
# An example command, inline in backticks or alone on a line of a code block.
COMMAND = re.compile(
    r"(?m)(?:`|^)((?:cargo run [^`\n]*--example ([^`\s]+)[^`\n]*)"
    r"|(?:python (python/examples/[^`\s]+)[^`\n]*))(?:`|$)"
)


def _usage_commands():
    usage = (ROOT / "docs/USAGE.md").read_text(encoding="utf-8")
    for match in COMMAND.finditer(usage):
        command, example, script = match.group(1), match.group(2), match.group(3)
        if "<" in (example or script):
            continue  # a placeholder such as `--example <name>`
        crate = "ark-core" if "-p patronus-ark-core" in command else "rust"
        yield command, ROOT / (f"{crate}/examples/{example}.rs" if example else script)


def test_usage_runs_each_example_as_the_example_documents_it():
    # `-- async` once ran 09_caching with a cache file named `async` in the working directory.
    commands = list(_usage_commands())
    assert len(commands) >= 20
    for command, source in commands:
        text = source.read_text(encoding="utf-8")
        documented = {
            re.sub(r"^.*?Run: `?", "", line.strip(" /!`"))
            for line in text.splitlines()
            if "cargo run" in line or "python python/" in line
        }
        # Optional arguments (`-- [MODEL_DIR]`) may be left out.
        documented |= {re.sub(r"( --)?( \[[^\]]*\])+$", "", line) for line in documented}
        # Build flags are free; the example and its arguments must match.
        plain = lambda line: re.sub(r" --(release|locked)\b", "", line)
        if documented:
            assert plain(command) in {plain(line) for line in documented}, (command, sorted(documented))
