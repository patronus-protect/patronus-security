"""The binding contract: `Scanner` gives each row of `tests/fixtures/binding_parity.jsonl`
its expected L1 report, as the Rust `Scanner` and Ark's gateway do (`rust/tests/binding_parity.rs`).
Ark's Python tests read the same file through `parity_rows` and `project`."""
import json
from pathlib import Path

from patronus_ark_core import Scanner

PARITY_PATH = Path(__file__).resolve().parents[3] / "tests/fixtures/binding_parity.jsonl"


def parity_rows():
    """The rows of the parity file: `id`, `config`, `text` and the `expect`ed projection."""
    return [json.loads(line) for line in PARITY_PATH.read_text(encoding="utf-8").splitlines()]


def project(report):
    """A scan report's contract part: its `decision` (module, outcome, deciding stage),
    its `categories` (category, class name) and its evidence `spans` (category, label,
    character range)."""
    return {
        "decision": [
            {key: decision[key] for key in ("module", "outcome", "decided_by")}
            for decision in report["decision"]
        ],
        "categories": [
            {"category": result["category"], "class_name": result["class_name"]}
            for result in report["native"]
        ],
        "spans": [
            {
                "category": result["category"],
                "label": span["label"],
                "start_char": span["start_char"],
                "end_char": span["end_char"],
            }
            for result in report["native"]
            for span in result["evidence_spans"]
        ],
    }


def test_scanner_matches_the_binding_parity_file():
    rows = parity_rows()
    assert len(rows) >= 10, "the parity file lost rows"
    for row in rows:
        report = Scanner(row["config"]).scan(row["text"])
        assert project(report) == row["expect"], row["id"]
