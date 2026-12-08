"""Shared helpers for the early-exit engine scripts: tokenization, the Rust driver, ONNX Runtime."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIXTURE_TEXTS = REPO / "ark-early-exit" / "tests" / "fixtures" / "parity_texts.jsonl"
# Neutral filler used to build the long fixture rows (512 and 2048 tokens).
FILLER = (
    "The quarterly report lists revenue by region, the staffing plan for next year and a short "
    "note on office moves. Der Bericht nennt außerdem die Termine der nächsten Sitzungen. "
)


def load_tokenizer(model_dir: Path):
    from tokenizers import Tokenizer

    return Tokenizer.from_file(str(model_dir / "tokenizer.json"))


def special_ids(model_dir: Path, tokenizer) -> tuple[int, int]:
    config = json.loads((model_dir / "tokenizer_config.json").read_text())
    return tokenizer.token_to_id(config["cls_token"]), tokenizer.token_to_id(config["sep_token"])


def encode(text: str, tokenizer, cls_id: int, sep_id: int, max_tokens: int | None = None) -> list[int]:
    ids = tokenizer.encode(text, add_special_tokens=False).ids
    if max_tokens is not None:
        ids = ids[: max_tokens - 2]
    return [cls_id, *ids, sep_id]


def fixture_rows(model_dir: Path) -> list[dict]:
    """Fixture texts plus two long rows padded with filler to exactly 512 and 2048 tokens."""
    tokenizer = load_tokenizer(model_dir)
    cls_id, sep_id = special_ids(model_dir, tokenizer)
    rows = []
    for line in FIXTURE_TEXTS.read_text().splitlines():
        item = json.loads(line)
        rows.append({"id": item["id"], "ids": encode(item["text"], tokenizer, cls_id, sep_id)})
    for length in (512, 2048):
        text = FILLER * (length // 20)
        ids = encode(text, tokenizer, cls_id, sep_id, max_tokens=length)
        assert len(ids) == length, (length, len(ids))
        rows.append({"id": f"filler-{length}", "ids": ids})
    return rows


def run_engine(mode: str, model_dir: Path, rows: list[dict], extra: str | None, workdir: Path) -> list[dict]:
    """Runs the Rust driver (release build) and returns its JSON rows."""
    workdir.mkdir(parents=True, exist_ok=True)
    path = workdir / f"{mode}-input.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    command = [
        "cargo", "run", "--quiet", "--release", "-p", "ark-early-exit", "--example", "early_exit", "--",
        mode, str(model_dir), str(path),
    ]
    if extra is not None:
        command.append(extra)
    output = subprocess.run(command, cwd=REPO, check=True, capture_output=True, text=True, env=os.environ).stdout
    return [json.loads(line) for line in output.splitlines()]


def ort_session(onnx_path: Path, threads: int):
    import onnxruntime as ort

    options = ort.SessionOptions()
    options.intra_op_num_threads = threads
    options.inter_op_num_threads = 1
    return ort.InferenceSession(str(onnx_path), sess_options=options, providers=["CPUExecutionProvider"])


def ort_logits(session, ids: list[int]):
    import numpy as np

    array = np.asarray([ids], dtype=np.int64)
    return session.run(["logits"], {"input_ids": array, "attention_mask": np.ones_like(array)})[0][0]
