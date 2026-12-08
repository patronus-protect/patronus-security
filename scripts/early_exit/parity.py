#!/usr/bin/env python3
"""Full-model parity of the early-exit engine against ONNX Runtime on the same checkpoint.

    python scripts/early_exit/parity.py MODEL_DIR ONNX_PATH [--tolerance 1e-4]

MODEL_DIR holds config.json, model.safetensors and tokenizer.json; ONNX_PATH is the fp32 ONNX
export of the same weights. Prints the largest absolute logit difference per row and exits
non-zero when any row exceeds the tolerance.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import fixture_rows, ort_logits, ort_session, run_engine  # noqa: E402


def max_abs_diff(left, right) -> float:
    return max(abs(float(a) - float(b)) for a, b in zip(left, right, strict=True))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_dir", type=Path)
    parser.add_argument("onnx_path", type=Path)
    parser.add_argument("--tolerance", type=float, default=1e-4)
    args = parser.parse_args()
    rows = fixture_rows(args.model_dir)
    with tempfile.TemporaryDirectory() as tmp:
        engine = {row["id"]: row["logits"] for row in run_engine("logits", args.model_dir, rows, None, Path(tmp))}
    session = ort_session(args.onnx_path, threads=4)
    worst = 0.0
    for row in rows:
        diff = max_abs_diff(engine[row["id"]], ort_logits(session, row["ids"]))
        worst = max(worst, diff)
        print(json.dumps({"id": row["id"], "tokens": len(row["ids"]), "max_abs_diff": diff}))
    print(json.dumps({"rows": len(rows), "max_abs_diff": worst, "tolerance": args.tolerance}))
    return 0 if worst <= args.tolerance else 1


if __name__ == "__main__":
    raise SystemExit(main())
