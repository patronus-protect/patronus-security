"""O1, O3..O6: Ark Core (MIT) for the `injection` category, as shipped.

O1  Wolf alone: L1 off (`l1: false`, no rules and no L1 model), every text goes to Wolf.
O3  L1 only: injection rules + built-in `instruction_injection` model at its
    calibrated cuts; an undecided text is clear (no later layer may run).
O4  L1 -> Wolf with the opt-in `fast` cuts.
O5  L1 -> Wolf with the `wolf` cuts (the default when Wolf runs behind L1).
O6  L1 -> Wolf with the standard (calibrated) cuts: what L1 decides alone at O3, the rest goes to Wolf.

The final cascade answer (`decision`) is the verdict, so false negatives L1
introduces by clearing a text count against the configuration.
"""
from __future__ import annotations

from typing import Any

from ..contract import CheckRequest, Verdict
from .base import Pipeline, Timer


def scanner_config(spec: dict[str, Any]) -> dict[str, Any]:
    """The Ark Core config for one spec; kept pure so it is unit-tested."""
    threads = int(spec.get("intra_op_threads", 1))
    config: dict[str, Any] = {
        "categories": ["injection"],
        "download": spec.get("download", "missing"),
        "onnx_runtime": {"intra_threads": threads, "inter_threads": 1, "spinning": False},
        "execution_backend": "cuda" if spec.get("device") == "cuda" else "cpu",
    }
    if spec.get("l1", True):
        config["cascade"] = {"modules": {"injection": {"l1_model": {"builtin": "instruction_injection",
                                                                     "cuts": spec["cuts"]}}}}
    else:
        config["l1"] = False
    if spec.get("cache_root"):
        config["cache_root"] = spec["cache_root"]
    if "wolf_model" in spec:
        config["max_level"] = "l3"
        config["wolf"] = {"model": spec["wolf_model"], "precision": spec.get("precision", "fp32")}
    else:
        config["max_level"] = "l1"
    return config


def verdict_from_report(report: dict[str, Any], pipeline_id: str, request_id: str,
                        timer: Timer) -> Verdict:
    decisions = [d for d in report.get("decision", []) if d.get("module") == "injection"]
    if len(decisions) != 1:
        raise RuntimeError(f"expected one injection decision, got {decisions!r}")
    decision = decisions[0]
    wolf = report.get("wolf")
    detected = decision["outcome"] == "detected"
    stages = [{"name": "l1", "ran": True, "decided": decision["decided_by"] in ("heuristic", "l1_model"),
               "decided_by": decision["decided_by"]}]
    if wolf is not None:
        stages.append({"name": "wolf", "ran": True, "decided": decision["decided_by"] == "l3",
                       "windows": wolf.get("windows"), "attack_probability": wolf.get("attack_probability")})
    score = wolf["attack_probability"] if (wolf is not None and decision["decided_by"] == "l3") \
        else float(decision.get("score", 1.0 if detected else 0.0))
    return Verdict(action="block" if detected else "allow", score=float(score), pipeline=pipeline_id,
                   stages=stages, timings_ms=timer.ms,
                   windows=int(wolf.get("windows") or 0) if wolf else 0, request_id=request_id)


class ArkCore(Pipeline):
    """spec keys: cuts (calibrated|fast|wolf), l1 (false: L1 off), wolf_model (absent: L1 only), precision, device,
    intra_op_threads."""

    def load(self) -> None:
        from patronus_ark_core import Scanner

        self.scanner = Scanner(scanner_config(self.spec))

    def check(self, request: CheckRequest) -> Verdict:
        timer = Timer()
        with timer.stage("scan"):
            report = self.scanner.scan(request.text)
        return verdict_from_report(report, self.id, request.request_id, timer)

    def metadata(self) -> dict[str, Any]:
        import patronus_ark_core

        meta = super().metadata()
        meta["scanner_config"] = scanner_config(self.spec)
        meta["patronus_ark_core"] = getattr(patronus_ark_core, "__version__", None)
        return meta
