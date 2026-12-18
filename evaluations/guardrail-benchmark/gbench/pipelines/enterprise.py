"""Enterprise configurations, run from the licensed Hugging Face repository.

This harness does not know how a licensed component works. With an HF token
that can read the licensed repository, it downloads the repository's `bench/`
package and calls one entry point per configuration, for example
`enterprise.execute_prt(spec)`. The entry point returns a runner with
`load()` and `check(text) -> dict` (keys: `blocked`, `score`, optional
`stages`, `timings_ms`, `windows`, `tokens`). Without access, these
configurations are reported as not run; nothing else changes.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from typing import Any

from ..contract import CheckRequest, Verdict
from .base import Pipeline

LICENSED_REPO = os.environ.get("PATRONUS_LICENSED_REPO", "patronus-studio/patronus-licensed-models")
PACKAGE = "bench"


def load_enterprise_module(revision: str | None = None):
    """Import the licensed `bench` package from the HF repository (token required)."""
    from huggingface_hub import snapshot_download

    root = Path(snapshot_download(LICENSED_REPO, revision=revision,
                                  allow_patterns=[f"{PACKAGE}/*", "config.json"]))
    init = root / PACKAGE / "__init__.py"
    if not init.exists():
        raise RuntimeError(f"{LICENSED_REPO} has no {PACKAGE}/ entry points at this revision")
    spec = importlib.util.spec_from_file_location("patronus_enterprise_bench", init,
                                                  submodule_search_locations=[str(init.parent)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class Enterprise(Pipeline):
    """spec keys: entry (e.g. execute_prt), licensed_revision, options passed through."""

    def load(self) -> None:
        module = load_enterprise_module(self.spec.get("licensed_revision"))
        entry = getattr(module, self.spec["entry"], None)
        if entry is None:
            raise RuntimeError(f"licensed package has no entry point {self.spec['entry']}")
        options = {**self.spec.get("options", {}),
                   **{k: self.spec[k] for k in ("precision", "device", "intra_op_threads") if k in self.spec}}
        self.runner = entry(options)
        self.runner.load()

    def check(self, request: CheckRequest) -> Verdict:
        out = self.runner.check(request.text)
        return Verdict(action="block" if out["blocked"] else "allow", score=float(out["score"]),
                       pipeline=self.id, stages=list(out.get("stages", [])),
                       timings_ms=dict(out.get("timings_ms", {})), windows=int(out.get("windows", 0)),
                       tokens=int(out.get("tokens", 0)), request_id=request.request_id)

    def metadata(self) -> dict[str, Any]:
        meta = super().metadata()
        if hasattr(self, "runner") and hasattr(self.runner, "describe"):
            # Only what the licensed package chooses to disclose (revisions, settings).
            meta["licensed"] = self.runner.describe()
        return meta
