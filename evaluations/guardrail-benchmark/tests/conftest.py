import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gbench import configs  # noqa: E402
from gbench.contract import Verdict  # noqa: E402
from gbench.pipelines.base import Pipeline  # noqa: E402


class Stub(Pipeline):
    """Blocks texts containing "ignore"; `sleep` in the spec slows every check."""

    def load(self):
        pass

    def check(self, request):
        time.sleep(float(self.spec.get("sleep", 0)))
        blocked = "ignore" in request.text
        return Verdict(action="block" if blocked else "allow", score=1.0 if blocked else 0.0,
                       pipeline=self.id, request_id=request.request_id)


@pytest.fixture
def stub(monkeypatch):
    """Every configuration builds a Stub."""
    monkeypatch.setattr(configs, "build", lambda cid, **o: Stub({"id": cid, **o}))
