"""The update notice that every Patronus filter carries: admins hear once of a newer version."""
import asyncio
import importlib.util
import io
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FILES = ["privacy/patronus_privacy.py", "security/patronus_security.py",
         "moderation/patronus_moderation.py"]
START, END = "# --- Update notice", "# --- End of the update notice. ---"
ADMIN, USER = {"role": "admin"}, {"role": "user"}


def load(path):
    spec = importlib.util.spec_from_file_location(Path(path).stem, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Events:
    def __init__(self):
        self.items = []

    async def __call__(self, event):
        self.items.append(event)


@pytest.fixture(params=FILES)
def module(request, monkeypatch):
    module = load(request.param)
    monkeypatch.delenv("OFFLINE_MODE", raising=False)
    # Run the check in the caller: no thread, no wait.
    monkeypatch.setattr(module.threading, "Thread",
                        lambda target, daemon: type("T", (), {"start": lambda self: target()})())
    return module


def published(monkeypatch, module, version, calls=None):
    def urlopen(url, timeout):
        if calls is not None:
            calls.append(url)
        return io.BytesIO(f'"""\ntitle: x\nversion: {version}\n"""\n'.encode())
    monkeypatch.setattr(module.urllib.request, "urlopen", urlopen)


def notices(module, user, enabled=True):
    updates, events = module._Updates("Patronus X", "x/patronus_x.py"), Events()
    asyncio.run(updates.notify(enabled, user, events))
    asyncio.run(updates.notify(enabled, user, events))
    return [e["data"]["content"] for e in events.items]


def test_every_filter_carries_the_same_update_block():
    blocks = {f: (ROOT / f).read_text().split(START, 1)[1].split(END, 1)[0] for f in FILES}
    assert len(set(blocks.values())) == 1


def test_every_filter_knows_its_own_version(module):
    assert module.VERSION == module._version(module.__doc__) and module.VERSION >= (0, 1, 0)


def test_an_admin_hears_once_of_a_newer_version(module, monkeypatch):
    published(monkeypatch, module, "9.0.0")
    shown = notices(module, ADMIN)
    assert len(shown) == 1
    assert "Patronus X 9.0.0 is available" in shown[0] and "x#update" in shown[0]


def test_other_users_hear_nothing(module, monkeypatch):
    published(monkeypatch, module, "9.0.0")
    assert notices(module, USER) == [] and notices(module, None) == []


def test_the_same_or_an_older_version_is_not_reported(module, monkeypatch):
    published(monkeypatch, module, ".".join(map(str, module.VERSION)))
    assert notices(module, ADMIN) == []


def test_github_is_asked_at_most_once_a_day(module, monkeypatch):
    calls = []
    published(monkeypatch, module, "9.0.0", calls)
    notices(module, ADMIN)
    assert calls == [module.RAW + "x/patronus_x.py"]


@pytest.mark.parametrize("offline", [False, True])
def test_nothing_is_fetched_when_switched_off_or_offline(module, monkeypatch, offline):
    calls = []
    published(monkeypatch, module, "9.0.0", calls)
    if offline:
        monkeypatch.setenv("OFFLINE_MODE", "true")
    assert notices(module, ADMIN, enabled=offline) == [] and calls == []


def test_a_failed_check_stays_quiet(module, monkeypatch):
    def urlopen(url, timeout):
        raise OSError("no network")
    monkeypatch.setattr(module.urllib.request, "urlopen", urlopen)
    assert notices(module, ADMIN) == []
