"""With the Coordinator on a Cube, fleet counts skip it and SSH pins its migrated host key."""

import importlib.util
from pathlib import Path


DEPLOY = Path(__file__).resolve().parents[2] / "ark-api" / "deploy"
SPEC = importlib.util.spec_from_file_location("fleet_scale", DEPLOY / "fleet_scale.py")
SCALE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCALE)
ROUNDTRIP = SCALE.roundtrip
CLOUD = SCALE.cloud

COORDINATOR = "00000000-0000-4000-8000-777777777777"
WORKER = "00000000-0000-4000-8000-000000000001"


def test_worker_cubes_leave_out_the_coordinator_cube(monkeypatch):
    monkeypatch.setattr(CLOUD, "COORDINATOR", COORDINATOR)
    servers = [{"id": WORKER, "type": "CUBE"}, {"id": COORDINATOR, "type": "CUBE"},
               {"id": "00000000-0000-4000-8000-000000000002", "type": "ENTERPRISE"}]

    assert [row["id"] for row in ROUNDTRIP.worker_cubes(servers)] == [WORKER]


def ssh_setup(monkeypatch, tmp_path, migrated):
    known_hosts = tmp_path / "known_hosts"
    if migrated:
        known_hosts.write_text(f"# pinned\n{COORDINATOR} ssh-ed25519 AAAA\n")
    monkeypatch.setattr(CLOUD, "MIGRATED_HOSTS", known_hosts)
    monkeypatch.setattr(CLOUD, "ROUNDTRIP_HOSTS", tmp_path / "missing")
    monkeypatch.setattr(CLOUD, "COORDINATOR", COORDINATOR)
    monkeypatch.setattr(CLOUD, "server", lambda sid: sid)
    monkeypatch.setattr(CLOUD, "address", lambda sid, _lan: "public" if sid == COORDINATOR else "10.0.0.5")
    return known_hosts


def test_ssh_pins_the_migrated_coordinator_and_jumps_through_it(monkeypatch, tmp_path):
    known_hosts = ssh_setup(monkeypatch, tmp_path, migrated=True)
    pinned = ["-o", f"UserKnownHostsFile={known_hosts}", "-o", f"HostKeyAlias={COORDINATOR}"]

    coordinator = CLOUD.ssh_args()
    worker = CLOUD.ssh_args(WORKER)

    assert coordinator[-5:] == [*pinned, "root@public"]
    assert worker[-3:-1] == ["-o", "ProxyCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "
                             + " ".join(pinned) + " -W %h:%p root@public"]
    assert worker[-1] == "root@10.0.0.5"


def test_ssh_without_migration_keeps_the_plain_jump(monkeypatch, tmp_path):
    ssh_setup(monkeypatch, tmp_path, migrated=False)

    assert CLOUD.ssh_args()[-3:] == ["-o", "ConnectTimeout=10", "root@public"]
    assert CLOUD.ssh_args(WORKER)[-3:] == ["-J", "root@public", "root@10.0.0.5"]


MIGRATE_SPEC = importlib.util.spec_from_file_location("coordinator_migrate", DEPLOY / "coordinator_migrate.py")
MIGRATE = importlib.util.module_from_spec(MIGRATE_SPEC)
MIGRATE_SPEC.loader.exec_module(MIGRATE)


class NoProvider:
    def __getattr__(self, name):
        raise AssertionError(f"provider.{name} must not be called")


def test_plan_finds_the_coordinator_by_name_before_configure(monkeypatch, tmp_path, capsys):
    servers = [{"id": WORKER, "name": "api-1", "type": "CUBE"},
               {"id": COORDINATOR, "name": "ark-coordinator-cube", "type": "CUBE"}]

    class Api:
        def inventory(self, _dc):
            return {"servers": servers}

    monkeypatch.setattr(CLOUD, "COORDINATOR", None)
    monkeypatch.setattr(CLOUD.fleet, "read_token", lambda _path: "token")
    monkeypatch.setattr(CLOUD.fleet, "Ionos", lambda _token: Api())
    monkeypatch.setattr(ROUNDTRIP, "JOURNAL", tmp_path / "missing.json")

    ROUNDTRIP.plan_readonly({"token_file": "unused", "datacenter_id": COORDINATOR,
                             "coordinator_name": "ark-coordinator-cube",
                             "expected_current_cubes": 1})

    assert '"current_cubes": 1' in capsys.readouterr().out


def test_a_failed_alb_probe_is_repeated_before_finalize(monkeypatch):
    saved = []
    monkeypatch.setattr(MIGRATE, "save", lambda state: saved.append(dict(state)))
    monkeypatch.setattr(MIGRATE.cloud, "DC", COORDINATOR)
    state = {"phase": "routed"}

    def failing_probe():
        raise RuntimeError("ALB probe failed")

    monkeypatch.setattr(MIGRATE.roundtrip, "https_alb_probe", failing_probe)
    try:
        MIGRATE.route(state, NoProvider(), {"alb_id": "alb"})
    except RuntimeError:
        pass
    MIGRATE.finalize(state, NoProvider(), {})
    assert state == {"phase": "routed"}

    monkeypatch.setattr(MIGRATE.roundtrip, "https_alb_probe", lambda: None)
    MIGRATE.route(state, NoProvider(), {"alb_id": "alb"})
    assert state["alb_verified"] is True and saved[-1]["alb_verified"] is True
