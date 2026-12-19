"""Exercise the downloadable acceptance client against an HTTP entrypoint peer."""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "ark-api" / "deploy"
spec = importlib.util.spec_from_file_location("cube_smoke", DEPLOY / "smoke.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


@pytest.fixture
def entrypoint_peer():
    jobs = {}
    lock = threading.Lock()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, data=None):
            self.send_response(status)
            self.end_headers()
            if data is not None:
                self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            if self.path in {"/healthz", "/readyz"}:
                return self.reply(200)
            if self.headers.get("Authorization") != "Bearer test-key":
                return self.reply(401)
            self.reply(200, jobs[self.path])

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            if self.headers.get("Authorization") != "Bearer test-key":
                return self.reply(401)
            with lock:
                index = len(jobs)
                job_id = f"job_{index}"
                path = f"/v1/scan/{job_id}"
                categories = smoke.CATEGORIES if '"jailbreak"' in body else {"injection"}
                risky = smoke.INJECTION in body
                jobs[path] = {
                    "job_id": job_id, "status": "completed", "completion": {"state": "complete"},
                    "decision": "block" if risky else "allow", "worker": f"worker-{index % 3 + 1}",
                    "categories": {category: {"category": category, "confidence": 0.99,
                        "class_name": "instruction_override" if risky else "benign", "model": "test"}
                        for category in categories},
                }
            self.reply(202, {"jobs": [{"job_id": job_id, "status_url": path}]})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    thread.join()


def test_complete_smoke_lifecycle_and_redacted_report(entrypoint_peer, tmp_path):
    key = tmp_path / "key"
    key.write_text("test-key\n")
    result = subprocess.run([sys.executable, str(DEPLOY / "smoke.py"), "--url", entrypoint_peer,
                             "--key-file", str(key)], capture_output=True, text=True, check=True)
    report = json.loads(result.stdout)
    assert report["passed"] is True
    assert report["requests"] == 9
    assert report["workers"] == ["worker-1", "worker-2", "worker-3"]
    assert "test-key" not in result.stdout
    assert smoke.BENIGN not in result.stdout
    assert smoke.INJECTION not in result.stdout


@pytest.mark.parametrize("field,value", [
    ("status", "failed"), ("completion", {"state": "partial"}),
    ("categories", {}), ("worker", "unknown"), ("decision", "unknown"),
])
def test_rejects_invalid_final_results(field, value):
    result = {"status": "completed", "completion": {"state": "complete"}, "decision": "allow",
              "worker": "worker-1", "categories": {"injection": {
                  "category": "injection", "confidence": 0.9, "class_name": "benign", "model": "test"}}}
    result[field] = value
    with pytest.raises(RuntimeError):
        smoke.check_result(result, {"injection"})


def test_no_auth_forwarding_to_redirect(entrypoint_peer):
    class Redirect(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", entrypoint_peer + "/healthz")
            self.end_headers()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert smoke.http(f"http://127.0.0.1:{server.server_port}", "/", "test-key")[0] == 302
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_compose_isolates_internal_services_and_uses_registry_images():
    config = yaml.safe_load((DEPLOY / "compose.yaml").read_text())
    services = config["services"]
    assert set(services) == {"worker-1", "worker-2", "worker-3", "redis", "entrypoint"}
    for name, service in services.items():
        assert "build" not in service
        assert service["image"].startswith("${")
        assert "privileged" not in service
        assert service["read_only"] is True
        if name != "entrypoint":
            assert "ports" not in service
            assert all(config["networks"][network]["internal"]
                       for network in service["networks"] if network != "l3_egress")
    for name in ("worker-1", "worker-2", "worker-3"):
        assert services[name]["cpus"] == 2.5
        assert "/readyz" in str(services[name]["healthcheck"])
        assert services[name]["networks"] == ["workers", "l3_egress"]
        assert services[name]["environment"]["PATRONUS_WOLF_TRITON_URL"].endswith("private L4 Triton URL}")
        assert services[name]["environment"]["PATRONUS_GLINER_TRITON_URL"].endswith("private L4 Triton URL}")
    assert config["networks"]["l3_egress"] == {"external": True, "name": "ark-l3-egress"}
    assert all("0.0.0.0" not in port for port in services["entrypoint"]["ports"])


def test_bootstrap_help_does_not_touch_host():
    result = subprocess.run(["bash", str(DEPLOY / "bootstrap.sh"), "--help"],
                            text=True, capture_output=True, check=True)
    assert "Two reboots are mandatory" in result.stdout


def test_loaded_categories_are_separate_from_default_inference():
    worker = yaml.safe_load((DEPLOY / "worker.template.yaml").read_text())
    build = yaml.safe_load((ROOT / "ark-api/config.build.yaml").read_text())
    key = worker["auth"]["keys"][0]
    attack_classes = {"jailbreak", "prompt_extraction", "tool_poisoning", "agent_config_tampering",
                      "memory_poisoning", "exfiltration", "unsafe_action", "resource_exhaustion",
                      "harmful_content", "toxic_language"}
    all_categories = {"injection", "dlp", "pii", "dynamic-pii", "sensitive_document",
                      "routing", "shell_command"} | attack_classes
    assert set(worker["pipeline"]["categories"]) == all_categories
    assert set(build["pipeline"]["categories"]) == all_categories
    assert set(key["allowed_categories"]) == all_categories
    assert set(key["default_categories"]) == {"pii", "dlp", "injection", "jailbreak", "prompt_extraction",
                                              "tool_poisoning", "exfiltration"}
    for pipeline in (worker["pipeline"], build["pipeline"]):
        assert pipeline["l3_strategy"] == "dedicated"
        assert pipeline["l3_categories"] == ["injection", "dynamic-pii"]
        assert pipeline["wolf"]["model"] == "small"
    gates = worker["pipeline"]
    assert gates["l1"] and gates["l2"] and gates["l3"]
    assert gates["pii_mode"] == gates["dlp_mode"] == "strict"
    # l3_categories alone keeps every other category, unsafe_action too, from L3.
    assert "conditional" not in gates


def wolf_graph(config: Path, env: dict) -> str:
    """The Wolf Small graph `config` loads with environment `env`, as Ark Core resolves it."""
    source = (ROOT / "ark-core/src/wolf/models.rs").read_text()
    block = source[source.index("const BASE_SMALL_GRAPHS"):]
    block = block[:block.index("];")]
    graphs = {
        re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", variant).lower(): path
        for variant, path in re.findall(r'WolfPrecision::(\w+),\s*"([^"]+)"', block)
    }
    precision = yaml.safe_load(config.read_text())["pipeline"].get("wolf", {}).get("precision", "auto")
    if precision == "auto":
        precision = env.get("PATRONUS_L3_PRECISION", "int8_int4_x86")
    return graphs[precision]


def test_every_documented_image_and_config_loads_its_wolf_graph():
    """Each config that runs on the API image (downloads off) names a Wolf graph the image
    keeps: the build, the README's `docker run`, both Compose files with their environment.
    The image keeps fp32 (Triton's export) and fp16 (Wolf on the worker's CPU)."""
    dockerfile = (ROOT / "ark-api/Dockerfile").read_text()
    prune = re.findall(r"wolf-defender-small/onnx -mindepth 1 -maxdepth 1\s*(?:\\\s*)?((?:! -name \S+ )+)-exec rm -rf",
                       dockerfile)
    assert len(prune) == 1
    kept = re.findall(r"! -name (\S+)", prune[0])
    assert sorted(kept) == ["onnx_fp16", "onnx_fp32"]
    image_env = {"PATRONUS_L3_PRECISION": re.search(r"^ARG L3_PRECISION=(\S+)", dockerfile, re.M)[1]}
    readme = (ROOT / "ark-api/README.md").read_text()
    combinations = [
        ("image build", ROOT / "ark-api/config.build.yaml", image_env),
        ("README docker run", ROOT / "ark-api/config.example.yaml",
         {"PATRONUS_L3_PRECISION": re.search(r"docker run -e PATRONUS_L3_PRECISION=(\S+)", readme)[1]}),
    ]
    configs = {"./config.yaml": ROOT / "ark-api/config.example.yaml", "./worker.yaml": DEPLOY / "worker.template.yaml"}
    for compose in (ROOT / "ark-api/docker-compose.yml", DEPLOY / "compose.yaml"):
        for name, service in yaml.safe_load(compose.read_text())["services"].items():
            for volume in service.get("volumes", []):
                source, target = volume.split(":")[:2]
                if target == "/etc/ark-api/config.yaml":
                    env = {**image_env, **service.get("environment", {})}
                    combinations.append((f"{compose.name} {name}", configs[source], env))
    assert len(combinations) == 2 + 2 + 3
    for what, config, env in combinations:
        assert wolf_graph(config, env).split("/")[1] in kept, what
