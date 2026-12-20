from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import ci_model_paths as paths  # noqa: E402


def answers(status: dict[str, int], info: dict[str, dict] | None = None):
    def get(url: str):
        repository = url.split("/api/models/", 1)[1].split("/revision/", 1)[0]
        code = status.get(repository, 200)
        return code, json.dumps((info or {}).get(repository, {})).encode() if code == 200 else b""

    return get


class PinnedModelsTest(unittest.TestCase):
    def test_lists_the_four_families_and_the_ark_l3_bundles_but_no_gliner(self) -> None:
        models = paths.pinned_models()
        families = {model.family for model in models}
        self.assertTrue({"Wolf", "Tiger Guard", "Cat (shell risk)", "Tool Call"} <= families)
        ids = [model.id for model in models]
        self.assertEqual(len(ids), len(set(ids)))
        for expected in (
            "wolf-defender-base",
            "wolf-defender-small",
            "wolf-defender-edge",
            "tiger-guard-content-moderation-small",
            "cat-shell-risk-commander",
            "husky-tool-call-commander",
            "unified-multitask-model-augmented-v3",
        ):
            self.assertIn(expected, ids)
        self.assertFalse(any("gliner" in model.repository for model in models))
        for model in models:
            self.assertRegex(model.revision, r"^[0-9a-f]{40}$")
            self.assertIn(model.source, paths.PIN_FILES)

    def test_every_step_and_bundle_names_a_pinned_model(self) -> None:
        ids = {model.id for model in paths.pinned_models()}
        for step in paths.steps():
            self.assertTrue(set(step.models) <= ids, step.name)
        for bundle in paths.bundles():
            self.assertIn(bundle.model, ids)

    def test_the_l3_examples_without_gliner_run(self) -> None:
        commands = [" ".join(step.command) for step in paths.steps()]
        for example in ("03_l2_l3_promotion", "06_multi_l3_speedup", "08_l3_pipeline_policies", "14_shell_command"):
            self.assertTrue(any(command.endswith(f"--example {example}") for command in commands), example)
        self.assertFalse(any("05_dynamic_pii" in command or "gliner" in command for command in commands))


class ProbeTest(unittest.TestCase):
    model = paths.Model("m", "org/m", "a" * 40, "Wolf", paths.PIN_FILES[0])

    def test_a_public_pin_runs(self) -> None:
        self.assertIsNone(paths.access(self.model, answers({})))

    def test_a_token_answer_gated_or_private_repository_is_skipped_with_its_reason(self) -> None:
        self.assertEqual(paths.access(self.model, answers({"org/m": 401})), "needs a token (HTTP 401)")
        self.assertIn("HTTP 404", paths.access(self.model, answers({"org/m": 404})))
        self.assertIn("gated", paths.access(self.model, answers({}, {"org/m": {"gated": "manual"}})))
        self.assertIn("private", paths.access(self.model, answers({}, {"org/m": {"private": True}})))

    def test_the_probe_sends_no_credentials(self) -> None:
        seen = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self):
                return b"{}"

        def urlopen(request, timeout):
            seen.append(request)
            return Response()

        with mock.patch.dict("os.environ", {"HF_TOKEN": "secret"}), mock.patch.object(
            paths.urllib.request, "urlopen", urlopen
        ):
            self.assertIsNone(paths.access(self.model))
        self.assertFalse(any(key.lower() == "authorization" for key in seen[0].headers))


class StepsTest(unittest.TestCase):
    def test_a_step_with_a_token_model_is_skipped_and_named_in_the_summary(self) -> None:
        models = paths.pinned_models()
        available = {model.id: None for model in models}
        available["husky-tool-call-commander"] = "needs a token (HTTP 401)"
        calls = []

        def runner(command, cwd, env):
            calls.append((command, env))
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.dict("os.environ", {"HF_TOKEN": "secret", "HUGGING_FACE_HUB_TOKEN": "secret"}):
            results = dict(paths.run_steps(available, {"ARK_WOLF_PRECISION": "fp16"}, runner))
        self.assertEqual(results["Tool Call (Husky)"], "skipped: husky-tool-call-commander needs a token (HTTP 401)")
        self.assertEqual(len(calls), len(paths.steps()) - 1)
        for command, env in calls:
            self.assertNotIn("HF_TOKEN", env)
            self.assertNotIn("HUGGING_FACE_HUB_TOKEN", env)
            self.assertEqual(env["ARK_WOLF_PRECISION"], "fp16")
        text = paths.model_table(models, available) + paths.step_table(list(results.items()))
        self.assertIn("| Tool Call | husky-tool-call-commander |", text)
        self.assertIn("skipped: needs a token (HTTP 401)", text)
        self.assertIn("GLiNER does not run in CI", text)

    def test_a_failed_step_is_reported_and_the_rest_still_run(self) -> None:
        available = {model.id: None for model in paths.pinned_models()}
        calls = []

        def runner(command, cwd, env):
            calls.append(command)
            return subprocess.CompletedProcess(command, 101 if len(calls) == 1 else 0)

        results = paths.run_steps(available, {}, runner)
        self.assertTrue(results[0][1].startswith("FAILED (exit 101)"))
        self.assertEqual(len(calls), len(paths.steps()))


class CacheTest(unittest.TestCase):
    def test_env_points_every_variable_into_the_cache(self) -> None:
        cache = Path("/cache")
        env = paths.test_env(cache)
        for key in (
            "ARK_WOLF_BUNDLE",
            "ARK_WOLF_EDGE_BUNDLE",
            "PATRONUS_TEST_MMBERT_TOKENIZER_JSON",
            "PATRONUS_TEST_MMBERT_TOKENIZER_MMBPE",
            "ARK_TIGER_GUARD_BUNDLE",
            "ARK_TOOL_BLOCK",
            "XDG_CACHE_HOME",
            "PATRONUS_HF_E2E_MODEL_DIR",
        ):
            self.assertTrue(env[key].startswith("/cache/"), key)
        self.assertFalse(set(paths.TOKEN_VARIABLES) & env.keys())

    def test_env_command_writes_github_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            github_env = Path(tmp) / "env"
            with mock.patch.dict("os.environ", {"GITHUB_ENV": str(github_env)}):
                self.assertEqual(paths.main(["env", "--cache", f"{tmp}/models"]), 0)
            lines = github_env.read_text().splitlines()
        self.assertIn(f"ARK_TOOL_BLOCK={tmp}/models/bundles/husky/block.safetensors", lines)

    def test_fetch_downloads_missing_files_at_the_pin_and_skips_token_models(self) -> None:
        models = {model.id: model for model in paths.pinned_models()}
        available = {key: None for key in models}
        available["tiger-guard-content-moderation-small"] = "needs a token (HTTP 401)"
        urls = []

        def fetcher(url, target):
            urls.append(url)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x")

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            ready = paths.fetch(cache, models, available, fetcher)
            self.assertNotIn("tiger-guard", ready)
            self.assertIn("husky", ready)
            husky = models["husky-tool-call-commander"]
            self.assertIn(f"{paths.HUB}/{husky.repository}/resolve/{husky.revision}/block.safetensors", urls)
            self.assertEqual((cache / "bundles/husky/.patronus-revision").read_text(), husky.revision)
            reference = paths.wolf_reference_revision()
            self.assertTrue(any(f"/resolve/{reference}/onnx/onnx_fp16/model_fp16.onnx" in url for url in urls))
            self.assertFalse(any("tiger-guard" in url for url in urls))
            # A warm cache downloads nothing again.
            count = len(urls)
            paths.fetch(cache, models, available, fetcher)
            self.assertEqual(len(urls), count)

    def test_compact_tokenizers_are_written_once_for_the_ready_wolf_bundles(self) -> None:
        calls = []

        def runner(command, cwd, env, check):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            (cache / "bundles/wolf-edge").mkdir(parents=True)
            (cache / "bundles/wolf-edge/tokenizer.mmbpe").write_text("x")
            paths.compact_tokenizers(cache, ["wolf-small-reference", "wolf-edge", "husky"], runner)
            self.assertEqual(len(calls), 1)
            self.assertIn("compact_tokenizer", calls[0])
            self.assertEqual(calls[0][-1], str(cache / "bundles/wolf-small-reference/tokenizer.json"))
            paths.compact_tokenizers(cache, ["wolf-edge"], runner)
            self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
