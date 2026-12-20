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
            self.assertIn(model.source, (*paths.PIN_FILES, paths.WOLF_REFERENCE))

    def test_every_step_and_bundle_names_a_pinned_model(self) -> None:
        ids = {model.id for model in paths.pinned_models()}
        for output, name, models in paths.STEPS:
            self.assertTrue(set(models) <= ids, name)
            self.assertRegex(output, r"^[a-z0-9_]+$")
        for bundle in paths.bundles():
            self.assertIn(bundle.model, ids)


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
        steps = paths.gates(available)
        skipped = {output: reason for output, _, reason in steps if reason is not None}
        self.assertEqual(skipped, {"tool_call": "husky-tool-call-commander needs a token (HTTP 401)"})
        text = paths.model_table(models, available) + paths.step_table(steps)
        self.assertIn("| Tool Call | husky-tool-call-commander |", text)
        self.assertIn("| Tool Call (Husky) | skipped: husky-tool-call-commander needs a token (HTTP 401) |", text)
        self.assertIn("GLiNER does not run in CI", text)

    def test_a_step_whose_model_lost_its_pin_is_skipped(self) -> None:
        available = {model.id: None for model in paths.pinned_models()}
        del available["cat-shell-risk-commander"]
        reasons = {output: reason for output, _, reason in paths.gates(available)}
        self.assertEqual(reasons["example_14"], "no pin for cat-shell-risk-commander")
        self.assertIsNone(reasons["wolf"])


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
        self.assertFalse({"HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"} & env.keys())

    def test_main_writes_env_outputs_and_summary_without_downloading_token_models(self) -> None:
        def get(url):
            return (401, b"") if "tiger-guard" in url else (200, b"{}")

        with tempfile.TemporaryDirectory() as tmp:
            files = {name: Path(tmp) / name for name in ("GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
            with mock.patch.dict("os.environ", {key: str(path) for key, path in files.items()}), mock.patch.object(
                paths, "hub_get", get
            ), mock.patch.object(paths, "fetch", return_value=[]) as fetch, mock.patch.object(
                paths, "compact_tokenizers"
            ):
                self.assertEqual(paths.main(["--cache", f"{tmp}/models"]), 0)
            env = files["GITHUB_ENV"].read_text().splitlines()
            outputs = files["GITHUB_OUTPUT"].read_text().splitlines()
            summary = files["GITHUB_STEP_SUMMARY"].read_text()
        self.assertIn(f"ARK_TOOL_BLOCK={tmp}/models/bundles/husky/block.safetensors", env)
        self.assertIn("tiger_guard=false", outputs)
        self.assertIn("wolf=true", outputs)
        self.assertIn("skipped: needs a token (HTTP 401)", summary)
        self.assertIsNotNone(fetch.call_args.args[2]["tiger-guard-content-moderation-small"])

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

    def test_a_missing_wolf_reference_revision_skips_only_its_bundle_and_step(self) -> None:
        reference = paths.wolf_reference_revision()

        def get(url):
            return (404, b"") if f"/revision/{reference}" in url else (200, b"{}")

        models = paths.pinned_models()
        available = paths.probe(models, get)
        self.assertIn("HTTP 404", available[paths.WOLF_REFERENCE_ID])
        self.assertIsNone(available["wolf-defender-small"])
        reasons = {output: reason for output, _, reason in paths.gates(available)}
        self.assertIn(paths.WOLF_REFERENCE_ID, reasons["wolf"])
        self.assertIsNone(reasons["tiger_guard"])
        self.assertIsNone(reasons["tool_call"])
        self.assertIsNone(reasons["injection_download"])
        urls = []

        def fetcher(url, target):
            if f"/resolve/{reference}/" in url:
                raise paths.urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            urls.append(url)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x")

        with tempfile.TemporaryDirectory() as tmp:
            ready = paths.fetch(Path(tmp), {model.id: model for model in models}, available, fetcher)
        self.assertNotIn("wolf-small-reference", ready)
        self.assertIn("wolf-small", ready)
        self.assertIn("tiger-guard", ready)

    def test_compact_tokenizers_are_written_once_for_the_ready_wolf_bundles(self) -> None:
        calls = []

        def runner(command, cwd, check):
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
