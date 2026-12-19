"""Check the fuzz runner: seed corpus, commands and crash handling, without building the targets."""
import base64
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("fuzz", ROOT / "scripts/fuzz.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_rust_literals_unescape():
    assert MODULE.unescape_rust(r"a\nb\t\"c\" \\ \u{200B}\x41") == 'a\nb\t"c" \\ ​A'
    assert MODULE.unescape_rust(r"line \
continued") is None


def test_unit_test_strings_come_from_the_test_module_only():
    source = '\n'.join([
        'const RULE: &str = "not a test string";',
        '#[cfg(test)]',
        'mod tests {',
        '    #[test]',
        '    fn decodes() { assert_eq!(decode("aGVsbG8gd29ybGQ="), Some("hello world".into())); }',
        '    fn empty() { decode(""); let c = \'"\'; }',
        '}',
    ])
    assert MODULE.unit_test_strings(source) == ["aGVsbG8gd29ybGQ=", "hello world"]


def test_seed_texts_hold_golden_and_unit_test_texts():
    texts = MODULE.seed_texts()
    assert 1000 < len(texts) < 6000
    # A golden text and a literal of the decoders' unit tests.
    first_golden = MODULE.golden_texts(ROOT / "python/patronus_ark/benchmark_data/text_views_l1.jsonl")[0]
    assert first_golden in texts
    decode_tests = MODULE.unit_test_strings((ROOT / "ark-core/src/detectors/text_views/decode.rs").read_text())
    assert decode_tests and set(decode_tests) <= set(texts)


def test_golden_texts_are_thinned_evenly(tmp_path):
    path = tmp_path / "golden.jsonl"
    path.write_text("\n".join(f'{{"text": "t{index}"}}' for index in range(1000)) + '\n{"id": "no text"}\n')
    texts = MODULE.golden_texts(path)
    assert len(texts) == MODULE.MAX_GOLDEN_TEXTS
    assert texts[:2] == ["t0", "t5"]


def test_write_seeds_names_by_sha1_prefixes_the_range_target_and_keeps_existing(tmp_path):
    corpus = tmp_path / "corpus"
    (corpus / "l1_scan").mkdir(parents=True)
    kept = corpus / "l1_scan" / "found-by-fuzzing"
    kept.write_bytes(b"x")
    added = MODULE.write_seeds(corpus, ["Grüße", "Grüße", "y" * (MODULE.MAX_SEED_BYTES + 1)])
    assert added == {"l1_scan": 1, "dlp_decoded_view": 3, "text_views_decode": 1}
    text = "Grüße".encode()
    assert (corpus / "l1_scan" / hashlib.sha1(text).hexdigest()).read_bytes() == text
    ranged = b"\x00\x00\xff\xff" + text
    assert (corpus / "dlp_decoded_view" / hashlib.sha1(ranged).hexdigest()).read_bytes() == ranged
    double = b"\x00\x00\xff\xffvalue=" + base64.b64encode(base64.b64encode(text))
    assert (corpus / "dlp_decoded_view" / hashlib.sha1(double).hexdigest()).exists()
    assert kept.exists()
    assert MODULE.write_seeds(corpus, ["Grüße"]) == {target: 0 for target in MODULE.TARGETS}


def test_run_command_bounds_time_and_hangs(tmp_path):
    command = MODULE.run_command("l1_scan", tmp_path / "corpus", tmp_path / "artifacts", 300)
    assert command[:4] == ["cargo", "+nightly", "fuzz", "run"]
    assert command[4:8] == ["-O", "--sanitizer", "none", "l1_scan"]
    assert MODULE.build_command()[4:] == command[4:7]
    assert "-max_total_time=300" in command
    assert "-timeout=2" in command
    assert f"-artifact_prefix={tmp_path / 'artifacts' / 'l1_scan'}/" in command


def test_run_targets_reports_every_failed_target_and_keeps_only_crashes(tmp_path):
    corpus, artifacts = tmp_path / "corpus", tmp_path / "artifacts"
    calls = []

    def runner(command, cwd, check):
        target = command[7]
        calls.append(target)
        if target == "dlp_decoded_view":
            (artifacts / target / "crash-abc").write_bytes(b"input")
            return subprocess.CompletedProcess(command, 1)
        return subprocess.CompletedProcess(command, 0)

    failed = MODULE.run_targets(corpus, artifacts, 5, runner=runner)
    assert calls == list(MODULE.TARGETS)
    assert failed == ["dlp_decoded_view"]
    assert sorted(path.name for path in artifacts.iterdir()) == ["dlp_decoded_view"]


def test_fuzz_crate_stays_outside_the_workspace_and_names_every_target():
    fuzz = tomllib.loads((ROOT / "ark-core/fuzz/Cargo.toml").read_text())
    assert fuzz["package"]["publish"] is False
    assert "workspace" in fuzz
    assert sorted(binary["name"] for binary in fuzz["bin"]) == sorted(MODULE.TARGETS)
    for target in MODULE.TARGETS:
        assert (ROOT / f"ark-core/fuzz/fuzz_targets/{target}.rs").is_file()
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
    assert not any("fuzz" in member for member in workspace["members"])
    toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]
    assert toolchain["channel"] != "nightly"
