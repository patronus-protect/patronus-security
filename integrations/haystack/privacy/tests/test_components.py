# SPDX-License-Identifier: MIT
import pytest
from haystack import Document, Pipeline
from patronus_ark_core.presets import privacy_config

from haystack_integrations.components.extractors.patronus_privacy import PatronusEntityExtractor
from haystack_integrations.components.preprocessors.patronus_privacy import (
    PatronusDocumentCleaner,
    PatronusTextCleaner,
)
from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook

TEXT = "Mail jane.doe@example.com, password=hunter22"
STRICT_PII = {"pii_mode": "strict"}
DYNAMIC = {"dynamic_labels": ["person"], "dynamic_experts": ["A"], "dynamic_threshold": 0.0,
           "dynamic_label_thresholds": {"person": 0.7}}


def test_text_cleaner_masks_personal_data_and_secrets():
    assert PatronusTextCleaner().run(texts=[TEXT, "nothing here"])["texts"] == [
        "Mail [EMAIL], password=[CREDENTIAL]", "nothing here"]


def test_text_cleaner_masks_only_the_chosen_category_with_the_chosen_replacement():
    cleaner = PatronusTextCleaner(categories=["pii"], replacement="<{label}>")
    assert cleaner.run(texts=[TEXT])["texts"] == ["Mail <EMAIL>, password=hunter22"]


def test_categories_added_by_scanner_config_are_masked_too():
    cleaner = PatronusTextCleaner(categories=["pii"], scanner_config={"categories": ["pii", "dlp"]})
    assert cleaner.run(texts=[TEXT])["texts"] == ["Mail [EMAIL], password=[CREDENTIAL]"]


def test_what_dynamic_labels_find_is_masked_too(monkeypatch):
    # Without the model: the rules' findings, reported as mGLiNERx reports its own.
    cleaner = PatronusTextCleaner()
    scan = cleaner._finder._detector.scan

    def dynamic(text):
        report = scan(text)
        return {**report, "native": [{**result, "category": "dynamic-pii"} for result in report["native"]]}

    monkeypatch.setattr(cleaner._finder._detector, "scan", dynamic)
    assert cleaner.run(texts=[TEXT])["texts"] == ["Mail [EMAIL], password=[CREDENTIAL]"]


def test_threads_model_dir_and_download_reach_the_model():
    settings = {"dynamic_labels": ["person"], "threads": 2, "model_dir": "/models", "download": "never"}
    cleaner = PatronusTextCleaner(**settings)
    config = cleaner._finder._detector.config
    assert (config["onnx_runtime"], config["cache_root"], config["download"]) == ({"intra_threads": 2}, "/models", "never")
    assert PatronusTextCleaner.from_dict(cleaner.to_dict()).to_dict() == cleaner.to_dict()
    with pytest.raises(ValueError, match="`threads` must be at least 1"):
        PatronusTextCleaner(threads=0)


@pytest.mark.parametrize("make", [
    PatronusTextCleaner, PatronusDocumentCleaner, PatronusEntityExtractor, PatronusPrivacyHook])
def test_dynamic_settings_reach_privacy_config_and_need_labels(make):
    assert make(**DYNAMIC)._finder._detector.config == privacy_config(
        labels=["person"], experts=["A"], threshold=0.0, label_thresholds={"person": 0.7})
    only_labels = make(categories=[], dynamic_labels=["person"])
    assert only_labels._finder._detector.config == privacy_config([], labels=["person"])
    for name in ("dynamic_experts", "dynamic_threshold", "dynamic_label_thresholds"):
        with pytest.raises(ValueError, match="labels"):
            make(**{name: DYNAMIC[name]})
    with pytest.raises(TypeError, match="dynamic_label"):  # a misspelt setting is not ignored
        make(dynamic_label=["person"])


@pytest.mark.parametrize("experts", [[], ["A"]])
def test_mglinerx_masks_what_the_labels_name(model_dir, experts):
    settings = {"dynamic_labels": ["person"], "dynamic_experts": experts, "model_dir": model_dir}
    text = "Jane Doe lives in Springfield, mail jane.doe@example.com"
    assert PatronusTextCleaner(**settings).run(texts=[text])["texts"] == ["[person] lives in Springfield, mail [EMAIL]"]
    (document,) = PatronusEntityExtractor(**settings).run(documents=[Document(content=text)])["documents"]
    assert ("dynamic-pii", "person", "Jane Doe") in [
        (e["category"], e["label"], text[e["start"]:e["end"]]) for e in document.meta["entities"]]


@pytest.mark.parametrize("categories", [[], ["pii", "phi"]])
def test_unknown_or_no_categories_are_refused(categories):
    with pytest.raises(ValueError, match="categories"):
        PatronusTextCleaner(categories=categories)


def test_document_cleaner_returns_new_documents_with_the_same_id_and_meta():
    original = Document(content=TEXT, meta={"source": "crm"})
    empty = Document(content=None, meta={"kind": "image"})
    cleaned, passed = PatronusDocumentCleaner().run(documents=[original, empty])["documents"]
    assert cleaned.content == "Mail [EMAIL], password=[CREDENTIAL]"
    assert (cleaned.id, cleaned.meta) == (original.id, {"source": "crm"})
    assert original.content == TEXT
    assert passed is empty


def test_entity_extractor_lists_findings_without_their_text():
    document = Document(content=TEXT, meta={"source": "crm"})
    (result,) = PatronusEntityExtractor().run(documents=[document])["documents"]
    entities = result.meta["entities"]
    assert [(e["category"], e["label"], TEXT[e["start"]:e["end"]]) for e in entities] == [
        ("pii", "EMAIL", "jane.doe@example.com"), ("dlp", "CREDENTIAL", "hunter22")]
    assert all(set(e) == {"category", "label", "start", "end", "score"} for e in entities)
    assert result.meta["source"] == "crm" and "entities" not in document.meta


@pytest.mark.parametrize("component", [
    PatronusTextCleaner(categories=["dlp"], replacement="***"),
    PatronusTextCleaner(**DYNAMIC),
    PatronusDocumentCleaner(categories=["pii"], scanner_config=STRICT_PII, timeout_ms=500),
    PatronusEntityExtractor(categories=["dlp"], scanner_config={"dlp_mode": "strict"}, timeout_ms=500),
])
def test_components_survive_a_pipeline_round_trip(component):
    pipeline = Pipeline()
    pipeline.add_component("privacy", component)
    # Pipeline.loads only imports trusted modules; haystack_integrations.* is one of them.
    loaded = Pipeline.loads(pipeline.dumps()).get_component("privacy")
    assert type(loaded) is type(component)
    assert loaded.to_dict() == component.to_dict()
    assert loaded._finder._detector.config == component._finder._detector.config


@pytest.mark.parametrize("make", [PatronusTextCleaner, PatronusDocumentCleaner, PatronusEntityExtractor])
def test_components_build_their_scanner_with_privacy_config_and_scanner_config(make):
    assert make(categories=["pii"])._finder._detector.config == privacy_config(["pii"])
    assert make(scanner_config=STRICT_PII)._finder._detector.config == privacy_config(overrides=STRICT_PII)
    assert make(scanner_config=STRICT_PII)._finder._detector.config["pii_mode"] == "strict"


def test_a_scan_past_timeout_ms_fails():
    with pytest.raises(TimeoutError):
        PatronusTextCleaner(timeout_ms=0).run(texts=[TEXT])


def test_cleaner_runs_in_an_ingest_pipeline():
    pipeline = Pipeline()
    pipeline.add_component("extract", PatronusEntityExtractor())
    pipeline.add_component("clean", PatronusDocumentCleaner())
    pipeline.connect("extract.documents", "clean.documents")
    (document,) = pipeline.run({"extract": {"documents": [Document(content=TEXT)]}})["clean"]["documents"]
    assert document.content == "Mail [EMAIL], password=[CREDENTIAL]"
    assert [e["label"] for e in document.meta["entities"]] == ["EMAIL", "CREDENTIAL"]
