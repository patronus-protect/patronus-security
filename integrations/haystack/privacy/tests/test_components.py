# SPDX-License-Identifier: MIT
import pytest
from haystack import Document, Pipeline

from haystack_integrations.components.extractors.patronus_privacy import PatronusEntityExtractor
from haystack_integrations.components.preprocessors.patronus_privacy import (
    PatronusDocumentCleaner,
    PatronusTextCleaner,
)

TEXT = "Mail jane.doe@example.com, password=hunter22"


def test_text_cleaner_masks_personal_data_and_secrets():
    assert PatronusTextCleaner().run(texts=[TEXT, "nothing here"])["texts"] == [
        "Mail [EMAIL], password=[CREDENTIAL]", "nothing here"]


def test_text_cleaner_masks_only_the_chosen_category_with_the_chosen_replacement():
    cleaner = PatronusTextCleaner(categories=["pii"], replacement="<{label}>")
    assert cleaner.run(texts=[TEXT])["texts"] == ["Mail <EMAIL>, password=hunter22"]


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
    PatronusDocumentCleaner(categories=["pii"]),
    PatronusEntityExtractor(categories=["dlp"]),
])
def test_components_survive_a_pipeline_round_trip(component):
    pipeline = Pipeline()
    pipeline.add_component("privacy", component)
    # Pipeline.loads only imports trusted modules; haystack_integrations.* is one of them.
    loaded = Pipeline.loads(pipeline.dumps()).get_component("privacy")
    assert type(loaded) is type(component)
    assert loaded.to_dict() == component.to_dict()


def test_cleaner_runs_in_an_ingest_pipeline():
    pipeline = Pipeline()
    pipeline.add_component("extract", PatronusEntityExtractor())
    pipeline.add_component("clean", PatronusDocumentCleaner())
    pipeline.connect("extract.documents", "clean.documents")
    (document,) = pipeline.run({"extract": {"documents": [Document(content=TEXT)]}})["clean"]["documents"]
    assert document.content == "Mail [EMAIL], password=[CREDENTIAL]"
    assert [e["label"] for e in document.meta["entities"]] == ["EMAIL", "CREDENTIAL"]
