#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Training and reference inference of the per-category text models in the K26 model form.

A candidate model of one category is the shell-risk K26 form with the ``tf1`` analyzer: two
L2-normalized sublinear TF-IDF blocks (``char_wb`` n-grams of the text and the ``tf1`` tokens of
the text and its ``patronus.text_facts/1``), concatenated before a binary logistic regression. The
``model.json`` is ``format_version: 2`` like K26's, so ``TfidfLrModel`` in
``ark-core/src/detectors/facts_common/model.rs`` loads both; this module is the reference the Rust
inference matches bit for bit.

    # facts per row come from the Rust extractor (text_facts example), labels 0/1 from the gold
    cargo run -q -p patronus-ark-core --example text_facts < rows.jsonl > rows.facts.jsonl
    python3 scripts/l1_threat/category_model.py train --rows rows.facts.jsonl \\
        --category exfiltration --out exfiltration.model.json
    python3 scripts/l1_threat/category_model.py score --model exfiltration.model.json \\
        --rows rows.facts.jsonl
    python3 scripts/l1_threat/category_model.py parity [--check]

- Blocks either keep a vocabulary (``min_df``) or are hashed (``--char-buckets``,
  ``--token-buckets``): a feature's bucket is the 32-bit FNV-1a hash of its UTF-8 bytes modulo the
  bucket count, and its name in the top features is ``#<bucket>``.
- ``train``: vocabulary by ``min_df`` (n-grams and tokens) or buckets, smoothed idf, an L2-regularized,
  class-balanced logistic regression fitted by deterministic accelerated gradient descent over
  the sparse rows (numpy only), and the ``1pct_fpr`` / ``0_1pct_fpr`` cuts read off the scores of
  the negative rows.
- ``score``: the decision score (logit) and the top positive feature contributions of every row,
  in scikit-learn's float32 feature pipeline and scipy's summation order.
- ``train --fasttext``: the fastText-type candidate instead (``FastTextModel``): hashed word,
  word-bigram and ``<word>`` char n-gram features plus the ``tf1`` fact tokens share one embedding table
  (``--buckets`` x ``--dim``); a text's vector is the average of its feature embeddings, followed
  by a linear softmax over the classes (negative, positive). Fitted by deterministic mini-batch Adam
  with balanced class weights; the decision score is the positive minus the negative logit.
- ``parity``: recomputes the expected scores and cut outcomes (``outcome``) of the parity goldens from the checked-in synthetic
  models (one with vocabularies, one hashed, one fastText-type); ``--retrain`` first retrains them on the rows of the text-facts parity file
  (label: the row has a finding); ``--check`` only verifies that the scores are fresh.
"""

from __future__ import annotations

import argparse
import functools
import json
import math
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Callable, Iterable

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))

from text_facts import PARITY_PATH as FACTS_PARITY_PATH  # noqa: E402
from text_facts import fact_tokens, read_rows, render, tf1  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TESTDATA = ROOT / "ark-core" / "src" / "detectors" / "text" / "testdata"
SYNTHETIC_MODELS = {
    "synthetic-text-tf1": (TESTDATA / "synthetic_model.json", {}),
    "synthetic-text-tf1-hashed": (
        TESTDATA / "synthetic_hashed_model.json",
        {"char_buckets": 64, "token_buckets": 32},
    ),
    "synthetic-text-fasttext": (
        TESTDATA / "synthetic_fasttext_model.json",
        {"fasttext": {"buckets": 64, "dim": 4}},
    ),
}
SYNTHETIC_MODEL_PATH = SYNTHETIC_MODELS["synthetic-text-tf1"][0]
HASH = "fnv1a_32"
MODEL_PARITY_PATH = TESTDATA / "model_parity.jsonl"
BUILTIN_PARITY_PATH = TESTDATA / "builtin_parity.jsonl"
BUILTIN_MODELS = ROOT / "ark-core" / "models" / "l1"
CASCADE_CONFIG = ROOT / "research" / "l1-threat" / "scoreboard" / "cascade-config.json"
FORMAT_VERSION = 2
ANALYZER = "tf1"
ASK_THRESHOLD = "1pct_fpr"
BLOCK_THRESHOLD = "0_1pct_fpr"
TOP_FEATURES = 5
FASTTEXT_KIND = "fasttext"
FASTTEXT_FORMAT_VERSION = 1
# Packed fastText-type form (Rust ``FastTextModel::from_packed``): magic, little-endian u32 header length,
# JSON header, one little-endian f64 folded value per bucket.
PACKED_KIND = "fasttext_packed"
PACKED_MAGIC = b"ARKFT1\0\0"


def char_wb_ngrams(text: str, min_n: int, max_n: int) -> Iterable[str]:
    """scikit-learn's ``char_wb`` analyzer: every word of ``str.split()``, lowercased and padded
    with one space, cut into n-grams; a word shorter than ``n`` counts once."""
    for word in text.split():
        padded = f" {word.lower()} "
        length = len(padded)
        for n in range(min_n, max_n + 1):
            offset = 0
            yield padded[:n]
            while offset + n < length:
                offset += 1
                yield padded[offset : offset + n]
            if offset == 0:
                break


def model_text(row: dict) -> str:
    """The text the models read: ``model_text`` (the Rust ``TextViews::model_text`` the ``text_facts`` example writes
    where it differs: obfuscation undone, decoded text appended), else ``text``."""
    return row.get("model_text", row["text"])


def row_tokens(row: dict) -> list[str]:
    """The ``tf1`` tokens of a row with its text and facts document."""
    return tf1(model_text(row), row["facts"])


@functools.lru_cache(maxsize=1 << 22)
def bucket_of(feature: str, buckets: int) -> int:
    """The hashed bucket of a feature (cached: n-grams repeat across rows)."""
    return fnv1a_32(feature) % buckets


def fnv1a_32(feature: str) -> int:
    """32-bit FNV-1a of the UTF-8 bytes of ``feature``."""
    value = 0x811C9DC5
    for byte in feature.encode("utf-8"):
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


class Block:
    """One TF-IDF block as stored in ``model.json``: vocabulary (feature -> index) or ``buckets``
    hashed features, and the idf."""

    def __init__(self, vocabulary: dict[str, int], idf: list[float], buckets: int = 0) -> None:
        self.vocabulary = vocabulary
        self.buckets = buckets
        self.idf = np.asarray(idf, dtype=np.float64).astype(np.float32)
        if buckets:
            self.names = [f"#{index}" for index in range(buckets)]
        else:
            self.names = [""] * len(vocabulary)
            for name, index in vocabulary.items():
                self.names[index] = name

    @classmethod
    def load(cls, block: dict) -> "Block":
        vectorizer = block["vectorizer"]
        buckets = vectorizer.get("n_features", 0)
        if buckets and vectorizer.get("hash") != HASH:
            raise ValueError(f"hashed blocks use {HASH}")
        return cls(block.get("vocabulary", {}), block["idf"], buckets)

    def index(self, feature: str) -> int | None:
        if self.buckets:
            return fnv1a_32(feature) % self.buckets
        return self.vocabulary.get(feature)

    @classmethod
    def fit(cls, documents: list[list[str]], min_df: int, buckets: int = 0) -> "Block":
        n = len(documents)
        df: Counter = Counter()
        if buckets:
            for features in documents:
                df.update({fnv1a_32(f) % buckets for f in features})
            idf = [math.log((1 + n) / (1 + df[index])) + 1.0 for index in range(buckets)]
            return cls({}, idf, buckets)
        for features in documents:
            df.update(set(features))
        kept = sorted(feature for feature, count in df.items() if count >= min_df)
        vocabulary = {feature: index for index, feature in enumerate(kept)}
        idf = [math.log((1 + n) / (1 + df[feature])) + 1.0 for feature in kept]
        return cls(vocabulary, idf)

    def vectorizer(self) -> dict:
        """The hashing keys of the block's vectorizer config."""
        return {"n_features": self.buckets, "hash": HASH} if self.buckets else {}

    def tfidf(self, features: Iterable[str]) -> list[tuple[int, np.float32]]:
        """L2-normalized sublinear TF-IDF values by feature index, in scikit-learn's float32
        pipeline: ``1 + ln(tf)`` and the idf product in float32, the row norm in double. ``ln(tf)``
        is taken in double and rounded to float32, as in the Rust inference (numpy's float32
        ``log`` differs from other single-precision ``ln`` in the last bit, e.g. at tf = 7)."""
        indices = (self.index(feature) for feature in features)
        counts = Counter(index for index in indices if index is not None)
        values = []
        for index in sorted(counts):
            tf = np.float32(math.log(counts[index])) + np.float32(1.0)
            values.append((index, np.float32(tf * self.idf[index])))
        squared = 0.0
        for _, value in values:
            squared += float(np.float32(value * value))
        if squared > 0.0:
            norm = math.sqrt(squared)
            values = [(index, np.float32(float(value) / norm)) for index, value in values]
        return values


class Model:
    """A ``format_version: 2`` text model: ``char_wb`` block, ``tf1`` block, LR weights."""

    tokens_of = staticmethod(row_tokens)

    def __init__(self, document: dict) -> None:
        if document["format_version"] != FORMAT_VERSION:
            raise ValueError("unsupported model format_version")
        char_wb, tokens = document["blocks"]
        if tokens["analyzer_func"] != ANALYZER:
            raise ValueError(f"token block must use the {ANALYZER} analyzer")
        self.document = document
        self.ngrams = tuple(char_wb["vectorizer"]["ngram_range"])
        self.char_wb = Block.load(char_wb)
        self.tokens = Block.load(tokens)
        self.weights = [float(w) for w in document["weights"]]
        self.intercept = float(document["intercept"])

    def row(self, text: str, tokens: list[str]) -> list[tuple[int, np.float32]]:
        """Nonzero features over the concatenated space, in index order."""
        offset = len(self.char_wb.names)
        chars = self.char_wb.tfidf(char_wb_ngrams(text, *self.ngrams))
        return chars + [(offset + index, value) for index, value in self.tokens.tfidf(tokens)]

    def feature_name(self, index: int) -> str:
        offset = len(self.char_wb.names)
        if index < offset:
            return f"char:{self.char_wb.names[index]}"
        return f"tok:{self.tokens.names[index - offset]}"

    def score(self, text: str, tokens: list[str]) -> tuple[float, list[dict]]:
        """Decision score (``x @ w`` from zero in index order, then the intercept) and the top
        positive contributions, strongest first, ties by name, rounded to four decimals."""
        dot = 0.0
        contributions = []
        for index, value in self.row(text, tokens):
            contribution = float(value) * self.weights[index]
            dot += contribution
            if contribution > 0.0:
                contributions.append((self.feature_name(index), contribution))
        contributions.sort(key=lambda item: (-item[1], item[0]))
        top = [
            {"feature": name, "weight": round(weight, 4)}
            for name, weight in contributions[:TOP_FEATURES]
        ]
        return dot + self.intercept, top


def fit_logistic(
    rows: list[list[tuple[int, np.float32]]],
    labels: np.ndarray,
    features: int,
    c: float,
    iterations: int,
) -> tuple[np.ndarray, float]:
    """L2-regularized logistic regression with balanced class weights, minimized by Nesterov
    accelerated gradient descent with the fixed step of the loss's Lipschitz bound. Rows are
    sparse ``(index, value)`` lists with norm at most sqrt(2) (two L2-normalized blocks)."""
    row_of = np.concatenate([np.full(len(r), i, dtype=np.int64) for i, r in enumerate(rows)])
    cols = np.array([index for r in rows for index, _ in r], dtype=np.int64)
    vals = np.array([float(value) for r in rows for _, value in r], dtype=np.float64)
    n = len(rows)
    positives = float(labels.sum())
    if positives in (0.0, float(n)):
        raise ValueError("training rows need both labels")
    sample = np.where(labels == 1, n / (2 * positives), n / (2 * (n - positives)))
    alpha = 1.0 / (c * n)
    # Logistic loss curvature <= 1/4, row norm^2 <= 2, balanced weights <= max(sample).
    step = 1.0 / (0.25 * 2.0 * float(sample.max()) + alpha + 0.25 * float(sample.max()))
    weights = np.zeros(features)
    intercept = 0.0
    prev_w, prev_b = weights.copy(), intercept
    for k in range(1, iterations + 1):
        momentum = (k - 1) / (k + 2)
        look_w = weights + momentum * (weights - prev_w)
        look_b = intercept + momentum * (intercept - prev_b)
        margins = np.bincount(row_of, weights=vals * look_w[cols], minlength=n) + look_b
        residual = sample * (1.0 / (1.0 + np.exp(-margins)) - labels) / n
        grad_w = np.bincount(cols, weights=vals * residual[row_of], minlength=features)
        grad_w += alpha * look_w
        prev_w, prev_b = weights, intercept
        weights = look_w - step * grad_w
        intercept = look_b - step * float(residual.sum())
    return weights, intercept


def fpr_cut(negative_scores: list[float], fpr: float) -> float:
    """The lowest cut with at most ``fpr`` of the negative scores strictly above it."""
    ranked = sorted(negative_scores, reverse=True)
    allowed = math.floor(fpr * len(ranked))
    return ranked[min(allowed, len(ranked) - 1)]


def train(
    rows: list[dict],
    name: str,
    *,
    ngram_range: tuple[int, int] = (3, 5),
    min_df: int = 2,
    char_buckets: int = 0,
    token_buckets: int = 0,
    c: float = 1.0,
    iterations: int = 400,
    tokens: Callable[[dict], list[str]] = row_tokens,
) -> dict:
    """A ``format_version: 2`` model document trained on rows with text, facts and label;
    ``tokens`` feeds the token block (``tf1`` by default; the ablation trains n-gram-only stages
    on a subset of it)."""
    texts = [model_text(row) for row in rows]
    token_docs = [tokens(row) for row in rows]
    char_docs = [list(char_wb_ngrams(text, *ngram_range)) for text in texts]
    char_block = Block.fit(char_docs, min_df, char_buckets)
    token_block = Block.fit(token_docs, min_df, token_buckets)
    blocks = [
        {
            "kind": "char_wb",
            "vectorizer": {
                "analyzer": "char_wb",
                "ngram_range": list(ngram_range),
                "lowercase": True,
                "min_df": min_df,
                "sublinear_tf": True,
                **char_block.vectorizer(),
            },
            "feature_dtype": "float32",
            "idf_dtype": "float64",
            **({} if char_block.buckets else {"vocabulary": char_block.vocabulary}),
            "idf": [float(v) for v in char_block.idf],
        },
        {
            "kind": "tokens",
            "analyzer_func": ANALYZER,
            "vectorizer": {"min_df": min_df, "sublinear_tf": True, **token_block.vectorizer()},
            "feature_dtype": "float32",
            "idf_dtype": "float64",
            **({} if token_block.buckets else {"vocabulary": token_block.vocabulary}),
            "idf": [float(v) for v in token_block.idf],
        },
    ]
    features = len(char_block.names) + len(token_block.names)
    document = {
        "format_version": FORMAT_VERSION,
        "name": name,
        "blocks": blocks,
        "weights": [0.0] * features,
        "intercept": 0.0,
        "thresholds": {},
        "default_threshold_policy": ASK_THRESHOLD,
        "decision_rule": "score > threshold",
    }
    shell = Model(document)
    sparse = [shell.row(text, tokens) for text, tokens in zip(texts, token_docs)]
    labels = np.array([int(row["label"]) for row in rows], dtype=np.float64)
    weights, intercept = fit_logistic(sparse, labels, features, c, iterations)
    document["weights"] = [float(w) for w in weights]
    document["intercept"] = float(intercept)
    model = Model(document)
    negatives = [
        model.score(text, tokens)[0]
        for text, tokens, label in zip(texts, token_docs, labels)
        if label == 0
    ]
    document["thresholds"] = {
        ASK_THRESHOLD: fpr_cut(negatives, 0.01),
        BLOCK_THRESHOLD: fpr_cut(negatives, 0.001),
    }
    return document


def fasttext_features(text: str, tokens: Iterable[str], min_n: int, max_n: int) -> Iterable[str]:
    """Features of the fastText-type model in their fixed order: per word of ``str.split()``
    (lowercased) ``w:<word>``, ``b:<previous> <word>`` from the second word on, the char n-grams
    ``c:<gram>`` of ``<word>`` by start offset, then length (``min_n``..``max_n`` characters; a
    padded word shorter than ``min_n`` once whole); then the ``tokens`` (the fact tokens) as
    they are."""
    previous = None
    for word in text.split():
        word = word.lower()
        yield f"w:{word}"
        if previous is not None:
            yield f"b:{previous} {word}"
        previous = word
        padded = f"<{word}>"
        if len(padded) < min_n:
            yield f"c:{padded}"
            continue
        for offset in range(len(padded) - min_n + 1):
            for n in range(min_n, min(max_n, len(padded) - offset) + 1):
                yield f"c:{padded[offset : offset + n]}"
    yield from tokens


def fasttext_tokens(row: dict) -> list[str]:
    """The tokens of a row for the fastText-type model: the ``tf1`` fact tokens in sorted order
    (its word tokens repeat the ``w:`` features)."""
    return sorted(fact_tokens(row["facts"]))


class FastTextModel:
    """A fastText-type text model (``kind: fasttext``): an embedding table of ``buckets`` x ``dim``
    float32 rows indexed by the FNV-1a bucket of each feature, averaged over a text's features, and
    a linear softmax over ``labels`` (negative, positive).

    Inference folds the output layer into one value per bucket, ``Σ_j E[b][j] * (W[1][j] - W[0][j])``
    (double precision, ``j`` in order); the decision score (``logit``) is the mean value of the
    text's features' buckets plus ``bias[1] - bias[0]``, i.e.
    the positive minus the negative softmax logit."""

    tokens_of = staticmethod(fasttext_tokens)

    def __init__(self, document: dict) -> None:
        if document.get("kind") != FASTTEXT_KIND or document["format_version"] != FASTTEXT_FORMAT_VERSION:
            raise ValueError("unsupported fastText model kind or format_version")
        if document["analyzer_func"] != ANALYZER:
            raise ValueError(f"fastText model must use the {ANALYZER} analyzer")
        if document.get("hash") != HASH:
            raise ValueError(f"fastText models use {HASH}")
        self.document = document
        self.buckets = int(document["buckets"])
        self.dim = int(document["dim"])
        self.ngrams = tuple(document["char_ngram_range"])
        embeddings = document["embeddings"]
        output = document["output"]
        if len(embeddings) != self.buckets * self.dim or len(output) != 2 * self.dim:
            raise ValueError("fastText model shape does not match buckets x dim")
        delta = [float(output[self.dim + j]) - float(output[j]) for j in range(self.dim)]
        self.values = []
        for bucket in range(self.buckets):
            value = 0.0
            row = embeddings[bucket * self.dim : (bucket + 1) * self.dim]
            for j in range(self.dim):
                value += float(row[j]) * delta[j]
            self.values.append(value)
        bias = document["bias"]
        self.bias = float(bias[1]) - float(bias[0])

    @classmethod
    def from_packed(cls, data: bytes) -> "FastTextModel":
        """The model of a packed form (``pack_fasttext``): its folded per-bucket values and bias difference."""
        if not data.startswith(PACKED_MAGIC):
            raise ValueError("not a packed fastText model")
        start = len(PACKED_MAGIC) + 4
        (length,) = struct.unpack_from("<I", data, len(PACKED_MAGIC))
        header = json.loads(data[start : start + length])
        if header.get("kind") != PACKED_KIND or header.get("analyzer_func") != ANALYZER or header.get("hash") != HASH:
            raise ValueError("unsupported packed fastText model")
        model = cls.__new__(cls)
        model.document = header
        model.buckets = int(header["buckets"])
        model.ngrams = tuple(header["char_ngram_range"])
        model.values = list(struct.unpack_from(f"<{model.buckets}d", data, start + length))
        model.bias = float(header["bias"])
        return model

    def buckets_of(self, text: str, tokens: list[str]) -> list[int]:
        return [bucket_of(feature, self.buckets) for feature in fasttext_features(text, tokens, *self.ngrams)]

    def logit(self, text: str, tokens: list[str]) -> float:
        """Decision score: the bucket values summed in feature order from zero, divided by the
        feature count, plus the bias difference (the bias difference alone without a feature)."""
        buckets = self.buckets_of(text, tokens)
        if not buckets:
            return self.bias
        dot = 0.0
        for bucket in buckets:
            dot += self.values[bucket]
        return dot / float(len(buckets)) + self.bias

    def score(self, text: str, tokens: list[str]) -> tuple[float, list[dict]]:
        """``logit`` and the top positive bucket contributions (``#<bucket>``, count x value over
        the feature count), strongest first, ties by name, rounded to four decimals."""
        buckets = self.buckets_of(text, tokens)
        counts = Counter(buckets)
        contributions = []
        for bucket in sorted(counts):
            contribution = float(counts[bucket]) * self.values[bucket] / float(len(buckets))
            if contribution > 0.0:
                contributions.append((f"#{bucket}", contribution))
        contributions.sort(key=lambda item: (-item[1], item[0]))
        top = [
            {"feature": name, "weight": round(weight, 4)}
            for name, weight in contributions[:TOP_FEATURES]
        ]
        return self.logit(text, tokens), top


def load_model(document: dict) -> "Model | FastTextModel":
    """The model of a ``model.json`` document of either form."""
    return FastTextModel(document) if document.get("kind") == FASTTEXT_KIND else Model(document)


def pack_fasttext(document: dict) -> bytes:
    """The packed form of a fastText-type ``model.json`` document: the folded per-bucket values and the
    bias difference as ``FastTextModel`` computes them, so the packed model scores bit for bit the same. A
    calibrated model also carries its per-language cuts (``calibration.language_thresholds``)."""
    model = FastTextModel(document)
    header = {
        "kind": PACKED_KIND,
        "format_version": 1,
        "name": document["name"],
        "analyzer_func": document["analyzer_func"],
        "hash": document["hash"],
        "buckets": model.buckets,
        "char_ngram_range": list(model.ngrams),
        "bias": model.bias,
        "thresholds": document["thresholds"],
        "decision_rule": document["decision_rule"],
    }
    languages = document.get("calibration", {}).get("language_thresholds")
    if languages:
        header["language_thresholds"] = languages
    encoded = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return PACKED_MAGIC + struct.pack("<I", len(encoded)) + encoded + struct.pack(f"<{model.buckets}d", *model.values)


def with_cascade_cuts(packed: bytes, l1_model: dict) -> bytes:
    """A packed model whose own cuts are those Core runs with one module's ``l1_model`` entry of a cascade
    config: per language its cut there, else the entry's module-wide cut, else the model's cut, as
    ``detect_threshold`` / ``clear_threshold`` into ``0_1pct_fpr`` / ``1pct_fpr``. The weights stay byte for
    byte."""
    start = len(PACKED_MAGIC) + 4
    (length,) = struct.unpack_from("<I", packed, len(PACKED_MAGIC))
    header = json.loads(packed[start : start + length])
    names = {"detect_threshold": BLOCK_THRESHOLD, "clear_threshold": ASK_THRESHOLD}

    def cuts(own: dict, *entries: dict) -> dict:
        own = dict(own)
        for entry in entries:
            own.update({names[key]: value for key, value in entry.items() if key in names})
        return own

    configured = l1_model.get("languages", {})
    languages = header.get("language_thresholds", {})
    header["language_thresholds"] = {
        language: cuts(languages.get(language, header["thresholds"]), l1_model, configured.get(language, {}))
        for language in sorted({*languages, *configured})
    }
    header["thresholds"] = cuts(header["thresholds"], l1_model)
    if not header["language_thresholds"]:
        del header["language_thresholds"]
    encoded = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return PACKED_MAGIC + struct.pack("<I", len(encoded)) + encoded + packed[start + length :]


def jointly_cut(config: dict) -> set[str]:
    """The built-in models a cascade config cuts together with an L3 model (its ``operating_point``):
    Core applies those cuts only when the L3 model runs, so the model files keep their own."""
    return {key.split("/")[0] for key in config.get("operating_point", {}).get("classes", {})}


def language_safe_thresholds(document: dict) -> dict:
    """The cuts of a calibrated model that hold the FPR budget in every language with one cut: the
    highest detect cut (``0_1pct_fpr``) and the lowest clear cut (``1pct_fpr``) among the pooled cut and
    the per-language cuts of ``calibration.language_thresholds``."""
    cuts = [document["thresholds"], *document.get("calibration", {}).get("language_thresholds", {}).values()]
    return {
        BLOCK_THRESHOLD: max(cut[BLOCK_THRESHOLD] for cut in cuts),
        ASK_THRESHOLD: min(cut[ASK_THRESHOLD] for cut in cuts),
    }


def fit_fasttext(
    docs: list[np.ndarray],
    labels: np.ndarray,
    buckets: int,
    dim: int,
    *,
    lr: float,
    epochs: int,
    batch: int,
    weight_decay: float,
    seed: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Embeddings, output matrix (2 x dim) and bias of the averaged-embedding softmax, fitted by
    mini-batch Adam on the class-balanced cross-entropy (deterministic for a seed: the batches
    of an epoch follow a seeded permutation). ``docs`` are the bucket arrays of the rows;
    embeddings start uniform in ``±1/dim`` as in fastText, the output layer at zero."""
    n = len(docs)
    positives = float(labels.sum())
    if positives in (0.0, float(n)):
        raise ValueError("training rows need both labels")
    sample = np.where(labels == 1, n / (2 * positives), n / (2 * (n - positives)))
    rng = np.random.default_rng(seed)
    params = [
        rng.uniform(-1.0 / dim, 1.0 / dim, size=(buckets, dim)),
        np.zeros((2, dim)),
        np.zeros(2),
    ]
    moments = [(np.zeros_like(p), np.zeros_like(p)) for p in params]
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    step = 0
    for _ in range(epochs):
        order = rng.permutation(n)
        for begin in range(0, n, batch):
            chosen = order[begin : begin + batch]
            m = len(chosen)
            row_of = np.concatenate([np.full(len(docs[i]), r, dtype=np.int64) for r, i in enumerate(chosen)])
            cols = np.concatenate([docs[i] for i in chosen]).astype(np.int64)
            share = 1.0 / np.array([len(docs[i]) for i in chosen], dtype=np.float64)[row_of]
            embeddings, output, bias = params
            weighted = embeddings[cols] * share[:, None]
            hidden = np.stack(
                [np.bincount(row_of, weights=weighted[:, j], minlength=m) for j in range(dim)], axis=1
            )
            logits = hidden @ output.T + bias
            logits -= logits.max(axis=1, keepdims=True)
            probs = np.exp(logits)
            probs /= probs.sum(axis=1, keepdims=True)
            target = labels[chosen]
            residual = (probs - np.stack([1.0 - target, target], axis=1)) * (sample[chosen] / m)[:, None]
            per_feature = (residual @ output)[row_of] * share[:, None]
            grad_embeddings = np.stack(
                [np.bincount(cols, weights=per_feature[:, j], minlength=buckets) for j in range(dim)], axis=1
            )
            grads = [
                grad_embeddings + weight_decay * embeddings,
                residual.T @ hidden + weight_decay * output,
                residual.sum(axis=0),
            ]
            step += 1
            for param, grad, (first, second) in zip(params, grads, moments):
                first *= beta1
                first += (1 - beta1) * grad
                second *= beta2
                second += (1 - beta2) * grad * grad
                param -= lr * (first / (1 - beta1**step)) / (np.sqrt(second / (1 - beta2**step)) + eps)
    return params[0], params[1], params[2]


def train_fasttext(
    rows: list[dict],
    name: str,
    *,
    buckets: int = 1 << 15,
    dim: int = 16,
    ngram_range: tuple[int, int] = (3, 5),
    lr: float = 0.01,
    epochs: int = 5,
    batch: int = 256,
    weight_decay: float = 1e-6,
    seed: int = 0,
    tokens: Callable[[dict], list[str]] = fasttext_tokens,
) -> dict:
    """A fastText-type model document trained on rows with text, facts and label, with the
    ``1pct_fpr`` / ``0_1pct_fpr`` cuts on the negative rows' scores. Embeddings and output
    weights are stored as float32 values."""
    token_docs = [tokens(row) for row in rows]
    docs = [
        np.array([bucket_of(f, buckets) for f in fasttext_features(model_text(row), toks, *ngram_range)], dtype=np.int32)
        for row, toks in zip(rows, token_docs)
    ]
    keep = [i for i, doc in enumerate(docs) if len(doc)]
    labels = np.array([int(rows[i]["label"]) for i in keep], dtype=np.float64)
    embeddings, output, bias = fit_fasttext(
        [docs[i] for i in keep], labels, buckets, dim,
        lr=lr, epochs=epochs, batch=batch, weight_decay=weight_decay, seed=seed,
    )
    document = {
        "kind": FASTTEXT_KIND,
        "format_version": FASTTEXT_FORMAT_VERSION,
        "name": name,
        "analyzer_func": ANALYZER,
        "hash": HASH,
        "buckets": buckets,
        "dim": dim,
        "char_ngram_range": list(ngram_range),
        "labels": ["negative", "positive"],
        "embeddings": [float(v) for v in embeddings.astype(np.float32).ravel()],
        "output": [float(v) for v in output.astype(np.float32).ravel()],
        "bias": [float(v) for v in bias.astype(np.float32)],
        "thresholds": {},
        "default_threshold_policy": ASK_THRESHOLD,
        "decision_rule": "score > threshold",
    }
    model = FastTextModel(document)
    negatives = [
        model.logit(model_text(row), toks)
        for row, toks in zip(rows, token_docs)
        if int(row["label"]) == 0
    ]
    document["thresholds"] = {
        ASK_THRESHOLD: fpr_cut(negatives, 0.01),
        BLOCK_THRESHOLD: fpr_cut(negatives, 0.001),
    }
    return document


def outcome(thresholds: dict, score: float) -> str:
    """The answer of a decision score at a model's cuts, as Rust's ``L1Thresholds::outcome`` under the
    ``decision_rule`` ``score > threshold``: ``detected`` above the ``0_1pct_fpr`` cut, ``clear`` at or
    below the ``1pct_fpr`` cut, ``escalate`` in between."""
    if score > thresholds[BLOCK_THRESHOLD]:
        return "detected"
    return "clear" if score <= thresholds[ASK_THRESHOLD] else "escalate"


def dump_model(document: dict) -> str:
    return json.dumps(document, sort_keys=True, ensure_ascii=False) + "\n"


def synthetic_rows() -> list[dict]:
    """The text-facts parity rows with a label: positive when the row has a finding."""
    return [
        {**row, "label": int(bool(row["facts"]["findings"]))}
        for row in read_rows(FACTS_PARITY_PATH)
    ]


def retrain_synthetic_models() -> None:
    """Retrain the synthetic models of the parity goldens on the parity rows."""
    for name, (path, options) in SYNTHETIC_MODELS.items():
        if "fasttext" in options:
            document = train_fasttext(synthetic_rows(), name, lr=0.05, epochs=200, **options["fasttext"])
        else:
            document = train(synthetic_rows(), name, min_df=1, iterations=200, **options)
        path.write_text(dump_model(document), encoding="utf-8")


def parity_scores() -> str:
    """Expected scores of the parity goldens under every synthetic model, as file content."""
    models = {
        name: load_model(json.loads(path.read_text(encoding="utf-8")))
        for name, (path, _) in SYNTHETIC_MODELS.items()
    }
    expected = []
    for row in synthetic_rows():
        scores = {}
        for name, model in models.items():
            score, top = model.score(model_text(row), model.tokens_of(row))
            scores[name] = {"score": score, "top": top, "outcome": outcome(model.document["thresholds"], score)}
        expected.append({"id": row["id"], "text": row["text"], "facts": row["facts"], "models": scores})
    return render(expected)


def builtin_parity_scores(models: dict[str, bytes]) -> str:
    """Expected scores of the parity rows under the built-in models (class -> packed ``.ftpack``), as file
    content: the Python reference of what Core's built-in models must score in Rust, bit for bit."""
    loaded = {cls: FastTextModel.from_packed(data) for cls, data in sorted(models.items())}
    expected = []
    for row in synthetic_rows():
        scores = {cls: model.score(model_text(row), model.tokens_of(row))[0] for cls, model in loaded.items()}
        expected.append({"id": row["id"], "text": row["text"], "facts": row["facts"], "scores": scores})
    return render(expected)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    fit = sub.add_parser("train", help="train a category model on rows with text, facts, label")
    fit.add_argument("--rows", type=Path, required=True)
    fit.add_argument("--category", required=True)
    fit.add_argument("--out", type=Path, required=True)
    fit.add_argument("--min-df", type=int, default=2)
    fit.add_argument("--char-buckets", type=int, default=0, help="hash char n-grams (0: vocabulary)")
    fit.add_argument("--token-buckets", type=int, default=0, help="hash tf1 tokens (0: vocabulary)")
    fit.add_argument("--c", type=float, default=1.0)
    fit.add_argument("--iterations", type=int, default=400)
    fit.add_argument("--fasttext", action="store_true", help="train the fastText-type candidate")
    fit.add_argument("--buckets", type=int, default=1 << 15, help="fastText-type: embedding buckets")
    fit.add_argument("--dim", type=int, default=16, help="fastText-type: embedding dimension")
    fit.add_argument("--epochs", type=int, default=5, help="fastText-type: passes over the rows")
    score = sub.add_parser("score", help="reference scores of rows with text and facts")
    score.add_argument("--model", type=Path, required=True)
    score.add_argument("--rows", type=Path, required=True)
    pack = sub.add_parser("pack", help="pack a fastText-type model.json into the built-in model form")
    pack.add_argument("--model", type=Path, required=True)
    pack.add_argument("--out", type=Path, required=True)
    pack.add_argument("--name", help="model name to record (default: the model.json's)")
    pack.add_argument("--language-safe-cuts", action="store_true",
                      help="one cut per model that holds the FPR budget in every calibrated language")
    cascade = sub.add_parser("cascade-cuts", help="write a cascade config's calibrated L1 cuts into the built-in models")
    cascade.add_argument("--config", type=Path, default=CASCADE_CONFIG)
    cascade.add_argument("--models", type=Path, default=BUILTIN_MODELS)
    builtin = sub.add_parser("builtin-parity", help="rewrite the parity goldens of the built-in models")
    builtin.add_argument("--models", type=Path, default=BUILTIN_MODELS,
                         help="directory of the packed <class>.ftpack models (default: Core's built-in models)")
    parity = sub.add_parser("parity", help="rewrite the synthetic model and its parity goldens")
    parity.add_argument("--check", action="store_true", help="only check, exit 1 when stale")
    parity.add_argument("--retrain", action="store_true", help="retrain the synthetic model")
    args = parser.parse_args(argv)

    if args.command == "train" and args.fasttext:
        document = train_fasttext(
            read_rows(args.rows),
            f"text-{args.category}-fasttext",
            buckets=args.buckets,
            dim=args.dim,
            epochs=args.epochs,
        )
        args.out.write_text(dump_model(document), encoding="utf-8")
        return 0
    if args.command == "train":
        hashed = "-hashed" if args.char_buckets or args.token_buckets else ""
        document = train(
            read_rows(args.rows),
            f"text-{args.category}-tf1{hashed}",
            min_df=args.min_df,
            char_buckets=args.char_buckets,
            token_buckets=args.token_buckets,
            c=args.c,
            iterations=args.iterations,
        )
        args.out.write_text(dump_model(document), encoding="utf-8")
        return 0
    if args.command == "score":
        model = load_model(json.loads(args.model.read_text(encoding="utf-8")))
        for row in read_rows(args.rows):
            value, top = model.score(model_text(row), model.tokens_of(row))
            print(json.dumps({"id": row.get("id"), "score": value, "top": top}, ensure_ascii=False))
        return 0
    if args.command == "pack":
        document = json.loads(args.model.read_text(encoding="utf-8"))
        document = {**document, "name": args.name or document["name"]}
        if args.language_safe_cuts:
            document["thresholds"] = language_safe_thresholds(document)
        args.out.write_bytes(pack_fasttext(document))
        return 0
    if args.command == "cascade-cuts":
        config = json.loads(args.config.read_text(encoding="utf-8"))
        skip = jointly_cut(config)
        for module in config["scanner"]["cascade"]["modules"].values():
            name = module["l1_model"]["builtin"]
            if name not in skip:
                path = args.models / f"{name}.ftpack"
                path.write_bytes(with_cascade_cuts(path.read_bytes(), module["l1_model"]))
        return 0
    if args.command == "builtin-parity":
        models = {path.stem: path.read_bytes() for path in sorted(args.models.glob("*.ftpack"))}
        BUILTIN_PARITY_PATH.write_text(builtin_parity_scores(models), encoding="utf-8")
        return 0
    if args.retrain:
        retrain_synthetic_models()
    expected = parity_scores()
    if args.check:
        if not MODEL_PARITY_PATH.exists() or MODEL_PARITY_PATH.read_text("utf-8") != expected:
            print(f"{MODEL_PARITY_PATH} is stale: run category_model.py parity", file=sys.stderr)
            return 1
        return 0
    MODEL_PARITY_PATH.write_text(expected, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
