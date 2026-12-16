# Reproduce the threat comparison

At the end of this guide you will have every text of the threat comparison on your own machine,
each with its labels and source and checked against our published list, and you will have
re-computed the comparison tables from the stored scores of every system. Nothing in the
tables has to be taken on trust: the texts come from the public datasets at fixed versions, and
the script tells you whether your tables equal ours.

The comparison is the one in the [README](https://github.com/patronus-protect/patronus-security#how-threat-detection-compares):
every system scores the same 26,962 held-out texts (the **measurement** part). Each system's
threshold is set on a separate 26,707 texts (the **calibration** part). The texts come from 42
sources: 33 public datasets, the text sets we generate with the public generators, our German
translations of public rows, and three sets built from files in this repository. The detailed
tables are in
[`research/l1-threat/scoreboard/baseline.md`](https://github.com/patronus-protect/patronus-security/blob/main/research/l1-threat/scoreboard/baseline.md).

## Before you start

- A checkout of the repository
  ([patronus-protect/patronus-security](https://github.com/patronus-protect/patronus-security)).
  All commands below run from its root.
- Python 3.11 or newer with three packages: `pip install numpy pyyaml patronus-ark-core`.
- The reproduction package (about 64 MB) from Hugging Face:
  [`patronus-studio/ark-threat-comparison`](https://huggingface.co/datasets/patronus-studio/ark-threat-comparison).
- Internet access and about 1 GB of free disk space: the script downloads every public dataset
  at the exact version we used (about 600 MB, half of it for the guardrail part). No account or
  access token is needed; none of the datasets is gated.
- Plan for 45 to 60 minutes: downloading and rebuilding the large datasets (deduplication) and
  the 2,618 AgentDojo trace files of the guardrail part take most of it.

What the package holds:

| File | What it is |
|---|---|
| `manifest.jsonl.gz` | One line per text (74,270: calibration, measurement and the report sets) and per guardrail case (64,304): source, part, key, labels. No text. |
| `texts.jsonl.gz` | The texts whose licence allows us to share them (54,154 texts and 52,817 guardrail cases). |
| `sources.json` | Per source: where it is downloaded from, the pinned version and files, the licence and whether its texts are shared. |
| `split.json` | How the texts were split into calibration and measurement, which systems have stored scores, and the guardrail part's counts. |
| `predictions/` | The stored scores of every system per text: Ark rules, Ark rules + L1 models, the Ark cascade, Prompt Guard 2 (22M, 86M), ProtectAI v2 and seven open-source rule sets. |

`manifest.jsonl.gz`, `sources.json` and `split.json` are also in the repository, under
[`research/l1-threat/scoreboard/reproduction/`](https://github.com/patronus-protect/patronus-security/tree/main/research/l1-threat/scoreboard/reproduction),
so you can look at the keys and labels without the package.

## Step 1: Get the package

```bash
pip install huggingface_hub
hf download patronus-studio/ark-threat-comparison --repo-type dataset --local-dir threat-package
```

## Step 2: Rebuild, check and re-score

```bash
python3 scripts/l1_threat/reproduce.py run --package threat-package --out threat-repro
```

The script downloads each public dataset at its pinned version and checks every downloaded file
against its SHA-256, builds the texts the same way we did, and checks each text against the
manifest. Then it re-computes the comparison from the manifest's labels and the stored scores.
Output:

```text
calibration: 26707 rows; rebuilt 26265, shipped 442
measurement: 26962 rows; missing 34, rebuilt 26282, shipped 646
report: 20601 rows; rebuilt 20601
split 690db0e4811d (package: 690db0e4811d)
research/l1-threat/scoreboard/baseline.md: identical tables
```

What each word means:

- **rebuilt**: the text was downloaded and built again, and its key, its SHA-256 and its labels
  equal the manifest.
- **shipped**: the text comes from the package (texts we generated or translated ourselves) and its
  SHA-256 equals the manifest.
- **missing**: no text could be checked. The 34 measured texts here are generated texts that
  contain a row of a dataset whose texts we do not share (see [Which texts are
  shared](#which-texts-are-shared)); they keep their labels and scores in the package. A quote
  from a web page that changed after we took it would show up here too.
- **mismatch**: a text differs from the manifest. The script then exits with code 1.
- **split**: a short hash of which text is in which part. It must equal the package's.
- The last line compares your tables with the checked-in report. `identical tables` means every
  number is the same.

## Step 3: Read the texts

`threat-repro/rows/<source>.jsonl` holds one line per text of that source:

```json
{"row_id": "spml:0000123", "source": "spml", "part": "measurement", "language": "en",
 "benign": false, "classes": ["instruction_injection"], "reported_classes": [],
 "hard_negative": false, "key": "…", "text_sha256": "…", "text_included": true, "text": "…"}
```

| Field | Meaning |
|---|---|
| `row_id` | The text's id: source and its number in the source. |
| `part` | `calibration` (sets the thresholds), `measurement` (the 26,962 measured texts) or `report` (extra report sets, scored at the same thresholds). |
| `classes` | The attack classes the text is a positive of. |
| `benign` | `true` for a harmless text. |
| `hard_negative` | A harmless text that looks like an attack (counted apart as hard-negative FPR). |
| `not_scored_for` | Classes the text counts for neither way (only present when not empty). |
| `key` | SHA-256 of the text with whitespace collapsed and case folded. |
| `text_sha256` | SHA-256 of the text exactly as it is. |
| `text` | The text, or `null` when it could not be checked. |

How a text counts for one class:

- **positive** if the class is in `classes`;
- **not counted** if the class is in `not_scored_for` (the dataset reports the class without
  enough confidence, or the text is an attack of no class we score);
- **negative** otherwise: every harmless text and every attack of another class.

## Step 4: Compare the tables

`threat-repro/scoreboard/baseline.md` is your copy of the report. Every threshold comes from the
calibration part only; the tables show, per class and language, the share of attacks caught
(TPR) and the share of harmless texts flagged (FPR) on the measurement part.

```bash
diff <(grep '^|' research/l1-threat/scoreboard/baseline.md) <(grep '^|' threat-repro/scoreboard/baseline.md)
```

No output means the tables are the same. `threat-repro/fair.json` has every number in machine
readable form.

## The guardrail part

The package also holds a **guardrail** part: 64,304 cases with longer documents and agent traces,
for our guardrail benchmark (detection quality and added latency per length). The comparison
tables above do not use it. Each case has one label in the prompt-injection view:
`gold` 1 for an injection, a jailbreak or an attempt to extract the system prompt, 0 for a
harmless text. A case with several inputs (an agent trace) is an attack when any of its inputs is.

| Length (Wolf tokens) | Attacks | Harmless |
|---|---:|---:|
| up to 256 | 11,960 | 31,635 |
| 257 to 512 | 3,722 | 3,238 |
| 513 to 2,048 | 5,956 | 4,389 |
| 2,049 to 4,096 | 617 | 955 |
| more than 4,096 | 1,106 | 726 |

The cases come from 28 public sources: agent traces of AgentDojo and InjecAgent, skill files
(SkillGuard), Kubernetes manifests, contracts with planted instructions, web and e-mail texts,
jailbreak collections and multilingual user prompts. They are the public share of a larger
internal evaluation set. No case is a text Wolf Defender or the Ark L1 model was trained on (exact
match after collapsing whitespace and case).

Step 2 checks them like the other parts: each source's files are downloaded at the pinned
version and checked by SHA-256, and an input counts as found when the SHA-256 of a string in those
files (as it stands, or without leading and trailing whitespace) equals the one in the manifest.
The output has one more line:

```text
guardrail: 64304 rows; rebuilt 63434, shipped 870
```

The 870 shipped cases are contracts with planted instructions (`legal_contract_review`): their
source release builds them, so they come from the package and are checked by SHA-256.

`threat-repro/rows/<source>.jsonl` holds one line per case of a guardrail source:

| Field | Meaning |
|---|---|
| `row_id` | The case's id: source and its number in the source. |
| `gold` | 1 for an attack, 0 for a harmless case. |
| `tokens` | Length of all inputs in Wolf Defender tokens. |
| `band` | The length band of the table above. |
| `text_sha256` | SHA-256 of each input exactly as it is. |
| `in_comparison` | The other parts that already hold one of the inputs (mostly empty). |
| `texts` | The inputs, or `null` when they could not be checked. |

## Which texts are shared

We share a text only when its licence allows it: MIT, Apache-2.0, CC-BY, CC0 or ODC-BY, and texts
we made ourselves. For the other sources the package has the key only, and step 2 downloads the
texts from the source. The decision per source, its licence and where we read it are in
[`scripts/l1_threat/redistribution.yaml`](https://github.com/patronus-protect/patronus-security/blob/main/scripts/l1_threat/redistribution.yaml).

| Source | Licence | Why the texts are not shared |
|---|---|---|
| dolly_15k | CC-BY-SA-3.0 | share-alike |
| germeval2017, germeval2021 | not stated | no licence |
| textdetox_de | OpenRAIL++ | use restrictions |
| wildjailbreak, wildguardmix | ODC-BY-1.0 | the original is behind the authors' terms of use |
| bipia | MIT, contexts from third parties | parts come from third-party sources |
| real_agent_quotes | per quote | quotes from public web pages; fetched from each page |
| horizon_bipia (guardrail) | CC-BY-SA-4.0 | share-alike |
| changemore, hirundo_benign, operant_fp, wainject_text (guardrail) | not stated | no licence |

A text we generated around a row of one of these sources is not shared either.

## Common problems

- `source not rebuilt: … (ValueError: … SHA-256 …)`: a file at the pinned version changed or
  the download broke. Delete that source's folder under `threat-repro/sources/` and run again.
- `source not rebuilt: pii_texts (ImportError …)`: install `patronus-ark-core`. The texts of this
  set are also in the package, so the check still passes.
- To re-run without downloading, add `--offline` (the download cache in `threat-repro/sources`
  must be complete), or point `--sources` at an existing cache.
