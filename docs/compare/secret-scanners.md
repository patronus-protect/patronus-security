---
title: gitleaks, TruffleHog and detect-secrets compared for prompts and logs
description: >-
  Secret detection in prompts, tool outputs and logs: Patronus Ark compared with gitleaks, TruffleHog and
  detect-secrets on precision, recall, speed and use case.
---

# Secret detection for prompts: Ark compared with gitleaks, TruffleHog and detect-secrets

gitleaks, TruffleHog and detect-secrets find secrets in **repositories**. Patronus Ark finds secrets in
**text that is on its way to a language model**: prompts, tool outputs, logs and files an agent reads.
It runs inside your program and masks what it finds. For Git history, keep a repository scanner.

## When a repository scanner fits better

- **Git history, pull requests, CI and pre-commit hooks.** All three are built for it. Ark does not
  read Git history.
- **"Does this key still work?"** TruffleHog asks the provider whether a key is active, for more than
  700 types; detect-secrets does it for some. Ark never contacts a provider.
- **Rare providers.** gitleaks knows more provider formats: Ark covers 91 of its 222 rules.
  TruffleHog names over 800 secret types.
- **Cloud storage, Docker images, wikis.** TruffleHog scans them directly.
- **An existing backlog of findings.** gitleaks and detect-secrets have baselines for that.

## Features

| | Patronus Ark | gitleaks | TruffleHog | detect-secrets |
| --- | --- | --- | --- | --- |
| Built for | text at runtime | Git, files, stdin | Git, cloud, files | code bases |
| Use it from | Python, Rust, Node, HTTP | command line | command line | command line, Python |
| Masks the finding in the text | yes | – | – | – |
| Checks if a key is active | – | – | yes | yes, for some types |
| Git history | – | yes | yes | – ¹ |
| Personal data and prompt injection | yes | – | – | – |
| License | Ark Core: MIT or Apache-2.0; HTTP service: AGPL-3.0 or commercial | MIT | AGPL-3.0 | Apache-2.0 |

"–" means the tool is not built for it. ¹ detect-secrets compares against a baseline instead of reading
the history.

## Quality and speed

| Tool | Precision | Recall | F1 | False alarms on look-alikes |
| --- | ---: | ---: | ---: | ---: |
| **Ark** | **91.3** | **85.5** | **88.3** | **144** |
| gitleaks 8.30.1 | 49.1 | 53.4 | 51.1 | 974 |
| TruffleHog 3.97.9, without verification | 63.2 | 36.4 | 46.2 | 326 |
| detect-secrets 1.5.0 | 33.9 | 51.6 | 40.9 | 1,731 |

**Read this with care:** the test files (.env, YAML, JSON, code, logs and German and English prose) and
the secrets in them come from our own generator, and they contain many passwords and connection strings
in running text, which repository scanners are not made for. On such generic credentials, in the part we
developed against, Ark reaches F1 100.0 and gitleaks 23.7. TruffleHog ran without its verification, which would remove false alarms.

On a 10 MiB repository Ark scanned 10.37 MiB/s and gitleaks 5.11 MiB/s. All rows and footnotes:
[How Ark compares](../benchmarks/comparison.md#pii-and-secrets).

## Mask secrets in a tool output

Install Ark Core with `pip install patronus-ark-core`; it needs no model for this.

```python
from patronus_ark_core import Scanner, redact

scanner = Scanner({"categories": ["dlp"]})

tool_output = "deploy log: login ok, password = 'Kx7#pLm2-vQ9z', retrying in 5 s"
report = scanner.scan(tool_output)
for span in report["native"][0]["evidence_spans"]:
    print(span["label"], span["start_char"], span["end_char"])
print(redact(tool_output, report))
```

Output:

```text
CREDENTIAL 34 47
deploy log: login ok, password = '[CREDENTIAL]', retrying in 5 s
```

Next to it, keep your repository scanner in CI, for example `gitleaks git`. The step-by-step guide for
Ark is [Find secrets and confidential data](../how-to/find-secrets-and-confidential-data.md).

## How this was measured

2026-11-10, exact spans, each tool in its default configuration except where noted. Ark includes its
opt-in business-identifier rules here, which cause all 144 false alarms. Results per secret type:
[secrets results](https://github.com/patronus-protect/patronus-security/blob/main/research/dlp/scoreboard/final.md).
Code on this page: run on 2026-12-24 with `patronus-ark-core` 0.2.0, Python 3.12.

## Questions

**Does Ark replace gitleaks in CI?** No. Use Ark where text reaches a model, and gitleaks or TruffleHog
where code reaches a repository.

**Can I pipe a prompt through gitleaks instead?** Yes, `gitleaks stdin` reads any text. It starts a
process per call and reports findings; masking the text is up to you.

**Does Ark send a found secret anywhere?** No. The scan runs in your process, without network.
