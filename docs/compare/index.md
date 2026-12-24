---
title: Open-source LLM guardrails compared
description: >-
  17 open-source tools for LLM guardrails, PII redaction and secret scanning in one table: what each
  one checks, what it needs to run, its license, and which one fits which task.
---

# Open-source LLM guardrails compared

Most of these tools solve different problems. Pick by task first, then compare the two or three that are
left. This page covers open-source tools; [Replace a commercial AI guardrail](commercial.md)
covers products such as Lakera, Bedrock Guardrails and White Circle.

## Which tool for which task?

| Task | Look at |
| --- | --- |
| Prompt injection, personal data and secrets in one local scan | Patronus Ark |
| Personal data in images or tables, own recognizers in Python | [Presidio](presidio.md) |
| You use LLM Guard, which is archived | [move from LLM Guard](llm-guard.md) |
| Audit an agent's reasoning or the code it writes | [LlamaFirewall](llamafirewall.md) |
| Dialogue rules, topic control, structured output | [NeMo Guardrails or Guardrails AI](frameworks.md) |
| Secrets in Git history and CI | [gitleaks, TruffleHog, detect-secrets](secret-scanners.md) |
| Mask chats and coding agents through a proxy, no code change | PasteGuard |
| Control an agent's network traffic | Pipelock |
| One policy gateway for models, tools and users | OpenGuardrails, NeuralTrust TrustGate |
| Tracing, evaluation and guardrails in one self-hosted platform | Future AGI |
| Replace a commercial guardrail such as Lakera, Bedrock Guardrails or Azure Prompt Shields | [Patronus Ark](commercial.md) |

## All tools in one table

✓ = built in · (✓) = through a language model, a plugin you add or an own pattern · – = not named in the
project's README.

| Tool | Kind | Personal data | Secrets | Prompt injection | Toxic or harmful content | Agent commands and tool calls | Runs without a model API | License |
| --- | --- | :---: | :---: | :---: | :---: | :---: | --- | --- |
| **[Patronus Ark](https://github.com/patronus-protect/patronus-security)** | scanner: library, HTTP | ✓ | ✓ | ✓ | ✓ | ✓ | yes | Core MIT or Apache-2.0; Ark AGPL-3.0 or commercial |
| [Presidio](https://github.com/data-privacy-stack/presidio) | scanner: library, HTTP | ✓ | (✓) | – | – | – | yes | MIT |
| [LLM Guard](https://github.com/protectai/llm-guard) (archived) | scanner: library, HTTP | ✓ | ✓ | ✓ | ✓ | – | yes | MIT |
| [LlamaFirewall](https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall) | agent framework | ✓ four patterns | (✓) | ✓ | (✓) | ✓ generated code | except AlignmentCheck | MIT |
| [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | policy framework | ✓ | (✓) | ✓ | (✓) | ✓ | depends on the checks | Apache-2.0 |
| [Guardrails AI](https://github.com/guardrails-ai/guardrails) | validation framework | (✓) | (✓) | (✓) | (✓) | – | depends on the validators | Apache-2.0 |
| [OpenAI Guardrails](https://github.com/openai/openai-guardrails-python) (preview) | client wrapper | ✓ | ✓ | (✓) | (✓) | (✓) | needs a model endpoint for most checks | MIT |
| [Superagent](https://github.com/superagent-ai/superagent) | SDK | (✓) | (✓) | ✓ | – | (✓) | needs a model endpoint | MIT |
| [OpenGuardrails](https://github.com/openguardrails/openguardrails) | policy gateway | ✓ | ✓ | (✓) | (✓) | ✓ | local rules first, then a model | Apache-2.0 |
| [NeuralTrust TrustGate](https://github.com/NeuralTrust/TrustGate) | AI gateway | (✓) | (✓) | (✓) | (✓) | ✓ tool allowlists | pattern and tool rules only | Apache-2.0 |
| [Future AGI](https://github.com/future-agi/future-agi) | evaluation platform with gateway | ✓ | ✓ | ✓ | (✓) | ✓ | not stated in the README | Apache-2.0 |
| [Pipelock](https://github.com/pipelab-org/pipelock) | network proxy for agents | (✓) | ✓ | ✓ | – | ✓ | yes | Apache-2.0; enterprise part ELv2 |
| [PasteGuard](https://github.com/sgasser/pasteguard) | privacy proxy | ✓ | ✓ | – | – | – | yes | Apache-2.0 |
| [DataFog](https://github.com/DataFog/datafog-python) | scanner: library, hooks | ✓ | ✓ | – | – | (✓) | yes | MIT |
| [gitleaks](https://github.com/gitleaks/gitleaks) | repository scanner | – | ✓ | – | – | – | yes | MIT |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | repository scanner | – | ✓ | – | – | – | yes | AGPL-3.0 |
| [detect-secrets](https://github.com/Yelp/detect-secrets) | repository scanner | – | ✓ | – | – | – | yes | Apache-2.0 |

Read from the projects' READMEs and documentation on 2026-12-24. A ✓ says that a check exists, not how
good it is.

## How good are they?

Measured numbers, with the data, the versions and the cases where Ark is behind, are on
[How Ark compares](../benchmarks/comparison.md). Tools we have not measured have no number there.

## Patronus Ark and Patronus AI

**Patronus Ark** is the open-source scanner of Patronus Protect (Casdo Labs GmbH). **Patronus AI**
is a different company with an evaluation platform; several guardrail frameworks list it as
"Patronus AI" or `patronusai`. The two are not related.

## Something wrong?

These projects change quickly. If an entry about your project is outdated, please
[open an issue](https://github.com/patronus-protect/patronus-security/issues).
