---
title: Open-source alternative to Lakera, Bedrock Guardrails and Azure Prompt Shields
description: >-
  Replace the check behind a commercial AI guardrail with Patronus Ark: open source, in your own network,
  no contract needed. With 18 vendors: guardrail API or platform, what they check, where they run.
---

# Replace a commercial AI guardrail with Patronus Ark

Most commercial guardrails work the same way: your application sends a text to an API and gets a verdict
back. **Patronus Ark can replace this check with open source.** It looks for prompt injection, personal data,
secrets, harmful content and risky agent actions, as a library in your program or as an HTTP API in your
network. You need no contract, no account and no API key from us.

Not every vendor below is only an API. Many sell a whole security platform, and the guardrail is one part of
it. Ark replaces that part, not the platform.

## What Ark replaces

| What the guardrail does | With Ark |
| --- | --- |
| Detect prompt injection | rules, a small model, and [Wolf Defender](../concepts/models-and-ntdb.md) for what they leave open |
| Detect jailbreaks and attempts to read the system prompt | rules, and small models you can switch on |
| Find and mask personal data | [83 identifier types with checked digits](../how-to/find-personal-data.md), exact positions; names and places with the full Ark package |
| Stop leaked keys and passwords | [139 secret formats](../how-to/find-secrets-and-confidential-data.md) |
| Moderate harmful and toxic content | rules, and Tiger Guard if you switch it on |
| Control what an agent does | `allow`, `ask` or `block` for [tool calls](../how-to/check-tool-calls.md) and [shell commands](../how-to/check-shell-commands.md), with your own policies |
| One API for all applications | [`ark-api`](../how-to/deploy-http-api.md) with your own API keys, in Docker, on one or [many hosts](../how-to/deploy-coordinator.md) |

What is different:

- **The code is open.** You can read and change the rules. [Our measurements](../benchmarks/comparison.md) are
  published with the data they ran on, public sets and texts we generated, including the cases where others
  are ahead.
- **Texts stay in your network.** The models are downloaded once, or you copy them for an
  [offline installation](../how-to/offline-airgapped.md). About half of the vendors below can be self-hosted
  too, so ask them if this is your main reason.
- **You decide when a new version or model goes live.**

**License:** Ark Core, the library, is MIT or Apache-2.0. The full Ark package and `ark-api` are AGPL-3.0: free
to use, also inside a company. If you ship them in a closed product, or offer a changed version over a network
without its source, you need a [commercial license](https://github.com/patronus-protect/patronus-security/blob/main/rust/LICENSE-COMMERCIAL.md).

**Speed:** Ark's rules take milliseconds on a CPU. Wolf Defender is slower: in `ark-api` on 8 vCPU, one request
at a time and mixed text lengths, it takes 113 ms at the median and 1.7 s at the 95th percentile. With the
speed-ups of a commercial license it is 34 ms and 0.3 s ([all numbers](https://github.com/patronus-protect/patronus-security/blob/main/evaluations/guardrail-benchmark/reports/aisix.md)).

## What Ark does not replace

- **The platform around the guardrail:** an inventory of all AI tools in the company, red teaming, control of
  employees' laptops and browsers, a management console.
- **Rules in plain language**, such as "no medical advice". White Circle, Gray Swan Cygnal, F5 and others offer
  this. Ark's own policies cover tool calls and shell commands.
- **Many languages.** Ark's attack rules are built for English and German. Wolf Defender Edge finds 88 % of the
  injections in our English test cases and 64 % in the German ones ([quality report](https://github.com/patronus-protect/patronus-security/blob/main/evaluations/guardrail-benchmark/reports/quality.md)).
- **Strict moderation.** Harmful and toxic content are Ark's weakest classes today
  ([numbers](../benchmarks/comparison.md)).

## How to switch

1. Start [`ark-api`](../how-to/deploy-http-api.md) next to your application, or install the library.
2. Let Ark check the same traffic as your current guardrail for a while, and only log its results.
3. Compare the two: missed attacks, false alarms and response time, in your languages and with long documents
   and tool results, not only chat messages.
4. Set the [categories and levels](../how-to/choose-categories-and-levels.md), then block with Ark and turn the
   old call off.

## Cloud providers

All three are guardrail APIs that belong to a cloud platform.

| | Azure: Prompt Shields and Foundry guardrails | Amazon Bedrock Guardrails | Google Cloud Model Armor |
| --- | --- | --- | --- |
| Prompt injection | yes, in user prompts and in documents | yes; prompt leakage only in the Standard tier | yes |
| Personal data | yes, in Foundry (preview) | yes, block or mask, own regex | yes, through Sensitive Data Protection |
| Harmful content | yes | yes, plus denied topics and word lists | yes, plus malicious URLs |
| Agents | tool calls and tool responses (preview) | the personal-data filter skips tool arguments, tool results and tool definitions; the prompt-attack filter skips tool results and definitions | integrations for agent and MCP traffic |
| Works with models elsewhere | yes, through the Content Safety API | yes, through `ApplyGuardrail` | yes, through its API |
| Runs outside the provider's cloud | containers in preview, which retire on 2027-04-30 | – | – |
| Good to know | attack models mainly trained and tested on English | `InvokeGuardrailChecks` returns scores without creating a guardrail first | checks each message on its own, without the conversation; does not decode Base64 or similar |
| Source | [Prompt Shields](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection), [guardrails](https://learn.microsoft.com/en-us/azure/foundry/guardrails/guardrails-overview), [containers](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/how-to/containers/container-overview) | [overview](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails.html), [personal data](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-sensitive-filters.html) | [overview](https://docs.cloud.google.com/model-armor/overview) |

## Guardrail APIs

Here the check itself is the main product. Your application calls an API before and after the model.

| Product | Owner | What it checks | Where it runs |
| --- | --- | --- | --- |
| [Lakera Guard](https://docs.lakera.ai/docs/api/guard), now Check Point AI Guardrails | Check Point | prompt attacks, personal data, harmful content, unknown links, agent actions outside their task | service; [self-hosted](https://docs.lakera.ai/docs/selfhosting), also air-gapped |
| [White Circle](https://whitecircle.com/docs/latest/first-steps/introduction) | – | policies in plain language: harmful input and output, jailbreaks, personal data, tool calls | service; on-premises in the Enterprise plan |
| [Gray Swan Cygnal](https://docs.grayswan.ai/cygnal/how-cygnal-works) | – | rules in plain language on input, output and tool calls; indirect prompt injection built in | service; self-hosted |
| [Enkrypt AI](https://docs.enkryptai.com/get-started/quickstart) | Anaconda | prompt injection, personal data, toxic content, bias, off-topic and policy violations | service; on-premises on Kubernetes |

## Security platforms with a guardrail API

These products do much more than check a text, for example find AI use in the company, test agents for
weaknesses or protect laptops. All of them also have an API or a gateway connection for the check, and only
that part can be compared with Ark.

| Product | Owner | What the guardrail checks | Where the guardrail runs |
| --- | --- | --- | --- |
| [Prisma AIRS](https://docs.paloaltonetworks.com/prisma-airs/ai-runtime-security/airs-api/ai-runtime-security-api-intercept-overview) | Palo Alto Networks | prompt injection, sensitive data, toxic content, malicious code, database queries | scan API as a service |
| [F5 AI Guardrails](https://www.f5.com/products/ai-guardrails) (was CalypsoAI) | F5 | prompt injection, data leaks, harmful output, own policies | service; on-premises, also air-gapped |
| [Falcon AIDR](https://aidr-docs.crowdstrike.com/docs/aidr/apis) (was Pangea) | CrowdStrike | prompt injection, sensitive data, agent behaviour | API as a service |
| [Cisco AI Defense](https://developer.cisco.com/docs/ai-defense-inspection/introduction/) | Cisco | prompt injection, data leaks, toxic content, tool misuse | service; data plane in your VPC or on Cisco AI PODs |
| [Prompt Security](https://www.sentinelone.com/platform/securing-ai-prompt/) | SentinelOne | prompt injection, sensitive data, MCP tool calls | service or [on-premises](https://docs.nvidia.com/nemo/guardrails/configure-guardrails/guardrail-catalog/third-party/prompt-security) |
| [HiddenLayer](https://www.hiddenlayer.com/platform/ai-runtime-security) | – | prompt injection, sensitive data, malicious tool use | service; self-hosted |
| [NeuralTrust TrustGuard](https://docs.neuraltrust.ai/trustguard/detectors/overview) | – | jailbreaks, indirect prompt injection, toxic content, personal data and secrets | service, hybrid, self-hosted, also air-gapped |
| [General Analysis](https://generalanalysis.com/) | – | prompt injection, sensitive data, unapproved agent actions | service; its open-weight [GA Guard](https://huggingface.co/GeneralAnalysis/GA_Guard_Core) models (non-commercial license) run anywhere |
| [Straiker Defend AI](https://www.straiker.ai/products/defend-ai) | – | prompt injection, data leaks, harmful content, tool manipulation | service; self-hosting not stated |
| [Lasso](https://www.lasso.security/) | – | content, context and intent of AI traffic | service; self-hosting not stated |
| [Pillar Security](https://www.pillar.security/platform/runtime-guardrails) | Vanta has agreed to buy it | prompt injection, personal data, secrets, tool manipulation | cloud, [self-hosted](https://www.pillar.security/platform/deployment), hybrid |

"–" in the owner column: we found no parent company. Products that only watch agents and have no public API
for the check, such as Zenity, are not listed.

Read on 2026-12-24 from the vendors' own pages; for Cisco and SentinelOne from search extracts of them, and in
some rows from the documentation of partners such as LiteLLM and NVIDIA. We have not tested any of these
products, so there is no quality or speed number for them here, and we do not repeat the vendors' own.

## Something wrong?

Products and owners change quickly. If an entry about your product is outdated, please
[open an issue](https://github.com/patronus-protect/patronus-security/issues).
