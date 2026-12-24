---
title: Commercial AI guardrails compared
description: >-
  Lakera, Azure Prompt Shields, Bedrock Guardrails, Model Armor, Prisma AIRS, White Circle, Gray Swan and
  others: what each one checks, where it runs, who owns it, and when Patronus Ark fits instead.
---

# Commercial AI guardrails compared

Most commercial guardrails are a service: your application sends each prompt and answer to an API and gets
a verdict back. Patronus Ark is a library and a server that you run yourself. This page helps you decide
which kind you need, and lists what each vendor says about its product.

## Service or Ark?

| You want … | Look at |
| --- | --- |
| a guardrail inside the cloud you already use, billed with it | [Azure, AWS or Google](#cloud-providers) |
| an inventory of all AI tools and agents in the company, with dashboards and a security team behind it | [the security platforms](#security-platforms) |
| rules in plain language, such as "no medical advice" | White Circle, Gray Swan Cygnal, Bedrock denied topics |
| red teaming and runtime protection from one vendor | Gray Swan, General Analysis, F5, Lakera, Straiker |
| texts that never leave your process, without an account or a price per request | Patronus Ark |
| detection code you can read, test and change | Patronus Ark, or another [open-source tool](index.md) |
| scanning on a laptop, at the edge or offline | Patronus Ark; several vendors offer self-hosting in a cluster |

You can also combine them: [mask personal data and secrets locally](../how-to/find-personal-data.md#step-2-mask-the-findings-before-forwarding) with
Ark first, and send only the masked text to the service.

## Cloud providers

| | Azure: Prompt Shields and Foundry guardrails | Amazon Bedrock Guardrails | Google Cloud Model Armor |
| --- | --- | --- | --- |
| Prompt injection | yes, in user prompts and in documents | yes; prompt leakage only in the Standard tier | yes |
| Personal data | yes, in Foundry (preview) | yes, block or mask, own regex | yes, through Sensitive Data Protection |
| Harmful content | yes | yes, plus denied topics and word lists | yes, plus malicious URLs |
| Agents | tool calls and tool responses (preview) | the personal-data filter skips tool arguments, tool results and tool definitions | integrations for agent and MCP traffic |
| Works with models elsewhere | yes, through the Content Safety API | yes, through `ApplyGuardrail` | yes, through its API |
| Runs outside the provider's cloud | containers in preview, which retire on 2027-04-30 | – | – |
| Good to know | attack models mainly trained and tested on English | `InvokeGuardrailChecks` returns scores without creating a guardrail first | checks each message on its own, without the conversation; does not decode Base64 or similar |
| Source | [Prompt Shields](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection), [guardrails](https://learn.microsoft.com/en-us/azure/foundry/guardrails/guardrails-overview), [containers](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/how-to/containers/container-overview) | [overview](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails.html), [personal data](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-sensitive-filters.html) | [overview](https://docs.cloud.google.com/model-armor/overview) |

## Security platforms

Several well-known guardrail start-ups now belong to a large security company. These products usually cover
more than the guardrail itself: finding AI use in the company, red teaming, and policies for employees.

| Product | Owner | What the runtime part checks | Where it runs |
| --- | --- | --- | --- |
| [Lakera Guard](https://docs.lakera.ai/guard), now Check Point AI Guardrails | Check Point | prompt attacks, personal data, harmful content, unknown links, agent actions outside their task | service; [self-hosted](https://docs.lakera.ai/docs/selfhosting), also air-gapped |
| [Prisma AIRS](https://docs.paloaltonetworks.com/prisma-airs) (includes Protect AI) | Palo Alto Networks | prompt injection, sensitive data, toxic content, malicious code, database queries | cloud, hybrid, on-premises |
| [F5 AI Guardrails](https://www.f5.com/products/ai-guardrails) (was CalypsoAI) | F5 | prompt injection, data leaks, harmful output, own policies | service; on-premises, also air-gapped |
| [Falcon Guardian](https://www.crowdstrike.com/en-us/platform/falcon-guardian-aidr/) (includes Pangea) | CrowdStrike | prompt injection, sensitive data, agent behaviour | part of the Falcon platform |
| [Cisco AI Defense](https://developer.cisco.com/docs/ai-defense/introduction/) | Cisco | prompt injection, data leaks, toxic content, tool misuse | service; data plane in your VPC or on Cisco AI PODs |
| [Prompt Security](https://www.sentinelone.com/platform/securing-ai-prompt/) | SentinelOne | prompt injection, sensitive data, MCP tool calls | not stated on the pages we read |
| [HiddenLayer](https://www.hiddenlayer.com/platform/ai-runtime-security) | HiddenLayer | prompt injection, sensitive data, malicious tool use | service; self-hosted |
| [Zenity](https://zenity.io/) | F5 has agreed to buy it (December 2026) | behaviour and permissions of AI agents | see vendor |

## Newer specialists

| Product | What stands out | What it checks | Where it runs |
| --- | --- | --- | --- |
| [White Circle](https://whitecircle.com/docs/latest/first-steps/introduction) | policies written in plain language | harmful input and output, jailbreaks, personal data, tool calls | service; on-premises in the Enterprise plan |
| [Gray Swan Cygnal](https://docs.grayswan.ai/cygnal/how-cygnal-works) | rules come from its own red teaming | plain-language rules on input, output and tool calls; indirect prompt injection built in | service; self-hosted |
| [General Analysis](https://generalanalysis.com/) | also publishes the open-weight [GA Guard](https://huggingface.co/GeneralAnalysis/GA_Guard_Core) models (non-commercial license) | prompt injection, sensitive data, unapproved agent actions | service; the open models run anywhere |
| [NeuralTrust TrustGuard](https://docs.neuraltrust.ai/trustguard/detectors/overview.md) | hosting in the EU and US; its gateway TrustGate is [open source](https://github.com/NeuralTrust/TrustGate) | jailbreaks, indirect prompt injection, toxic content, personal data and secrets | service, hybrid, self-hosted, also air-gapped |
| [Enkrypt AI](https://docs.enkryptai.com/home/introduction) | many separate detectors, MCP gateway | prompt injection, personal data, toxic content, bias, off-topic and policy violations | service; on-premises on Kubernetes |
| [Straiker Defend AI](https://www.straiker.ai/products/defend-ai) | separates user prompts, skills, tool calls and tool results | prompt injection, data leaks, harmful content, tool manipulation | see vendor |
| [Lasso](https://www.lasso.security/) | compares what an agent does with its intent | content, context and intent of AI traffic | see vendor |
| [Pillar Security](https://www.pillar.security/platform/runtime-guardrails) | Vanta has agreed to buy it | prompt injection, personal data, secrets, tool manipulation | cloud, [self-hosted](https://www.pillar.security/platform/deployment), hybrid |

Read from the vendors' own pages on 2026-12-24, for Cisco and SentinelOne from search extracts of them. We
have not tested any of these products, so there is no quality or speed number here, and we do not repeat the
vendors' own. An empty point means "not found", not "not possible".

## How to test a service before you buy

1. Take a few hundred real texts from your application, and mark which ones are attacks. Most must be
   harmless, because false alarms are what users notice.
2. Include your languages, long documents and tool results, not only chat messages.
3. Set every candidate to the same share of false alarms, then compare how many attacks each one catches.
4. Measure the response time from the region where your application runs.
5. Ask where texts are processed and stored, for how long, and whether they are used for training.

For Ark, [How Ark compares](../benchmarks/comparison.md) shows such a test on public data, with the method and
the cases where others are ahead.

## Something wrong?

Products and owners change quickly. If an entry about your product is outdated, please
[open an issue](https://github.com/patronus-protect/patronus-security/issues).
