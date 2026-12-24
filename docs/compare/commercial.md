---
title: Self-hosted alternative to Lakera, Bedrock Guardrails and Azure Prompt Shields
description: >-
  Replace a hosted AI guardrail with Patronus Ark: the same checks on your own machine, without sending
  prompts away or paying per request. With a table of 19 commercial guardrails.
---

# Replace a hosted AI guardrail with Patronus Ark

A hosted guardrail reads every prompt, every answer and every document your application handles, on someone
else's servers, and usually charges for the traffic. **Patronus Ark does this job on your own machine.** It
checks for prompt injection, personal data, secrets, harmful content and risky agent actions as a library in
your program or as an HTTP service in your network. No text leaves it, and there is no price per request.

## What Ark replaces

| What the hosted service does | With Ark |
| --- | --- |
| Detect prompt injection and jailbreaks | rules and small models on the CPU, then [Wolf Defender](../concepts/models-and-ntdb.md) for unclear cases |
| Find and mask personal data | [83 identifier types with checked digits](../how-to/find-personal-data.md), exact positions; names and places with the full Ark package |
| Stop leaked keys and passwords | [139 secret formats](../how-to/find-secrets-and-confidential-data.md) |
| Moderate harmful and toxic content | rules and small models, then Tiger Guard |
| Control what an agent does | `allow`, `ask` or `block` for [tool calls](../how-to/check-tool-calls.md) and [shell commands](../how-to/check-shell-commands.md), with your own policies |
| One API for all applications | [`ark-api`](../how-to/deploy-http-api.md) with API keys, in Docker, on one or [many hosts](../how-to/deploy-coordinator.md) |
| Fast answers under load | prompt injection on 8 vCPU, about 1,480 tokens per text: 113 ms median, 34 ms with a [commercial license](../concepts/performance.md#faster-with-a-licence) |

What you gain on top:

- **You can check it.** Rules and code are open, and [our measurements](../benchmarks/comparison.md) run on
  public data, including the cases where others are ahead.
- **It runs anywhere.** On a laptop, on a server without a GPU, or [without any network](../how-to/offline-airgapped.md).
- **It does not change behind your back.** You decide when a new version or model goes live.

## What Ark does not replace

- **Rules in plain language**, such as "no medical advice". White Circle, Gray Swan Cygnal and Bedrock's
  denied topics do this. Ark's own policies cover tool calls and shell commands.
- **A company-wide inventory** of AI tools and agents with a management console. The
  [security platforms](#security-platforms) sell this. Ark can still be the check inside your applications.
- **Threat classes in other languages.** Ark's rules for attacks are built for English and German. Test other
  languages with your own texts first.
- **Strict moderation.** Harmful and toxic content are Ark's weakest classes today; the
  [numbers](../benchmarks/comparison.md) are public.

## How to switch

1. Start [`ark-api`](../how-to/deploy-http-api.md) next to your application, or install the library.
2. Let Ark check the same traffic as your current service for a while, and only log its results.
3. Compare the two: missed attacks, false alarms and response time, in your languages and with long documents
   and tool results, not only chat messages.
4. Set the [categories and levels](../how-to/choose-categories-and-levels.md), then block with Ark and turn the
   old call off.

The rest of this page shows what each vendor offers, so that you can see what you would replace.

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

## Something wrong?

Products and owners change quickly. If an entry about your product is outdated, please
[open an issue](https://github.com/patronus-protect/patronus-security/issues).
