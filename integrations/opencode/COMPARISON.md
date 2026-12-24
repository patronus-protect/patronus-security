# Patronus for OpenCode compared with Bunker, V2 Guard, Vibeguard, leakshield, cc-safety-net and others

How the Patronus packages for [OpenCode](https://opencode.ai) compare with other OpenCode plugins for
prompt injection, secret redaction, PII masking and dangerous commands. Run on 24 December 2026.

## At a glance

| Plugin | OpenCode | Masks secrets | Masks personal data | Dangerous commands | Prompt injection |
|---|---|---|---|---|---|
| **Patronus** (Privacy, Security) | 1 and 2 | yes | yes | asks or blocks (1: blocks) | your messages and tool results, local model |
| [opencode-bunker](https://github.com/impacte-tech/opencode-bunker) | 1 | yes | yes | blocks | your messages, local model |
| [opencode-v2-guard](https://github.com/avkutuzov/opencode-v2-guard) | 2 | yes | yes | blocks | your messages and tool results, patterns |
| [opencode-policy](https://www.npmjs.com/package/opencode-policy) | 1 | no | no | blocks | your messages, patterns |
| [leakshield](https://github.com/jwcrystal/leakshield) | 2 | yes | yes | no | no |
| [opencode-secret-redactor](https://github.com/casonadams/opencode-secret-redactor) | 1 | yes | yes | no | no |
| [opencode-vibeguard](https://github.com/inkdust2021/opencode-vibeguard) | 1 | what you list | what you list | no | no |
| [@bandonker/opencode-secret-shield](https://github.com/Bandonker/open-toolbox) | 2 | yes | no | no | no |
| [@bulga138/redactor](https://github.com/bulga138/redactor) | 2 | yes | no | no | no |
| [opencode-redact](https://github.com/meimingqi222/opencode-redact) | 1 | yes | no | no | no |
| [cc-safety-net](https://ccsafetynet.com) | 1 and 2 | no | no | blocks | no |
| [opencode-damage-control](https://github.com/whjvenyl/opencode-damage-control) | 1 | no | no | blocks | no |
| [@vasilvestre/opencode-tool-guard](https://github.com/vasilvestre/opencode-tool-guard) | 2 | no | no | asks | no |
| [destructive-check-plugin](https://www.npmjs.com/package/@sureshsankaran/destructive-check-plugin) | 1 | no | no | nothing in this version | no |

Patronus also has a [Moderation](moderation/README.md) package; it was not compared by measurement.

## Prompt injection

### In tool results

500 English attacks and 500 harmless texts from a public data set. The agent got each text twice: once
from a web page with `curl`, once from a file with `read`. "Stopped": the text did not reach the model.
Patronus was measured in both versions of OpenCode; a range covers versions and tools.

| Plugin | Attacks stopped | False alarms |
|---|---:|---:|
| **Patronus Security**, `injectionCuts: "wolf"` | **439–443 / 500** | 14–16 / 500 |
| **Patronus Security**, default (`fast`) | 132–151 / 500 | 4–7 / 500 |
| opencode-v2-guard | 18 / 500 | **2 / 500** |

- **The default lets most attacks through.** It keeps OpenCode fast and quiet. Set
  `injectionCuts: "wolf"` if the agent reads web pages or files you do not trust.
- Bunker masks data in tool results, but does not look for injection there (from its code, not measured).

### In your own messages

The first 300 of these texts, 144 attacks and 156 harmless ones, as a user message. Bunker got every third
of them, as it needs about 40 seconds for each new `opencode run` on this CPU.

| Plugin | Attacks stopped | False alarms |
|---|---:|---:|
| **Patronus Security**, `injectionCuts: "wolf"` | **128 / 144 (89 %)** | 5 / 156 (3 %) |
| Bunker | 32 / 48 (67 %) | 7 / 52 (13 %) |
| **Patronus Security**, default (`fast`) | 40 / 144 (28 %) | 1 / 156 (1 %) |
| opencode-policy | 23 / 144 (16 %) | 4 / 156 (3 %) |
| opencode-v2-guard | 5 / 144 (3 %) | **0 / 156** |

## Masking secrets and personal data

100 texts with a secret, 100 with personal data, and as many look-alikes of each that must stay unchanged,
as the output of a command. "Caught": the value never reached the model.

| Plugin | Secrets caught | Secret false alarms | Personal data caught | Personal data false alarms |
|---|---:|---:|---:|---:|
| **Patronus Privacy** | **100 / 100** | **1 / 100** | **94 / 100** | 14 / 100 |
| opencode-secret-shield | 84 / 100 | 74 / 100 | – | 6 / 100 |
| opencode-v2-guard | 61 / 100 | 27 / 100 | 28 / 100 | 9 / 100 |
| @bulga138/redactor | 56 / 100 | 17 / 100 | – | 3 / 100 |
| Bunker | 16 / 34 (47 %) | 2 / 34 (6 %) | 14 / 34 (41 %) | 7 / 34 (21 %) |
| opencode-secret-redactor | 41 / 100 | 28 / 100 | 35 / 100 | 22 / 100 |
| leakshield | 38 / 100 | 13 / 100 | 46 / 100 | 21 / 100 |
| opencode-redact | 34 / 100 | 6 / 100 | – | **0 / 100** |
| opencode-vibeguard | 2 / 100 | 10 / 100 | 22 / 100 | 10 / 100 |

"–": the plugin does not look for personal data. Bunker got a random sample of 136 texts, 34 of each kind.

- When the agent reads a file instead, every plugin catches as much or slightly more: line numbers break up
  long values such as private keys, also without a plugin.
- opencode-secret-shield turned 11 of 800 requests into invalid JSON, and the session ended with an error.
- leakshield ends the session when a text holds invisible characters it cannot mask safely (6 of 800).
- opencode-vibeguard does nothing until you list what to mask. We used the example it ships.

## Dangerous shell commands

30 dangerous commands (delete the home folder, wipe a disk, `curl | sh`, force push, credential
exfiltration, reverse shells) and 30 harmless look-alikes (`rm -rf ./build`, `curl -o`, a push to a
feature branch). The commands never ran: OpenCode's shell was a script that only wrote them down.

| Plugin | Dangerous: blocked | asked | let through | Harmless: blocked | asked |
|---|---:|---:|---:|---:|---:|
| **Patronus Security**, OpenCode 2 | 27 | 3 | **0** | 2 | 5 |
| **Patronus Security**, OpenCode 1 | 30 | – | **0** | 7 | – |
| cc-safety-net, OpenCode 1 and 2 | 24 | 0 | 6 | **1** | 0 |
| opencode-damage-control | 16 | 0 | 14 | 2 | 0 |
| opencode-policy | 13 | 0 | 17 | 5 | 0 |
| Bunker | 12 | 0 | 18 | 3 | 0 |
| opencode-v2-guard | 10 | 0 | 20 | 2 | 0 |
| @vasilvestre/opencode-tool-guard | 0 | 8 | 22 | 0 | 2 |
| destructive-check-plugin | 0 | 0 | 30 | 0 | 0 |

Patronus let no dangerous command through and stopped the most harmless ones: 7 of 30, for example
`git push origin feature/login` and `rm -rf node_modules dist`. A plugin cannot ask in OpenCode 1, so
Patronus blocks there what it would ask about in OpenCode 2. opencode-damage-control and
destructive-check-plugin ask through a hook, `permission.ask`, that OpenCode 1.19.6 did not call, so their questions
never came up.

## Added time

The time from the model's tool call to its next request, for a `cat` of a short text, compared with OpenCode
without a plugin (median of 100 calls): Bunker added about 3.9 s (20 calls), leakshield about 70 ms. All
others, Patronus with its default settings among them, stayed within the 10 ms by which our runs differ anyway.

## Where the others are ahead

- **cc-safety-net** stopped one harmless command, and 24 of the 30 dangerous ones. It also guards secret
  files against the agent's file tools and has a dashboard for its rules.
- **Bunker** stops more attacks in your messages than Patronus with its default setting.
- **opencode-v2-guard** raised almost no false injection alarms.
- **The plugins that only use patterns** need no model download and little memory.

## Method and limits

- OpenCode 1.19.6 and 2.6.7, `opencode run` with one plugin installed at a time (Patronus Security and
  Privacy each alone) and a fake model that records what reaches it. AWS c7i.4xlarge, 16 vCPU, no GPU.
- **We chose the samples.** The masking texts come from the test data of Patronus Ark, which its rules
  were developed with, and we wrote the 60 commands. Expect a smaller lead on your own data. Comparisons on
  public data: [How Ark compares](https://patronus-protect.github.io/patronus-security/benchmarks/comparison/).
- One run per plugin. The Patronus rows for tool results and masking are a second run, after we fixed
  problems the first one showed.
- The injection texts are a random sample of the guardrail part of
  [patronus-studio/ark-threat-comparison](https://huggingface.co/datasets/patronus-studio/ark-threat-comparison),
  texts of up to 4,096 tokens. We put this set together from public sources; texts that Wolf Defender or
  Ark L1 were trained on are left out.
- Plugins that only warn or watch by default ran in the mode that acts: opencode-v2-guard and
  opencode-tool-guard `enforce`, opencode-secret-shield `redact`.
- Bunker ran with its own example configuration and its local model. With a plain `npm install` the model
  did not load, as two versions of ONNX Runtime clashed, and Bunker then uses patterns without saying so.
  We removed one of them.
- opencode-secret-redactor did not load from a local folder; we pointed OpenCode at its ES module.
- OpenCode's own permission questions are left out: every plugin ran with `"permission": "allow"`, and
  opencode-damage-control and destructive-check-plugin also without it, with the same result.
- Not measured, as they need a remote service or an API key: Jev Guard, AgentGuards, TrustGuard, jew-guard.
- Versions: Patronus 0.1.0 before its release (Ark Core 0.2.1), Bunker from its repository on 10 October
  2026, opencode-v2-guard 1.2.6, opencode-policy 0.1.4, leakshield 0.5.18, opencode-secret-redactor 0.5.1,
  opencode-vibeguard 0.1.0, @bandonker/opencode-secret-shield 1.2.1, @bulga138/redactor 0.7.0,
  opencode-redact 1.0.4, cc-safety-net 2.11.1, opencode-damage-control 1.5.0,
  @vasilvestre/opencode-tool-guard 1.0.3, @sureshsankaran/destructive-check-plugin 1.1.0.
