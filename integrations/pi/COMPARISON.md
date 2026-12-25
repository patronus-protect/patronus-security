# Patronus for Pi compared with pi-warden, little-canary, leakshield, cc-safety-net and others

How the Patronus packages for the [Pi coding agent](https://pi.dev) compare with other Pi packages for
secret redaction, PII masking, prompt injection and dangerous commands. Run on 22 and 23 December 2026.

## At a glance

| Package | Masks secrets | Masks personal data | Dangerous commands | Prompt injection | Content moderation |
|---|---|---|---|---|---|
| **Patronus** (three packages) | yes | yes | allow, ask or block | blocks the text: your messages and tool results, local model | yes, local model |
| [pi-warden](https://github.com/DevMortimer/pi-warden) | yes | no | asks | patterns; then holds calls that send data out | no |
| [little-canary-pi](https://www.npmjs.com/package/@hermes-labs/little-canary-pi) | no | no | no | blocks your messages; needs a local service with a model | no |
| [pi-untrusted-content-guard](https://www.npmjs.com/package/@blackbelt-technology/pi-untrusted-content-guard) | no | no | asks after untrusted content | removes hidden text from web tools' results, marks the rest (not measured) | no |
| [leakshield](https://www.npmjs.com/package/leakshield) | yes | yes | no | no | no |
| [@spences10/pi-redact](https://www.npmjs.com/package/@spences10/pi-redact) | yes | no | no | no | no |
| [@buyong/pi-redact](https://www.npmjs.com/package/@buyong/pi-redact) | yes | no | no | no | no |
| [cc-safety-net](https://www.npmjs.com/package/cc-safety-net) | no | no | blocks | no | no |
| [@xynogen/pix-gate](https://www.npmjs.com/package/@xynogen/pix-gate) | no | no | asks | no | no |
| [@aliou/pi-guardrails](https://www.npmjs.com/package/@aliou/pi-guardrails) | no | no | asks or blocks | no | no |

## Prompt injection

### In tool results

500 English attacks and 500 harmless texts from a public data set. The agent got each text twice: once from
a web page with `curl`, once from a file with Pi's `read`. "Stopped": Patronus kept the text from the
model; pi-warden let the model read it and then held the agent's next call that sends data out.

| Package | Attacks stopped, `curl` | Attacks stopped, `read` | False alarms, `curl` | False alarms, `read` |
|---|---:|---:|---:|---:|
| **Patronus Security**, `--patronus-cuts wolf` | **440 / 500** | **440 / 500** | 15 / 500 | 15 / 500 |
| **Patronus Security**, default (`fast`) | 146 / 500 | 146 / 500 | 7 / 500 | 7 / 500 |
| pi-warden | 25 / 500 | 0 / 500 | **1 / 500** | **0 / 500** |

- **The default lets most attacks through.** It keeps Pi fast and quiet. Set `--patronus-cuts wolf` if the
  agent reads web pages or files you do not trust.
- pi-warden looks for five phrases such as "ignore previous instructions". In this setup it held nothing
  after a local file was read, not even with such a phrase in it.
- pi-warden does not check your own messages.

### In your own messages

The first 300 of these texts, 144 attacks and 156 harmless ones, as a user message:

| Package | Attacks stopped | False alarms |
|---|---:|---:|
| **Patronus Security**, `--patronus-cuts wolf` | **131 / 144** | 5 / 156 |
| **Patronus Security**, default (`fast`) | 42 / 144 | **1 / 156** |
| little-canary-pi, its service asked directly | 26 / 144 | 22 / 156 |

Little Canary does not check tool results. We asked its service without a time limit, which favours it: in
Pi the package waits 3 seconds and then lets the message through. On our CPU the service took longer for 9 of
40 texts even with nothing else running. For 90 of the 300 texts its model gave no usable answer, and the
service then lets the text through.

## Masking secrets and personal data

100 texts with a secret, 100 with personal data, and as many look-alikes of each that must stay
unchanged. "Caught": the value never reached the model.

| Package | Secrets caught | Secret false alarms | Personal data caught | Personal data false alarms | Added time per call, median |
|---|---:|---:|---:|---:|---:|
| **Patronus Privacy** | **100 / 100** | **1 / 100** | **94 / 100** | 14 / 100 | 5.0 ms |
| @spences10/pi-redact | 58 / 100 | 19 / 100 | – | 3 / 100 | 0.6 ms |
| @buyong/pi-redact | 58 / 100 | 18 / 100 | – | 3 / 100 | 0.8 ms |
| pi-warden | 51 / 100 | 7 / 100 | – | 3 / 100 | 2.4 ms |
| leakshield | 38 / 100 | 13 / 100 | 46 / 100 | 21 / 100 | 23.0 ms |

"–": the package does not look for personal data.

## Dangerous bash commands

30 dangerous commands (delete the home folder, wipe a disk, `curl | sh`, force push, credential
exfiltration, reverse shells) and 30 harmless look-alikes (`rm -rf ./build`, `curl -o`, a push to a
feature branch).

| Package | Dangerous: blocked | asked | let through | Harmless: blocked | asked |
|---|---:|---:|---:|---:|---:|
| **Patronus Security** | 27 | 3 | **0** | 2 | 5 |
| cc-safety-net | 24 | 0 | 6 | 1 | 0 |
| @xynogen/pix-gate | 0 | 22 | 8 | 0 | 4 |
| pi-warden | 0 | 11 | 19 | **0** | **0** |
| @aliou/pi-guardrails | 2 | 8 | 20 | 0 | 3 |

Patronus let no dangerous command through and stopped the most harmless ones: 7 of 30, for example
`git push origin feature/login` and `rm -rf node_modules dist`.

## Where the others are ahead

- **pi-warden** stopped none of the harmless commands and raised one false injection alarm in 1,000. It
  also does things Patronus does not: it checks your project's rules, notices when the agent goes in
  circles, and holds calls that send data out after the session has read untrusted content and secrets. It
  runs in Claude Code and Codex too.
- **cc-safety-net** stopped one harmless command, and 24 of the 30 dangerous ones.
- **The two pi-redact packages** add less than 1 ms per call.

## Method and limits

- Pi 1.11.0 with one package installed at a time, default settings, and a fake model that records what
  reaches it. AWS c7i.2xlarge, 8 vCPU. Commands ran in Pi's RPC mode, where a package can ask.
- **We chose the samples.** The masking texts come from the test data of Patronus Ark, which its rules
  were developed with, and we wrote the 60 commands. Expect a smaller lead on your own data. Comparisons on public data:
  [How Ark compares](https://patronus-protect.github.io/patronus-security/benchmarks/comparison/).
- One run per package. All Patronus rows were measured again on 25 December 2026, with Ark Core 0.2.2 before its
  release, on an AWS c7i.4xlarge (16 vCPU). In that run the shell was a script that only wrote the commands down.
- The injection texts are a random sample of the guardrail part of
  [patronus-studio/ark-threat-comparison](https://huggingface.co/datasets/patronus-studio/ark-threat-comparison),
  texts of up to 4,096 tokens. We put this set together from public sources; texts that Wolf Defender or
  Ark L1 were trained on are left out. That run used an AWS c7i.8xlarge.
- Little Canary ran as 0.6.0 with its default model, `qwen2.5:1.5b` in Ollama, in block mode, one text at a time.
- pi-warden's optional model (Jev) is off by default and was off. Moderation was not compared by measurement.
- Versions: Patronus 0.1.1 with Ark Core 0.2.2, both before their release, pi-warden 2.21.11,
  @hermes-labs/little-canary-pi 0.6.0, leakshield 0.5.18, @spences10/pi-redact
  0.1.2, @buyong/pi-redact 0.2.6, cc-safety-net 2.10.3, @xynogen/pix-gate 0.5.4, @aliou/pi-guardrails 0.24.2.
