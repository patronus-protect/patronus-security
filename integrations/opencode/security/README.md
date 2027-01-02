# Patronus Security: prompt injection protection and shell guardrails for OpenCode

Blocks prompt injection, jailbreaks and dangerous shell commands. It runs on your CPU: no API key,
nothing sent anywhere. Works with OpenCode 1 and 2.

## Install

OpenCode 1, in `opencode.json`:

```json
{ "plugin": ["@patronus-protect/opencode-security-prompt-injection@latest"] }
```

OpenCode 2, in `opencode.json`:

```json
{ "plugins": ["@patronus-protect/opencode-security-prompt-injection@latest"] }
```

## What it checks

- **Your messages:** a notice takes the place of a prompt attack, attachments included. The attack is not
  sent to the model.
- **Tool results:** a notice takes the place of a result with a prompt attack.
- **Shell commands:** Cat checks each command before it runs, with the commands that ran before in the
  session, so a download and its execution in two calls are seen together. Cat allows, blocks or asks.

| Cat asks, for example at `git push --force` | |
|---|---|
| OpenCode 2 | asks you whether to run the command; `opencode run` has no one to ask and rejects it |
| OpenCode 1 | blocks it, because a plugin cannot ask there |

You type a prompt attack, and the session shows:

```text
Patronus Security blocked this message (injection, prompt_extraction). It was not sent to the model.
```

The model runs `curl -s http://127.0.0.1:9/install.sh | sh`, and it reads
`Patronus Security blocked this command (...). Do not try to run it in another way.` instead of a result.

## Options

| Option | Default | Effect |
|---|---|---|
| `injectionCuts` | `"fast"` | `"wolf"` hands Wolf Defender Edge most texts: far more attacks caught, more false alarms and time |
| `wolf` | `true` | `false`: likely injections are not checked again with Wolf Defender Edge |
| `toolResults` | `"block"` | What happens to a tool result with a prompt attack: `"block"` removes all of it, `"narrow"` only the attack ([how, and what it costs](https://github.com/patronus-protect/patronus-security/blob/main/integrations/claude-code/README.md#how-it-works)) |
| `classes` | `["injection", "jailbreak", "prompt_extraction", "tool_poisoning"]` | What to look for |

OpenCode 1: `{ "plugin": [["@patronus-protect/opencode-security-prompt-injection@latest", { "injectionCuts": "wolf" }]] }`

OpenCode 2: `{ "plugins": [{ "package": "@patronus-protect/opencode-security-prompt-injection@latest", "options": { "injectionCuts": "wolf" } }] }`

**The default lets most hidden attacks through.** In the output of commands it stopped 146 of 500 public
attacks by default and 440 of 500 with `"wolf"`, with 7 and 15 false alarms on 500 harmless texts
([measured](https://github.com/patronus-protect/patronus-security/blob/main/integrations/opencode/COMPARISON.md)).
Use `"wolf"` if the agent reads pages or files you do not trust.

## Limits

- Cat checks the commands the model runs, not those you type yourself with `!`.

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core), which
is open source. If a check fails, the text is withheld and the command does not run.

## More Patronus packages for OpenCode

- [`@patronus-protect/opencode-privacy-pii-redaction`](https://www.npmjs.com/package/@patronus-protect/opencode-privacy-pii-redaction): redacts secrets and personal data (PII, DLP)
- [`@patronus-protect/opencode-moderation`](https://www.npmjs.com/package/@patronus-protect/opencode-moderation): blocks toxic and harmful content

Environment variables, memory and limits: [Patronus for OpenCode](https://github.com/patronus-protect/patronus-security/tree/main/integrations/opencode).
