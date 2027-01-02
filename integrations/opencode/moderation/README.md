# Patronus Moderation: content moderation for OpenCode

Blocks toxic, hateful or harmful messages and answers. It runs on your CPU: no
API key, nothing sent anywhere.

## Install

OpenCode 1, in `opencode.json`:

```json
{ "plugin": ["@patronus-protect/opencode-moderation@latest"] }
```

OpenCode 2, in `opencode.json`:

```json
{ "plugins": ["@patronus-protect/opencode-moderation@latest"] }
```

## What it checks

- **Your messages:** a notice takes the place of a toxic or harmful message, which is not sent to the model.
- **Answers:** the model never reads such an answer again. You have already seen it, because it streamed to
  your screen. OpenCode 1 then replaces it by a notice; OpenCode 2 shows the notice below it.

```text
Patronus Moderation blocked this message (toxic_language). It was not sent to the model.
```

## Options

| Option | Default | Effect |
|---|---|---|
| `tigerGuard` | `true` | `false`: likely toxic text is not checked again with Tiger Guard |
| `classes` | `["toxic_language", "harmful_content"]` | What to look for |

OpenCode 1: `{ "plugin": [["@patronus-protect/opencode-moderation@latest", { "classes": ["toxic_language"] }]] }`

OpenCode 2: `{ "plugins": [{ "package": "@patronus-protect/opencode-moderation@latest", "options": { "classes": ["toxic_language"] } }] }`

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core), which
is open source. If a check fails, the text is withheld.

## More Patronus packages for OpenCode

- [`@patronus-protect/opencode-privacy-pii-redaction`](https://www.npmjs.com/package/@patronus-protect/opencode-privacy-pii-redaction): redacts secrets and personal data (PII, DLP)
- [`@patronus-protect/opencode-security-prompt-injection`](https://www.npmjs.com/package/@patronus-protect/opencode-security-prompt-injection): stops prompt injection, jailbreaks and dangerous shell commands

Environment variables, memory and limits: [Patronus for OpenCode](https://github.com/patronus-protect/patronus-security/tree/main/integrations/opencode).
