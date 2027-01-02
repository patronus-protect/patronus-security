# Patronus Moderation: content moderation for OpenClaw

Withholds toxic, hateful or harmful messages and answers. It runs on your CPU: no API key, nothing sent
anywhere.

## Install

```bash
openclaw plugins install npm:@patronus-protect/openclaw-moderation --force --accept-capabilities
```

OpenClaw lets a plugin read messages only if you allow it. Without this nothing is checked:

```bash
openclaw config set plugins.entries.patronus-moderation.hooks '{"allowConversationAccess": true}' --json
```

Then restart the gateway:

```bash
openclaw gateway restart
```

## What it checks

- **Messages to OpenClaw:** a toxic or harmful one is not sent to the model, and the sender is told.
- **Answers:** nobody sees a toxic or harmful answer. OpenClaw holds each answer back until it is checked.
  A plugin cannot change it there, so the model is asked to say this instead:

```text
Patronus Moderation removed this answer.
```

If the model does not comply, a chat app such as WhatsApp or Telegram still gets the notice. OpenClaw's own web chat and
the `openclaw agent` command would show the second answer.

## Options

| Option | Default | Effect |
|---|---|---|
| `tigerGuard` | `true` | `false`: likely toxic text is not checked again with Tiger Guard |
| `classes` | `["toxic_language", "harmful_content"]` | What to look for |

```bash
openclaw config set plugins.entries.patronus-moderation.config '{"classes": ["toxic_language"]}' --json
```

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core), which
is open source. If a check fails, the text is withheld.

## More Patronus packages for OpenClaw

- [`@patronus-protect/openclaw-privacy`](https://www.npmjs.com/package/@patronus-protect/openclaw-privacy): redacts secrets and personal data (PII, DLP)
- [`@patronus-protect/openclaw-security`](https://www.npmjs.com/package/@patronus-protect/openclaw-security): stops prompt injection, jailbreaks and dangerous shell commands

Environment variables, memory and limits: [Patronus for OpenClaw](https://github.com/patronus-protect/patronus-security/tree/main/integrations/openclaw).
