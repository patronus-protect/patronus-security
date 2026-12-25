# Patronus Privacy: PII redaction and secret masking for OpenClaw

Masks PII and secrets before the model reads them: emails, phone numbers, card numbers, IBANs, API
keys, passwords and private keys, in every request of OpenClaw, its summaries included. It runs on your
CPU: no API key, nothing sent anywhere. OpenClaw's own history keeps the originals.

## Install

```bash
openclaw plugins install npm:@patronus-protect/openclaw-privacy --force --accept-capabilities
```

OpenClaw lets a plugin read and change model requests only if you allow it. Without this nothing is masked:

```bash
openclaw config set plugins.entries.patronus-privacy.hooks '{"allowConversationAccess": true, "allowModelRequest": true}' --json
```

Then restart the gateway:

```bash
openclaw gateway restart
```

## What the model sees

```text
customer.txt:    Invoice 2041 goes to jane.doe@example.com. The staging database password is hunter22.
the model reads: Invoice 2041 goes to [EMAIL_kfqt]. The staging database password is [CREDENTIAL_zwbn].
```

A value keeps its placeholder, so the model can tell two addresses apart. When the model edits, writes or
reads a file, that tool gets the value back, so the file holds no placeholder. Shell commands and web requests
get no values back. The values stay in memory; after a restart, an edit with an old placeholder is stopped
and the model is told to read the file again.

## Choose what is masked

`classes` is `["pii", "dlp"]` by default: personal data and secrets. To mask secrets only:

```bash
openclaw config set plugins.entries.patronus-privacy.config '{"classes": ["dlp"]}' --json
```

## Limits

- An answer shows the placeholder where the model repeats a masked value.
- The model cannot send a message to a masked address: only file tools get the values back.
- Images and other files are not read.

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core), which
is open source. If a check fails, the text is withheld.

## More Patronus packages for OpenClaw

- [`@patronus-protect/openclaw-security`](https://www.npmjs.com/package/@patronus-protect/openclaw-security): stops prompt injection, jailbreaks and dangerous shell commands
- [`@patronus-protect/openclaw-moderation`](https://www.npmjs.com/package/@patronus-protect/openclaw-moderation): withholds toxic and harmful content

Environment variables, memory and limits: [Patronus for OpenClaw](https://github.com/patronus-protect/patronus-security/tree/main/integrations/openclaw).
