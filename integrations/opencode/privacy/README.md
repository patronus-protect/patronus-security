# Patronus Privacy: PII redaction and secret masking for OpenCode

Masks PII and secrets before the model reads them: emails, phone numbers, card numbers, IBANs, API
keys, passwords and private keys, in your messages, `AGENTS.md`, tool results and answers. It runs on your
CPU: no API key, nothing sent anywhere. Findings become placeholders such as
`[EMAIL_kfqt]`. Your session keeps the originals. Works with OpenCode 1 and 2.

## Install

OpenCode 1, in `opencode.json`:

```json
{ "plugin": ["@patronus-protect/opencode-privacy-pii-redaction@latest"] }
```

OpenCode 2, in `opencode.json`:

```json
{ "plugins": ["@patronus-protect/opencode-privacy-pii-redaction@latest"] }
```

## What the model sees

```text
customer.txt:    Invoice 2041 goes to jane.doe@example.com. The staging database password is hunter22.
the model reads: Invoice 2041 goes to [EMAIL_kfqt]. The staging database password is [CREDENTIAL_zwbn].
```

A value keeps its placeholder, so the model can tell two addresses apart. The tools the model calls get
personal data back, so a calendar gets the real address and an edited file holds no placeholder. A secret goes
back only when the model edits, writes or reads a file, never into a command, a web request or another tool.
In a shell command, a value with characters such as `;` or `$` stays a placeholder too.

`restore` sets what tools get back: `pii` and labels of your own. The default also has `person`, `name`,
`first name`, `last name`, `address`, `street address` and `city`; `none` gives back nothing except to files.
A tool that sends data out, such as a web request, gets these values as well. The values stay in memory; after
a restart, a tool call with an old placeholder is stopped and the model is told to read the text again.

Compaction is masked too, and in OpenCode 2 the request for a session title. OpenCode 1 sends that request
before a plugin can mask it, so the package turns it off there: your first message, masked, is the title.

## Choose what is masked

`classes` is `["pii", "dlp"]` by default: personal data and secrets. To mask secrets only:

```json
{ "plugin": [["@patronus-protect/opencode-privacy-pii-redaction@latest", { "classes": ["dlp"] }]] }
```

In OpenCode 2:

```json
{ "plugins": [{ "package": "@patronus-protect/opencode-privacy-pii-redaction@latest", "options": { "classes": ["dlp"] } }] }
```

## Mask names, addresses and more

The rules find data with a fixed shape, such as email addresses. For names, addresses and other things
without one, say what to look for in your own words:

```json
{ "plugin": [["@patronus-protect/opencode-privacy-pii-redaction@latest", { "dynamicLabels": ["person", "street address"] }]] }
```

[mGLiNERx](https://huggingface.co/patronus-studio/mGLiNERx) then looks for them on your CPU, and `Jane Doe` reaches the model
as `[PERSON_kfqt]`.

| Option | |
|---|---|
| `dynamicLabels` | What to mask, up to 30 labels. Default none: mGLiNERx is neither downloaded nor loaded |
| `dynamicExperts` | Specialists to load as well, `A` to `I` and `K`. Default none: the general model looks for every label. An expert helps with labels in its [list](https://huggingface.co/patronus-studio/mGLiNERx): `A` knows `person`, `F` knows `street address` |
| `dynamicThreshold` | The lowest score that counts, 0 to 1. Default 0.5; lower finds more and masks more by mistake |
| `dynamicLabelThresholds` | The same per label, for example `{ "person": 0.7 }` |

Choose narrow labels: broad ones, such as `organization` or `location`, also mask names in your code and file
paths. The first start downloads about 320 MB, plus about 6 MB per expert, and the model stays in memory while
it is used. It reads every new text, in a thread of its own, so the model's answer starts later but OpenCode
goes on.

## Limits

- Nothing is masked inside images, PDFs and other attached files that are not text.

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core), which
is open source. If a check fails, the text is withheld.

## More Patronus packages for OpenCode

- [`@patronus-protect/opencode-security-prompt-injection`](https://www.npmjs.com/package/@patronus-protect/opencode-security-prompt-injection): stops prompt injection, jailbreaks and dangerous shell commands
- [`@patronus-protect/opencode-moderation`](https://www.npmjs.com/package/@patronus-protect/opencode-moderation): blocks toxic and harmful content

Environment variables, memory and limits: [Patronus for OpenCode](https://github.com/patronus-protect/patronus-security/tree/main/integrations/opencode).
