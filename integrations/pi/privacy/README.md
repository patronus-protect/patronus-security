# Patronus Privacy: PII redaction and secret masking for the Pi coding agent

Masks PII and secrets before the model reads them: emails, phone numbers, card numbers, IBANs, API
keys, passwords and private keys, in your messages, tool results, answers and shell output. It runs on
your CPU: no API key, nothing sent anywhere. Findings become placeholders such as
`[EMAIL_kfqt]`. Your session keeps the originals. Masked texts are kept, so the history is not checked again on each call.

## Install

```bash
pi install npm:@patronus-protect/pi-privacy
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

`--patronus-restore` sets what tools get back: `pii` and labels of your own. The default also has `person`, `name`,
`first name`, `last name`, `address`, `street address` and `city`; `none` gives back nothing except to files.
A tool that sends data out, such as a web request, gets these values as well. The values stay in memory; after
a restart, a tool call with an old placeholder is stopped and the model is told to read the text again.

Flag: `--patronus-privacy pii` masks personal data only (default `pii,dlp`: personal data and secrets).

## Mask names, addresses and more

The rules find data with a fixed shape, such as email addresses. For names, addresses and other things
without one, say what to look for in your own words:

```bash
pi --patronus-dynamic-labels "person,street address"
```

[mGLiNERx](https://huggingface.co/patronus-studio/mGLiNERx) then looks for them on your CPU, and `Jane Doe` reaches the model
as `[PERSON_kfqt]`.

| Flag | |
|---|---|
| `--patronus-dynamic-labels` | What to mask, up to 30 labels. Default none: mGLiNERx is neither downloaded nor loaded |
| `--patronus-dynamic-experts` | Specialists to load as well, `A` to `I` and `K`. Default none: the general model looks for every label. An expert helps with labels in its [list](https://huggingface.co/patronus-studio/mGLiNERx): `A` knows `person`, `F` knows `street address` |
| `--patronus-dynamic-threshold` | The lowest score that counts, 0 to 1. Default 0.5; lower finds more and masks more by mistake |
| `--patronus-dynamic-label-thresholds` | The same per label, for example `"person=0.7,street address=0.6"` |

Choose narrow labels: broad ones, such as `organization` or `location`, also mask names in your code and file
paths. The first start downloads about 320 MB, plus about 6 MB per expert, and the model stays in memory while
it is used. It reads every new text, and Pi waits while it does: a long tool result can hold the screen.

## Compared with pi-warden, leakshield and pi-redact

100 texts with a secret and 100 with personal data in Pi 1.11, and as many look-alikes that must stay
unchanged:

| Package | Secrets masked | Secret false alarms | Personal data masked | Personal data false alarms |
|---|---:|---:|---:|---:|
| **Patronus Privacy** | **100** | **1** | **94** | 14 |
| @spences10/pi-redact | 58 | 19 | – | 3 |
| @buyong/pi-redact | 58 | 18 | – | 3 |
| pi-warden | 51 | 7 | – | 3 |
| leakshield | 38 | 13 | 46 | 21 |

"–": does not look for personal data. The texts come from our own test data, so expect a smaller lead on
yours. [Method, versions and where the others are ahead](https://github.com/patronus-protect/patronus-security/blob/main/integrations/pi/COMPARISON.md).

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core), which
is open source. If a check fails, the text is withheld.

## More Patronus packages for Pi

- [`@patronus-protect/pi-security`](https://www.npmjs.com/package/@patronus-protect/pi-security): stops prompt injection, jailbreaks and dangerous `bash` commands
- [`@patronus-protect/pi-moderation`](https://www.npmjs.com/package/@patronus-protect/pi-moderation): blocks toxic and harmful content

All flags, speed and limits: [Patronus for Pi](https://github.com/patronus-protect/patronus-security/tree/main/integrations/pi).
