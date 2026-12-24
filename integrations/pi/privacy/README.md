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

A value keeps its placeholder, so the model can tell two addresses apart. When the model edits, writes or
reads a file, that tool gets the value back, so the file holds no placeholder. Shell commands and web requests
get no values back. The values stay in memory; after a restart, an edit with an old placeholder is stopped
and the model is told to read the file again.

Flag: `--patronus-privacy pii` masks personal data only (default `pii,dlp`: personal data and secrets).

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
