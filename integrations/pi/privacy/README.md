# Patronus Privacy for Pi

Masks PII and secrets before the model reads them: emails, phone numbers, card numbers, IBANs, API
keys, passwords and private keys, in your messages, tool results, answers and shell output. It runs on
your CPU: no API key, nothing sent anywhere. Findings become `[EMAIL]`, `[CREDENTIAL]` and so on.
Your session keeps the originals. Masked texts are kept, so the history is not checked again on each call.

Compared with other Pi packages, on the same 100 personal-data and 100 secret samples in Pi 1.11: it
masked 94 and 100, with 14 and 1 false alarms on 100 look-alikes each. leakshield masked 46 and 38;
@spences10/pi-redact, @buyong/pi-redact and pi-warden look for secrets only and masked 51 to 58.

```text
customer.txt:    Invoice 2041 goes to jane.doe@example.com. The staging database password is hunter22.
the model reads: Invoice 2041 goes to [EMAIL]. The staging database password is [CREDENTIAL].
```

Flag: `--patronus-privacy pii` (default `pii,dlp`).

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core). If
the check fails, the text is withheld.

```bash
pi install npm:@patronus-protect/pi-privacy
```

More, with the other two packages, speed and limits: [Patronus for Pi](https://github.com/patronus-protect/patronus-security/tree/main/integrations/pi).
