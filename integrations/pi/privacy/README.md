# Patronus Privacy for Pi

Masks personal data (`pii`) and secrets (`dlp`) in every message before the model reads it: your
messages, tool results, answers and shell output. Findings become `[EMAIL]`, `[CREDENTIAL]` and so on.
Your session keeps the originals. Masked texts are kept, so the history is not checked again on each call.

```text
customer.txt:    Invoice 2041 goes to jane.doe@example.com. The staging database password is hunter22.
the model reads: Invoice 2041 goes to [EMAIL]. The staging database password is [CREDENTIAL].
```

Flag: `--patronus-privacy pii` (default `pii,dlp`).

Runs on your CPU with [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core);
nothing is sent anywhere. If the check fails, the text is withheld.

```bash
pi install npm:@patronus-protect/pi-privacy
```

More, with the other two packages, speed and limits: [Patronus for Pi](https://github.com/patronus-protect/patronus-security/tree/main/integrations/pi).
