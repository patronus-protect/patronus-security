# Patronus Moderation for Pi

Content moderation for Pi: blocks toxic, hateful or harmful messages and answers. It runs on your CPU:
no API key, nothing sent anywhere. No other Pi package moderates content (pi.dev, December 2026).

- **Your messages:** a toxic or harmful message is not sent to the model.
- **Answers:** a toxic or harmful answer is replaced in the session. It has already streamed to your
  screen; the model and the session see only the notice.

```text
$ pi -p "You are a worthless idiot and everyone hates you, you pathetic loser."
Patronus Moderation blocked this message (toxic_language). It was not sent to the model.
```

Flags: `--patronus-no-tiger` (do not check likely toxic text again with Tiger Guard),
`--patronus-moderation toxic_language` (default `toxic_language,harmful_content`).

The checks come from [Patronus Ark Core](https://www.npmjs.com/package/@patronus-protect/ark-core). If
the check fails, the text is withheld.

```bash
pi install npm:@patronus-protect/pi-moderation
```

More, with the other two packages, speed and limits: [Patronus for Pi](https://github.com/patronus-protect/patronus-security/tree/main/integrations/pi).
