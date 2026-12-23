# Patronus filters for Open WebUI

Three filters for Open WebUI 0.14 or newer. Each one installs on its own and runs on your Open
WebUI server's CPU with [Patronus Ark Core](../../ark-core/python/README.md): no external API.

| Filter | What it does | Priority |
|---|---|---:|
| [Patronus Security](security/README.md) | stops prompt injection, jailbreaks, prompt extraction and tool poisoning | `0` |
| [Patronus Moderation](moderation/README.md) | stops toxic language and harmful content, removes found answers | `1` |
| [Patronus Privacy & DLP](privacy/README.md) | masks personal data and secrets before the chat model sees them | `2` |

## Using all three together

1. Install them one after the other as their READMEs describe, switch each one **on** and make
   it **Global**.
2. Keep the default `priority` valves. Open WebUI runs filters lowest first: Security and
   Moderation read the message as written, on your server, and Privacy masks it last, before the
   chat model sees it. In the other order, a masked secret such as `'[CREDENTIAL]'` reads like a
   request for secrets, and Security blocks ordinary messages. If you saved the valves of an
   earlier version, set the priorities to these values by hand.
3. Keep `model_dir` empty in all of them. They then share one model folder, `patronus-models`
   in Open WebUI's data folder, and the parts the models have in common (the tokenizer) are stored
   once.

Each filter decides on its own. When one blocks a request, Open WebUI stops there and shows its
message; the filters after it do not run.

Together, with the default valves and the models loaded, the three filters need about 450 MB of
memory, and 300 MB of models on disk. The time per message is the sum of the three filters' times
in their READMEs; most messages need a few milliseconds in all.

## Fine-tune detection

The valves cover the common choices. For everything else, each filter has a `scanner_config`
valve: a JSON object of [Patronus Ark Core configuration keys](../../docs/reference/configuration.md)
that the filter lays over its own defaults. An object merges into the filter's object of the same
name, `null` removes a key, and any other value replaces the default. Empty means no changes.

For example, this value in Patronus Security sets the threshold of Wolf Defender Edge to 0.7; a
higher threshold reports fewer unclear cases as injection:

```json
{"wolf": {"threshold": 0.7}}
```

The same way you can set the thresholds of a class (`cascade.modules.<class>`), stop at L1
(`max_level`), pick the personal data and secrets modes (`pii_mode`, `dlp_mode`) or switch single
rules on or off (`rules`). If the value is not a JSON object, or Core does not accept a key, the
filter stops every chat with a message that names the problem until you fix or empty the value.

Each filter also has a `timeout_ms` valve: the longest time, in milliseconds, it may take to check
one text. Past it, the request stops with an error instead of reaching the model. `0`, the
default, means no limit.

## Update

Each filter tells admins once when a newer version of it is published, and its README describes
how to update it. Update all three to their newest versions together: they are tested together.
