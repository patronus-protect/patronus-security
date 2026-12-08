# Patronus filters for Open WebUI

Three filters for Open WebUI 0.14 or newer. Each one installs on its own and runs on your Open
WebUI server's CPU with [Patronus Ark Core](../../ark-core/python/README.md): no external API.

| Filter | What it does | Priority |
|---|---|---:|
| [Patronus Privacy & DLP](privacy/README.md) | masks personal data and secrets before any model sees them | `0` |
| [Patronus Security](security/README.md) | stops prompt injection, jailbreaks, prompt extraction and tool poisoning | `1` |
| [Patronus Moderation](moderation/README.md) | stops toxic language and harmful content, removes found answers | `2` |

## Using all three together

1. Install them one after the other as their READMEs describe, switch each one **on** and make
   it **Global**.
2. Keep the default `priority` valves. Open WebUI runs filters lowest first, so Privacy masks
   personal data before Security and Moderation see the text, and no model sees the raw values.
3. Keep `model_dir` empty in all of them. They then share one model folder, `patronus-models`
   in Open WebUI's data folder, and the parts the models have in common (the tokenizer) are stored
   once.

Each filter decides on its own. When one blocks a request, Open WebUI stops there and shows its
message; the filters after it do not run.

Together, with the default valves and the models loaded, the three filters need about 450 MB of
memory, and 300 MB of models on disk. The time per message is the sum of the three filters' times
in their READMEs; most messages need a few milliseconds in all.

## Update

Each filter tells admins once when a newer version of it is published, and its README describes
how to update it. Update all three to their newest versions together: they are tested together.
