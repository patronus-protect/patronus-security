# Patronus guardrails for HP Wolf for AI

Guardrails for the agent firewall of [HP Wolf for AI](https://github.com/HPInc/wolf-for-ai), built on
[Patronus Ark Core](../../ark-core/python). They run inside the firewall on your Windows computer, on the
CPU; no text leaves it.

| Guardrail type | What it checks | Actions |
| --- | --- | --- |
| `patronus-privacy` | Personal data (`pii`) and secrets (`dlp`) | `sanitize`, `block`, `audit` |
| `patronus-security` | Prompt injection, jailbreaks, prompt extraction, tool poisoning (exfiltration on request) | `block`, `audit` |
| `patronus-moderation` | Toxic language and harmful content in prompts and answers | `block`, `audit` |
| `patronus-shell` | Shell commands in tool calls, checked by Cat before they run | `block`, `audit` |

## How it works

- The firewall builds each guardrail once when the agent starts. A wrong setting stops the firewall from
  starting, and the error names the setting.
- Every text of a message is checked: prompts, tool arguments, tool results and answers.
- With `action: sanitize`, each finding becomes `[LABEL]` (for example `[EMAIL]`) in the message that is
  forwarded. Text the provider signed, which cannot be changed safely, is blocked instead. `block` stops the
  message; `audit` only records it.
- `patronus-security` checks prompts and tool results with the L1 models of Ark Core. Unclear injection cases
  go to Wolf Defender Edge, a local model of about 120 MB that is downloaded when the agent first starts
  (`download: never` works offline). The agent's own system prompt is skipped; earlier answers of the model,
  tool schemas and reasoning are only recorded. Each has its own setting.
- `patronus-moderation` checks prompts and the model's answers. Unclear cases go to Tiger Guard, a local model
  that is downloaded when the agent first starts.
- `patronus-shell` checks the tool calls in the model's answer before the agent runs them, and tool calls that
  leave the micro-VM. A call counts as a shell command when one of its `arguments` (by default `command`, `cmd`
  or `script`) is a string. Cat, the shell policy engine of Ark Core, blocks for example deleting outside the
  project, piping a download into a shell or reading credentials; its command model is downloaded once.
- A text seen recently is not scanned again (all but `patronus-shell`): reports are kept in memory for an hour.
- A scan that fails or takes longer than `timeout-ms` gives the `on-unavailable` result
  (for example `patronus_privacy_unavailable`); an unchecked text never counts as clean.
- Records contain the reason code (such as `patronus_privacy_sanitized` or `patronus_security_detected`) and
  what was found (labels with counts, or classes), never the text.

## Install

Run these in PowerShell as the Windows user that runs HP Wolf for AI.

1. Install the package into HP Wolf for AI:

   ```powershell
   sail addons --install patronus-hp-wolf-for-ai
   ```

2. Copy the template of each guardrail you want, for example `templates\patronus-privacy`, to the `agent-firewalls` folder of your user catalog
   (`sail catalog --path` prints it).

3. Add the templates after the existing ones in your agent file (`.sail\<agent>.yaml`), in this order, and
   restart the agent:

   ```yaml
   agent-firewall:
     templates:
       - template/openclaw-copilot        # your agent's own template stays first
       - template/patronus-security
       - template/patronus-moderation
       - template/patronus-privacy
       - template/patronus-shell
   ```

   The firewall runs the guardrails of a pipeline in template order. Security and Moderation come before
   Privacy so that they check the text as written: masked text such as `password=[CREDENTIAL]` can look like
   an attack to them.

Every setting, with its default, is in the guardrail's template under [`templates`](templates).

## Development

`hp-sail`, the guardrail API, ships only with HP Wolf for AI and is not on PyPI. The CI workflow
(`.github/workflows/hp-wolf-for-ai.yml`) unpacks it from HP's installer and runs the tests against the real
firewall pipeline on Linux; `tests/conftest.py` stands in for `keel`, HP's Windows runtime, which the guardrail
API does not use.
