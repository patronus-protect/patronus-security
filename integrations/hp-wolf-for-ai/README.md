# Patronus guardrails for HP Wolf for AI

Guardrails for the agent firewall of [HP Wolf for AI](https://github.com/HPInc/wolf-for-ai), built on
[Patronus Ark Core](../../ark-core/python). They run inside the firewall on your Windows computer, on the
CPU; no text leaves it.

| Guardrail type | What it checks | Actions |
| --- | --- | --- |
| `patronus-privacy` | Personal data (`pii`) and secrets (`dlp`) | `sanitize`, `block`, `audit` |

## How it works

- The firewall builds each guardrail once when the agent starts. A wrong setting stops the firewall from
  starting, and the error names the setting.
- Every text of a message is checked: prompts, tool arguments, tool results and answers.
- With `action: sanitize`, each finding becomes `[LABEL]` (for example `[EMAIL]`) in the message that is
  forwarded. Text the provider signed, which cannot be changed safely, is blocked instead. `block` stops the
  message; `audit` only records it.
- A text seen recently is not scanned again: reports are kept in memory for an hour.
- A scan that fails or takes longer than `timeout-ms` gives the `on-unavailable` result
  (`patronus_privacy_unavailable`); an unchecked text never counts as clean.
- Records contain the reason code (`patronus_privacy_sanitized`, `patronus_privacy_detected`) and the number of
  findings per label, never the text.

## Install

Run these in PowerShell as the Windows user that runs HP Wolf for AI.

1. Install the package into HP Wolf for AI:

   ```powershell
   sail addons --install patronus-hp-wolf-for-ai
   ```

2. Copy `templates\patronus-privacy` to the `agent-firewalls` folder of your user catalog
   (`sail catalog --path` prints it).

3. Add `template/patronus-privacy` after the existing templates in your agent file
   (`.sail\<agent>.yaml`) and restart the agent.

Every setting, with its default, is in
[`templates/patronus-privacy/patronus-privacy.yaml`](templates/patronus-privacy/patronus-privacy.yaml).

## Development

`hp-sail`, the guardrail API, ships only with HP Wolf for AI and is not on PyPI. The CI workflow
(`.github/workflows/hp-wolf-for-ai.yml`) unpacks it from HP's installer and runs the tests against the real
firewall pipeline on Linux; `tests/conftest.py` stands in for `keel`, HP's Windows runtime, which the guardrail
API does not use.
