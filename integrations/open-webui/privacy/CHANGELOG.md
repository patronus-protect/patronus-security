# Changelog: Patronus Privacy & DLP for Open WebUI

## [0.1.2]

- Requires Ark Core 0.2.2 or newer.

## [0.1.1]

- Requires Ark Core 0.2.0 or newer.
- Valves `scanner_config` (Patronus Ark Core configuration keys laid over the filter's defaults,
  e.g. `{"rules": {"pii_email": false}}`) and `timeout_ms` (longest time to check one text).

## [0.1.0] - unreleased

### Added

- First version: masks or blocks personal data and secrets in user messages, uploaded file and
  knowledge text, and tool results before every model call (`request`), and masks the saved
  chat once an answer is complete (`outlet`). Modes `redact`, `block` and `monitor`; needs
  Open WebUI 0.14 or newer and `patronus-ark-core` 0.1.21 or newer.
