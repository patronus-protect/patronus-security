# Changelog: Patronus Privacy & DLP for Open WebUI

## [0.1.3]

- Requires Ark Core 0.2.3 or newer.
- Valves `dynamic_labels`, `dynamic_experts`, `dynamic_threshold` and `dynamic_label_thresholds`: mask
  names, addresses and whatever else you name, with the model mGLiNERx. Off by default.
- Fixed: when a scanner could not be built for another reason than a wrong value, going back to the
  earlier valves let texts pass unchecked. The filter now builds the scanner again.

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
