# Changelog

## 0.1.3

- Requires Ark Core 0.2.3 or newer.
- Orca Sonar Commander (about 16 MB) tells the built-in injection model what kind of text it reads. On by default with Wolf.

## 0.1.2

- Requires Ark Core 0.2.2 or newer.

## 0.1.1

- Requires Ark Core 0.2.0 or newer.
- New settings `cuts` (how many texts go to Wolf Defender Edge), `threads` and `parallel_windows`.
- **Changed default:** `cuts="fast"`. Fewer texts go to Wolf: faster, fewer false alarms, but it catches far fewer
  prompt injections. Set `cuts="wolf"` for the detection of 0.1.0.

## 0.1.0 (unreleased)

- First version: `PatronusSecurityTextRouter`, `PatronusSecurityDocumentRouter`, `PatronusSecurityHook`
  and `PatronusShellHook`.
