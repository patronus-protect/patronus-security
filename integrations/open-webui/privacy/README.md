# Patronus Privacy & DLP for Open WebUI

This filter finds personal data (e-mail addresses, phone numbers, IBANs, ids, …) and secrets
(passwords, API keys, tokens, connection strings, …) in a chat and masks them before any model
sees them. It runs on your Open WebUI server's CPU with
[Patronus Ark Core](../../../ark-core/python/README.md): no external API, no model download.

You need Open WebUI 0.14 or newer and admin rights.

## Step 1: Install the filter

1. In Open WebUI open **Admin Panel → Functions** and click **+** (or **Import** and pick
   `patronus_privacy.py` from a release).
2. Paste the content of [`patronus_privacy.py`](patronus_privacy.py) and save.
   Open WebUI installs `patronus-ark-core` from the `requirements` line on first load.
3. Switch the function **on**, and in its **⋯** menu choose **Global** so it runs for every
   model. (Or add it to single models under **Workspace → Models → Filters**.)

## Step 2: Try it

Send this message in a chat:

```text
My e-mail is jane.doe@example.com, the deploy password is 'Kx7#pLm2-vQ9z'.
```

The model receives:

```text
My e-mail is [EMAIL], the deploy password is '[CREDENTIAL]'.
```

and a notice says `Patronus Privacy masked 2 finding(s) in the request: CREDENTIAL, EMAIL`.
The notice names the kinds of findings, never their values.

## Step 3: Choose what happens to findings

Open the filter's **Valves** (gear icon):

| Valve | Default | What it does |
|---|---|---|
| `mode` | `redact` | `redact` masks findings; `block` refuses the request with the kinds found; `monitor` lets the text through and only reports |
| `pii` / `dlp` | on | personal data / secrets |
| `scan_output` | on | mask the saved chat once the answer is complete |
| `replacement` | `[{label}]` | what a finding becomes; `{label}` is its kind |
| `notify` | on | show a notice when something was found |
| `priority` | `0` | order among filters, lowest first; keep Privacy first |

## What the filter covers

| Where | Hook | Guarantee |
|---|---|---|
| Your message | `request` | masked or blocked **before** the model sees it |
| Text of uploaded files and knowledge (RAG) | `request` | masked or blocked before the model sees it |
| Tool results in a tool loop | `request` (before every model call) | masked or blocked before the model sees them |
| API calls to `/api/chat/completions` | `request` | same as the chat |
| The model's answer | `outlet` (once it is complete) | the **saved** chat is masked: history, exports, shared chats and the context of the next message. The streamed answer was already on screen. |

Limits you should know:

- Open WebUI keeps the unmasked text of a message it changed in `outlet` as `originalContent`
  in its database. The masking in `outlet` protects what users and later model calls see, not
  the database itself.
- Uploaded files are stored and indexed unmasked; only what reaches the model is masked.

## Offline servers

If Open WebUI runs with `OFFLINE_MODE` or `ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS=False`,
it installs nothing. Install the package yourself in the Open WebUI environment first:

```bash
pip install "patronus-ark-core>=0.1.21"
```

## Cost

The filter runs the Ark Core rules only, no model: a short chat message takes well under a
millisecond, and the filter loads no model files. Each text is scanned once; in a tool loop only
new messages are scanned again.

## Common errors

- **`No module named 'patronus_ark_core'`** when saving the function: pip installation is off
  (see *Offline servers*).
- **Nothing is masked:** the filter is not active or not global, or a filter with a lower
  `priority` already changed the text.
