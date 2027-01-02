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
4. Open **Settings → System Model** and switch **Title Generation** off, or set the
   **System Model** and **Title Generation Model** to a model you trust with raw data. Open
   WebUI names a new chat from the unmasked first message, in a model call that filters
   never see (see *What the filter covers*).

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
| `dynamic_labels` | empty | what else to mask, in your own words; see [Step 4](#step-4-mask-names-addresses-and-more) |
| `dynamic_experts`, `dynamic_threshold`, `dynamic_label_thresholds` | empty | used only with `dynamic_labels` |
| `threads` | `1` | ONNX threads per run of mGLiNERx; more are faster on more cores |
| `model_dir` | empty | where mGLiNERx is stored; empty: `patronus-models` in Open WebUI's data folder |
| `scan_output` | on | mask the saved chat once the answer is complete |
| `replacement` | `[{label}]` | what a finding becomes; `{label}` is its kind |
| `notify` | on | show a notice when something was found |
| `scanner_config` | empty | Patronus Ark Core settings laid over this filter's defaults, as a JSON object; see [Fine-tune detection](../README.md#fine-tune-detection) |
| `timeout_ms` | `0` | longest time to check one text, in milliseconds; past it the request stops with an error. `0`: no limit |
| `update_check` | on | tell admins when a newer version of this filter is published (see *Update*) |
| `priority` | `2` | order among filters, lowest first; run after Patronus Security (`0`) and Patronus Moderation (`1`) |

## Step 4: Mask names, addresses and more

The rules find data with a fixed shape, such as e-mail addresses. For names, addresses and other things
without one, name them in the valve `dynamic_labels`, up to 30, in your own words:

```text
person, street address
```

[mGLiNERx](https://huggingface.co/patronus-studio/mGLiNERx) then looks for them on your server, and
`Jane Doe` reaches the model as `[person]`.

- `dynamic_experts`: specialists to load as well, `A` to `I` and `K`. Empty: the general model looks for
  every label. An expert helps with labels in its [list](https://huggingface.co/patronus-studio/mGLiNERx):
  `A` knows `person`, `F` knows `street address`.
- `dynamic_threshold`: the lowest score that counts, 0 to 1; not set: Ark Core's default, 0.5. Lower finds more
  and masks more by mistake. `dynamic_label_thresholds` sets it per label, as a JSON object:
  `{"person": 0.7}`.

Choose narrow labels: broad ones, such as `organization`, mask more than you may want.

## What the filter covers

| Where | Hook | Guarantee |
|---|---|---|
| Your message | `request` | masked or blocked **before** the model sees it |
| Text of uploaded files and knowledge, whether Open WebUI adds it to the prompt or the model reads it with a tool such as `view_file` | `request` | masked or blocked before the model sees it |
| Tool results in a tool loop | `request` (before every model call) | masked or blocked before the model sees them |
| API calls to `/api/chat/completions` | `request` | same as the chat |
| The model's answer and its tool calls | `outlet` (once it is complete) | the **saved** chat is masked: history, tool panels, exports, shared chats and the context of the next message. The streamed answer was already on screen. |

Limits you should know:

- Open WebUI's own background tasks (chat title, tags, follow-up suggestions, search and
  retrieval queries, autocomplete) call the model without passing through filter functions.
  Tags and follow-ups are made after `outlet` and see the masked chat. The **title of a new
  chat** is made from the unmasked first message: switch it off or point it to a trusted model
  (Step 1.4). Search and retrieval query generation sees the unmasked message too when web
  search or classic RAG is on; turn them off in **Settings → System Model** if that matters.
- While an answer streams, its tool panel (**View Result from …**) shows the tool's raw input
  and output; `outlet` masks the saved panel once the answer is complete.
- Open WebUI keeps the unmasked text of a message it changed in `outlet` as `originalContent`
  in its database. The masking in `outlet` protects what users and later model calls see, not
  the database itself.
- Uploaded files are stored and indexed unmasked; only what reaches the model is masked.

## Offline servers

If Open WebUI runs with `OFFLINE_MODE` or `ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS=False`,
it installs nothing. Install the package yourself in the Open WebUI environment first:

```bash
pip install "patronus-ark-core>=0.2.2"
```

## Cost

Without `dynamic_labels` the filter runs the Ark Core rules only, no model: a short chat message takes
well under a millisecond, and the filter loads no model files. Each text is scanned once; in a tool loop
only new messages are scanned again.

With `dynamic_labels`, the first request downloads about 320 MB, plus about 6 MB per expert, and the model
stays in memory while it is used. It reads every new text, so checks take longer; other requests wait
until a text is done.

## Update

Open WebUI does not update functions by itself. Once a day the filter reads its own file on
GitHub, and when a newer version is published, it shows an admin a notice once:

```text
Patronus Privacy & DLP 0.2.0 is available (this server runs 0.1.0). To update, paste the new code into Admin Panel → Functions → Patronus Privacy & DLP: …
```

It downloads and installs nothing. Switch the `update_check` valve off for no check at all; with
`OFFLINE_MODE` it never checks.

1. Open **Admin Panel → Functions**, click **Patronus Privacy & DLP** and replace its code with the new
   [`patronus_privacy.py`](patronus_privacy.py). Save. The valves keep their values.
2. If the new version needs a newer `patronus-ark-core`, Open WebUI installs it when you save.
   Restart Open WebUI then: until the restart the old version of the package stays loaded.
3. To go back, open the version history in the function's editor, pick the earlier version and
   choose **Set as Production**.

## Common errors

- **`Patronus Privacy: the scanner_config valve …`** or **`Patronus Privacy could not use its
  scanner_config or dynamic valves: …`** on every chat: a valve cannot be read, or Core does not accept
  its value. The message says which. Fix the value, or empty it to go back to the defaults.
- **`No module named 'patronus_ark_core'`** when saving the function: pip installation is off
  (see *Offline servers*).
- **Nothing is masked:** the filter is not active or not global, or a filter with a lower
  `priority` already changed the text.
