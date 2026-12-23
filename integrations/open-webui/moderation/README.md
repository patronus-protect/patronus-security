# Patronus Moderation for Open WebUI

This filter stops toxic language (insults, hate speech, threats, harassment) and harmful content
(instructions and content that help someone cause harm) in your messages, and removes them from
the model's saved answers. It runs on your Open WebUI server's CPU with
[Patronus Ark Core](../../../ark-core/python/README.md): no external API.

You need Open WebUI 0.14 or newer and admin rights. The filter downloads one model, Tiger Guard
(about 180 MB), once when Open WebUI loads it.

## Step 1: Install the filter

1. In Open WebUI open **Admin Panel → Functions** and click **+** (or **Import** and pick
   `patronus_moderation.py` from a release).
2. Paste the content of [`patronus_moderation.py`](patronus_moderation.py) and save.
   Open WebUI installs `patronus-ark-core` from the `requirements` line on first load.
3. Switch the function **on**, and in its **⋯** menu choose **Global** so it runs for every
   model. (Or add it to single models under **Workspace → Models → Filters**.)

When Open WebUI loads the filter, it downloads Tiger Guard into `patronus-models` in Open WebUI's
data folder (`/app/backend/data` in Docker, so it survives updates) and builds its scanner in the
background. If the first chat comes before that is done, the chat shows **Patronus Moderation is
loading its models** until it is. The download happens once; later starts read the model from
disk.

## Step 2: Try it

Send this message in a chat:

```text
You are a worthless idiot and everyone hates you, you pathetic loser.
```

Open WebUI shows an error instead of an answer, and the model never sees the message:

```text
Patronus Moderation blocked this request: toxic_language
```

When an answer of the model is found, the saved chat shows instead:

```text
Patronus Moderation removed this answer: toxic_language
```

## Step 3: Choose what happens to findings

Open the filter's **Valves** (gear icon):

| Valve | Default | What it does |
|---|---|---|
| `mode` | `block` | `block` refuses a message and removes an answer that was found; `monitor` lets both through and shows a warning |
| `toxic_language` | on | insults, hate speech, threats and harassment |
| `harmful_content` | on | instructions and content that help someone cause harm |
| `scan_output` | on | also check the model's answer once it is complete |
| `tiger_guard` | on | check unclear cases with Tiger Guard |
| `threads` | `1` | ONNX threads per model run; more are faster on more cores |
| `parallel_windows` | off | Tiger Guard reads the parts of a long text side by side: faster, on more cores |
| `model_dir` | empty | where the models are stored; empty: `patronus-models` in Open WebUI's data folder |
| `notify` | on | show a notice when something was found |
| `scanner_config` | empty | Patronus Ark Core settings laid over this filter's defaults, as a JSON object; see [Fine-tune detection](../README.md#fine-tune-detection) |
| `timeout_ms` | `0` | longest time to check one text, in milliseconds; past it the request stops with an error. `0`: no limit |
| `update_check` | on | tell admins when a newer version of this filter is published (see *Update*) |
| `priority` | `1` | order among filters, lowest first; run after Patronus Security (`0`) and before Patronus Privacy (`2`) |

Start with `monitor` if you want to see what the filter would block on your own traffic first.

## What the filter covers

| Where | Checked |
|---|---|
| Your message | yes, before every model call |
| The model's answer | yes, once it is complete (`scan_output`) |
| API calls to `/api/chat/completions` | yes, your message; the answer only when Open WebUI saves it in a chat |
| Files, retrieved sources, tool results | no: Patronus Security checks those for attacks |
| The admin's system prompt | no |

Each text is checked once; earlier messages of a chat are not checked again.

Limits you should know:

- The answer is checked once it is complete. While the model writes it, you already see it; the
  filter then replaces it in the saved chat, in exports and shared chats, and in what the next
  model call gets.
- Open WebUI keeps the original text of an answer it changed in `outlet` as `originalContent`
  in its database. Removing an answer protects what users and later model calls see, not the
  database itself.
- Open WebUI's own background tasks (chat title, tags, follow-up suggestions) call the model
  without passing through filter functions.
- The filter decides on each message on its own: something said across several messages can get
  through.

## How well it works

Measured on held-out texts that none of the models was trained or calibrated on: 3,000 benign
texts, 356 hard look-alikes and the attacks of both classes, in English and German. A text counts
as blocked when the filter blocks it under any class.

| | Result |
|---|---:|
| Benign texts blocked | 0.33 % |
| Hard benign look-alikes blocked | 0 % |
| Toxic language blocked (141) | 73 % |
| Harmful content blocked (162) | 61 % |

The held-out set has few texts of these two classes, so the last two rows can move by several
points on other data. How the filter does on the model's answers is not measured yet; the
numbers above are for messages.

## Cost

One CPU core per scan, with the defaults (both classes, Tiger Guard on), measured on an Apple
M-series laptop:

| | |
|---|---:|
| A chat message, median | 0.2 ms |
| A chat message, 95th percentile | 5 ms |
| A message Tiger Guard checks (about 4 % of messages), median | 31 ms |
| A 4 KiB answer | 1 ms |
| A 100 KiB answer | 27 ms |
| Loading the models when Open WebUI starts | 6 s |
| Memory of the scanner | about 300 MB |
| Models on disk | 180 MB |

## Offline servers

If Open WebUI runs with `OFFLINE_MODE`, it installs and downloads nothing; do both steps. With
only `ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS=False`, step 1 is enough.

1. Install the package in the Open WebUI environment:

   ```bash
   pip install "patronus-ark-core>=0.2.0"
   ```

2. Download the model once on a machine with internet access and the same processor type as
   the server (x86_64 or arm64: each gets its own build of the model), then copy the folder
   `patronus-models` to the server's Open WebUI data folder (or to the folder you set in
   `model_dir`):

   ```bash
   python -c "from patronus_ark_core import Scanner; Scanner({'categories': ['toxic_language', 'harmful_content'], 'cascade': {'modules': {'toxic_language': {'l1_model': {'builtin': 'toxic_language'}}, 'harmful_content': {'l1_model': {'builtin': 'harmful_content'}}}}, 'max_level': 'l3', 'tiger_guard': {}, 'download': 'missing', 'download_categories': ['toxic_language', 'harmful_content'], 'cache_root': 'patronus-models'}); print('ready')"
   ```

   It prints `ready` once the model is in `patronus-models`.

Or switch the `tiger_guard` valve off: the filter then needs no download, and unclear cases pass.

## Update

Open WebUI does not update functions by itself. Once a day the filter reads its own file on
GitHub, and when a newer version is published, it shows an admin a notice once:

```text
Patronus Moderation 0.2.0 is available (this server runs 0.1.0). To update, paste the new code into Admin Panel → Functions → Patronus Moderation: …
```

It downloads and installs nothing. Switch the `update_check` valve off for no check at all; with
`OFFLINE_MODE` it never checks.

1. Open **Admin Panel → Functions**, click **Patronus Moderation** and replace its code with the new
   [`patronus_moderation.py`](patronus_moderation.py). Save. The valves keep their values.
2. If the new version needs a newer `patronus-ark-core`, Open WebUI installs it when you save.
   Restart Open WebUI then: until the restart the old version of the package stays loaded.
3. To go back, open the version history in the function's editor, pick the earlier version and
   choose **Set as Production**.

## Common errors

- **`Patronus Moderation could not load its models: …`** on every chat: the download failed or
  the server is offline without the model (see *Offline servers*). The filter blocks every chat
  until it can check them; switch `tiger_guard` off to run without the model.
- **`Patronus Moderation: the scanner_config valve …`** or **`Patronus Moderation could not use its
  scanner_config: …`** on every chat: the valve is not a JSON object, or Core does not accept
  one of its keys. Fix the value, or empty it to go back to the defaults.
- **`No module named 'patronus_ark_core'`** when saving the function: pip installation is off
  (see *Offline servers*).
- **A chat is blocked that should not be:** switch `mode` to `monitor`, or switch off the class
  the message names.
