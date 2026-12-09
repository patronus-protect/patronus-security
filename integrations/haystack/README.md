# Patronus for Haystack

Three packages protect Haystack pipelines and Agents with
[Patronus Ark Core](../../ark-core/python/README.md). Everything runs on your CPU; no text leaves
the machine.

| Package | Finds | Components | Agent hooks |
|---|---|---|---|
| [`patronus-haystack-privacy`](privacy/README.md) | personal data and secrets | text and document cleaners, entity extractor | `PatronusPrivacyHook` |
| [`patronus-haystack-security`](security/README.md) | prompt attacks; dangerous shell commands | text and document routers | `PatronusSecurityHook`, `PatronusShellHook` |
| [`patronus-haystack-moderation`](moderation/README.md) | toxic language and harmful content | text and document routers | `PatronusModerationHook` |

Install only the packages you need. Each one works on its own; together they share nothing but
Ark Core.

You need Python 3.11 or newer and Haystack 3.2 or newer.

## Step 1: Install all three

```bash
pip install patronus-haystack-privacy patronus-haystack-security patronus-haystack-moderation
```

## Step 2: Put every hook on one Agent

Each hook checks the messages at its points; the order inside a point is the order of the list.

```python
from haystack.components.agents import Agent
from haystack_integrations.hooks.patronus_moderation import PatronusModerationHook
from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook
from haystack_integrations.hooks.patronus_security import PatronusSecurityHook, PatronusShellHook

privacy = PatronusPrivacyHook()
security = PatronusSecurityHook()
moderation = PatronusModerationHook()
agent = Agent(
    chat_generator=chat_generator,  # OpenAIChatGenerator, OllamaChatGenerator, …
    tools=tools,
    hooks={
        "before_llm": [privacy, security, moderation],
        "after_tool": [privacy, security],
        "before_tool": [PatronusShellHook()],
        "after_run": [moderation, privacy],
    },
)
agent.warm_up()  # downloads Wolf Defender Edge, Tiger Guard and Cat's command model once
```

| Point | Hook | Checks |
|---|---|---|
| `before_llm` | privacy, security, moderation | user input and earlier answers, before the model reads them |
| `after_tool` | privacy, security | tool results, before the model reads them |
| `before_tool` | shell | shell commands the model wants to run |
| `after_run` | moderation, privacy | the final answer, before the user gets it |

List privacy first at a point: the hooks after it, the logs and the traces then only see masked
text. Each hook marks the messages it checked and checks each message once, so a long run does not
check its history again.

## Step 3: Configure

Every hook and component takes its settings as arguments. They are saved with the pipeline
(`to_dict`) and loaded with it (`Pipeline.loads`, `Agent.from_dict`).

| Setting | Where | Default | What it does |
|---|---|---|---|
| `categories` | privacy | `["pii", "dlp"]` | personal data, secrets, or both |
| `label_actions` | privacy hook | `{}` (all `redact`) | `redact`, `block` or `stop` per label |
| `classes` | security, moderation | all but `exfiltration` / both | which classes are checked |
| `action` | security, moderation, shell hooks | `block` | `block`, `stop` (end the run) or `monitor` (log only) |
| `wolf` / `tiger_guard` | security / moderation | `True` | the second, model-based check; `False` uses the built-in models only |
| `on_error` | all hooks | `block` | what happens when a check fails |
| `model_dir`, `download` | security, moderation, shell | Core's folder, `"missing"` | where models live; `"never"` for machines without internet |
| `arguments`, `tools`, `on_ask`, `cwd` | shell hook | `command`/`cmd`/`script`, all tools, `block`, none | which tool calls are commands, and how to treat Cat's `ask` |

For an offline machine, copy a model folder from a machine that ran `warm_up()` once and set
`model_dir=<folder>, download="never"`. `warm_up()` then fails at once if a model is missing,
instead of at the first message.

Hooks and components with the same settings in one process share one scanner and its loaded
models.

## Step 4: Update

```bash
pip install -U patronus-haystack-privacy patronus-haystack-security patronus-haystack-moderation
```

The packages do not check for updates themselves. Pin versions in production
(`patronus-haystack-security==0.1.0`) and update on purpose; each package has a CHANGELOG.

Pipelines and Agents you saved keep loading after an update: the tests keep a pipeline saved with
every released version and load each of them with the current code. A new setting always gets a
default, so a saved pipeline behaves as before. Updated models (Wolf Defender, Tiger Guard, Cat)
arrive with a new Ark Core release, not on their own.

## Speed and size

See each package's README for one component. Together, the four hooks add about 4 ms to an Agent
run with three tool calls (5.4 ms instead of 1.3 ms, median, built-in models only, without the
model's own time), measured on an AWS c7i.2xlarge. Wolf Defender and Tiger Guard add time only for
the few messages they check a second time.
