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
| `cuts` | security | `"fast"` | how many texts go to Wolf: `fast` the fewest, so it is quick but misses most attacks; `wolf` all unclear ones; `wolf_hard` fewer than `wolf` at more false alarms |
| `threads`, `parallel_windows` | security, moderation | `1`, `False` | ONNX threads per model run; whether Wolf or Tiger Guard reads the parts of a long text side by side. Faster, on more cores |
| `on_error` | all hooks | `block` | what happens when a check fails |
| `model_dir`, `download` | security, moderation, shell | Core's folder, `"missing"` | where models live; `"never"` for machines without internet |
| `arguments`, `tools`, `on_ask`, `cwd` | shell hook | `command`/`cmd`/`script`, all tools, `block`, none | which tool calls are commands, and how to treat Cat's `ask` |
| `scanner_config` | all | `None` | Ark Core configuration keys laid over the defaults; see [Fine-tune detection](#step-4-fine-tune-detection) |
| `timeout_ms` | all but the shell hook | `None` (no limit) | time limit per scan in milliseconds; a slower scan fails, and a hook then follows `on_error` |

For an offline machine, copy a model folder from a machine that ran `warm_up()` once and set
`model_dir=<folder>, download="never"`. `warm_up()` then fails at once if a model is missing,
instead of at the first message.

Hooks and components with the same settings in one process share one scanner and its loaded
models.

## Step 4: Fine-tune detection

The settings above cover the usual choices. Everything else Ark Core can do, such as the thresholds of
the L1 models, Wolf's threshold, the scoring mode of the personal-data rules or how long texts are
read, you set with `scanner_config`. It takes the same keys as a Core `Scanner` and lays them
over the configuration the hook or component builds from its other settings:

- a mapping merges into the mapping of the same key, key by key,
- `None` removes a key,
- any other value replaces the one there.

The running example: the L1 model clears most texts on its own, and Wolf Defender Edge never sees
them. You want Wolf to look at more of the unclear injection cases.

1. Find the key. All Core keys are in the
   [configuration reference](../../docs/reference/configuration.md).
   Here it is `clear_threshold` of the injection L1 model: texts that score at or below it are
   cleared at L1. A lower value clears fewer texts, so more go to Wolf
   ([How much goes to Wolf](../../docs/concepts/layered-scanning.md#how-much-goes-to-wolf) shows
   the effect).

2. Pass it as `scanner_config`. The same argument works on every hook and component:

   ```python
   from haystack_integrations.components.routers.patronus_security import PatronusSecurityTextRouter

   router = PatronusSecurityTextRouter(
       scanner_config={"cascade": {"modules": {"injection": {"l1_model": {"clear_threshold": -2.0}}}}},
   )
   print(router.detector.config["cascade"]["modules"]["injection"]["l1_model"])
   ```

   Output:

   ```text
   {'builtin': 'instruction_injection', 'clear_threshold': -2.0}
   ```

   The built-in model stays; only the cut changes. The other classes keep their defaults.

3. Set a time limit if you need one. `timeout_ms=200` makes each scan fail after 200 ms. The
   routers and cleaners then raise `TimeoutError`; a hook treats it as a failed check and follows
   `on_error`. The shell hook has no time limit: Core's shell check takes none.

`scanner_config` and `timeout_ms` are saved with the pipeline like every other setting.

## Step 5: Update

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

## Compared with Haystack's current options

[COMPARISON.md](COMPARISON.md) measures the three packages against Haystack's prompt-injection
routers, Llama Guard 3 1B through `LLMMessagesRouter`, `presidio-haystack` and `aicordon-haystack`,
on our data sets and on theirs, with latency. In short: more prompt injection caught at 0.6 % false
alarms and about 100 times faster; personal data F1 85.6 against 73.1 on Presidio's own data; Llama
Guard catches more harmful content, at 17.5 % false alarms. The prompt-injection numbers are for
`cuts="wolf"`; the default `fast` catches far fewer.
