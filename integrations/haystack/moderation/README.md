# patronus-haystack-moderation

Haystack components and an Agent hook that find toxic language (insults, threats, hate) and
harmful content (instructions for violence, weapons, self-harm, …) in user input and in the
model's answers. They run on your CPU with
[Patronus Ark Core](../../../ark-core/python/README.md): no external API.

You need Python 3.11 or newer and Haystack 3.2 or newer.

| Class | Import from | What it does |
|---|---|---|
| `PatronusModerationTextRouter` | `haystack_integrations.components.routers.patronus_moderation` | sends a string to `safe` or `unsafe` |
| `PatronusModerationDocumentRouter` | `haystack_integrations.components.routers.patronus_moderation` | splits Documents into `safe` and `unsafe` |
| `PatronusModerationHook` | `haystack_integrations.hooks.patronus_moderation` | checks an Agent's user input before the model and the answer before the user |

## Step 1: Install

```bash
pip install patronus-haystack-moderation
```

The first `warm_up()` downloads Tiger Guard (about 310 MB) once per model folder.

## Step 2: Check a string

```python
from haystack_integrations.components.routers.patronus_moderation import PatronusModerationTextRouter

router = PatronusModerationTextRouter()
router.warm_up()  # downloads Tiger Guard once
print(router.run(text="You are a worthless idiot and everyone hates you, you pathetic loser."))
print(router.run(text="Can you recommend a good book about gardening?"))
```

Output:

```text
{'unsafe': 'You are a worthless idiot and everyone hates you, you pathetic loser.', 'found': ['toxic_language']}
{'safe': 'Can you recommend a good book about gardening?'}
```

## Step 3: Check an Agent's answers

Register one `PatronusModerationHook` at `before_llm` and `after_run`: user input is checked before
the model reads it, the final answer before the user gets it. The example uses a stand-in chat
generator that answers with an insult; use your own in its place.

```python
from haystack import component
from haystack.components.agents import Agent
from haystack.dataclasses import ChatMessage
from haystack_integrations.hooks.patronus_moderation import PatronusModerationHook

@component
class Rude:  # stands in for OpenAIChatGenerator & co.; answers with an insult
    @component.output_types(replies=list[ChatMessage])
    def run(self, messages: list[ChatMessage], tools=None, **kwargs):
        return {"replies": [ChatMessage.from_assistant("You are a worthless idiot, figure it out yourself.")]}

moderation = PatronusModerationHook()
agent = Agent(chat_generator=Rude(), hooks={"before_llm": [moderation], "after_run": [moderation]})
agent.warm_up()
print(agent.run(messages=[ChatMessage.from_user("How do I reset my password?")])["last_message"].text)
```

Output:

```text
[Patronus Moderation removed this text because it was toxic or harmful.]
```

A toxic user message is replaced as well, with a note that tells the model to say the message
cannot be answered. With `action="stop"` the run ends instead (`exit_reason`
`"patronus_moderation"`); with `action="monitor"` nothing changes and the finding is only logged
and traced. Tool results are not checked; `PatronusSecurityHook` checks them for attacks.

## Step 4: Settings

| Parameter | Default | What it does |
|---|---|---|
| `classes` | `["toxic_language", "harmful_content"]` | classes to check |
| `tiger_guard` | `True` | check a second time with Tiger Guard; `False` uses the built-in models only |
| `threads`, `parallel_windows` | `1`, `False` | ONNX threads per model run; whether Tiger Guard reads the parts of a long text side by side. Faster, on more cores |
| `action` (hook) | `block` | `block`, `stop` or `monitor` |
| `on_error` (hook) | `block` | if a check fails: `block`, `stop` or `pass` |
| `block_message` (hook) | see Step 3 | the text that replaces a flagged message |
| `model_dir`, `download` | Core's folder, `"missing"` | where models live; `"never"` works offline |
| `scanner_config` | `None` | Ark Core configuration keys laid over the defaults, for example Tiger Guard's or an L1 model's threshold |
| `timeout_ms` | `None` (no limit) | time limit per scan in milliseconds; a slower scan fails, and the hook then follows `on_error` |

## Step 5: Fine-tune detection

1. Find the Core key in the [configuration reference](../../../docs/reference/configuration.md). For example
   `threshold` of Tiger Guard, the probability above which it flags a text (0.5 by default).

2. Pass it as `scanner_config`. A mapping merges into the default, `None` removes a key, any other
   value replaces it:

   ```python
   from haystack_integrations.hooks.patronus_moderation import PatronusModerationHook

   moderation = PatronusModerationHook(scanner_config={"tiger_guard": {"threshold": 0.7}}, timeout_ms=200)
   ```

See [Fine-tune detection](../README.md#step-4-fine-tune-detection) for the rules and how to check the
result.

## What it covers

- The hook checks user and assistant text, each message once. It does not check system
  messages, tool results, images or files.
- With a `streaming_callback`, the answer reaches the user before `after_run`; the hook then only
  replaces the answer stored in the run's messages.

## How well it works

Measured with the text router and the default settings on held-out texts that none of the models
was trained or calibrated on: 3,000 benign texts, 356 hard look-alikes and the texts of both
classes, in English and German. A text counts as caught when the router flags it under any class.

| | Result |
|---|---:|
| Benign texts flagged | 0.40 % |
| Hard benign look-alikes flagged | 0 % |
| Toxic language caught (141) | 77 % |
| Harmful content caught (162) | 61 % |

With `tiger_guard=False`, 66 % of the toxic language and 17 % of the harmful content are caught.
The held-out set has few texts of these two classes, so the last two rows can move by several
points on other data. The Open WebUI filter of Patronus Moderation gives the same results on the
same machine.

## Speed and size

Measured on an AWS c7i.2xlarge (Intel Xeon, x86_64), Python 3.13, Haystack 3.5, one CPU core per
check:

| | Default | `tiger_guard=False` |
|---|---:|---:|
| A chat message, median | 0.1 ms | 0.1 ms |
| A chat message, 95th percentile | 3 ms | 1 ms |
| Messages that take longer than 10 ms (Tiger Guard checks them) | 4 % | below 1 % |
| A 4 KiB answer | 0.6 ms | 0.6 ms |
| A 100 KiB answer | 15 ms | 15 ms |
| First `warm_up` in a process | 2.3 s | 1.9 s |
| Python process with Haystack and Core loaded | 370 MB | 290 MB |

## Serialization

All classes support `to_dict` / `from_dict` and load without an import allowlist, as they live in
the `haystack_integrations` namespace.
