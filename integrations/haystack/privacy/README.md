# patronus-haystack-privacy

Haystack components and an Agent hook that find personal data (e-mail addresses, phone numbers,
IBANs, national ids, …) and secrets (passwords, API keys, tokens, …) and mask them before any
model sees them. They run on your CPU with
[Patronus Ark Core](../../../ark-core/python/README.md): no external API, no model download.

You need Python 3.11 or newer and Haystack 3.2 or newer.

| Class | Import from | What it does |
|---|---|---|
| `PatronusTextCleaner` | `haystack_integrations.components.preprocessors.patronus_privacy` | masks findings in strings |
| `PatronusDocumentCleaner` | `haystack_integrations.components.preprocessors.patronus_privacy` | masks findings in Document content |
| `PatronusEntityExtractor` | `haystack_integrations.components.extractors.patronus_privacy` | lists findings in `meta["entities"]` |
| `PatronusPrivacyHook` | `haystack_integrations.hooks.patronus_privacy` | masks an Agent's messages and tool results before the model reads them |

## Step 1: Install

```bash
pip install patronus-haystack-privacy
```

## Step 2: Mask a string

```python
from haystack_integrations.components.preprocessors.patronus_privacy import PatronusTextCleaner

cleaner = PatronusTextCleaner()
result = cleaner.run(texts=["My e-mail is jane.doe@example.com, the deploy password is 'Kx7#pLm2-vQ9z'."])
print(result["texts"][0])
```

Output:

```text
My e-mail is [EMAIL], the deploy password is '[CREDENTIAL]'.
```

## Step 3: Clean documents before they are stored

Put the extractor and the cleaner in front of the `DocumentWriter`, so the store and every later
prompt only hold masked text:

```python
from haystack import Document, Pipeline
from haystack.components.writers import DocumentWriter
from haystack.document_stores.in_memory import InMemoryDocumentStore
from haystack_integrations.components.extractors.patronus_privacy import PatronusEntityExtractor
from haystack_integrations.components.preprocessors.patronus_privacy import PatronusDocumentCleaner

store = InMemoryDocumentStore()
ingest = Pipeline()
ingest.add_component("find", PatronusEntityExtractor())
ingest.add_component("clean", PatronusDocumentCleaner())
ingest.add_component("write", DocumentWriter(document_store=store))
ingest.connect("find.documents", "clean.documents")
ingest.connect("clean.documents", "write.documents")

ingest.run({"find": {"documents": [
    Document(content="Ticket 4711: Jane Doe (jane.doe@example.com, +49 30 901820) cannot log in."),
]}})
for document in store.filter_documents():
    print(document.content)
    print([(e["label"], e["start"], e["end"]) for e in document.meta["entities"]])
```

Output:

```text
Ticket 4711: Jane Doe ([EMAIL], [PHONE]) cannot log in.
[('EMAIL', 23, 43), ('PHONE', 45, 58)]
```

The offsets in `meta["entities"]` point into the original content; the found text itself is not
stored. Names of people and places are not found: Privacy uses rules, not a language model.

## Step 4: Protect an Agent

Register one `PatronusPrivacyHook` at `before_llm`, `after_tool` and `after_run`. The model then
never reads a finding, neither from the user nor from a tool result, and the final answer is
checked too. The example uses a stand-in chat generator that repeats what it received; use your
own (`OpenAIChatGenerator`, `OllamaChatGenerator`, …) in its place.

```python
from haystack import component
from haystack.components.agents import Agent
from haystack.dataclasses import ChatMessage
from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook

@component
class Echo:  # stands in for OpenAIChatGenerator & co.; shows what the model receives
    @component.output_types(replies=list[ChatMessage])
    def run(self, messages: list[ChatMessage], tools=None, **kwargs):
        return {"replies": [ChatMessage.from_assistant("The model read: " + messages[-1].text)]}

privacy = PatronusPrivacyHook(label_actions={"CREDENTIAL": "block"})
agent = Agent(chat_generator=Echo(), hooks={"before_llm": [privacy], "after_tool": [privacy], "after_run": [privacy]})
agent.warm_up()

result = agent.run(messages=[ChatMessage.from_user("I am jane.doe@example.com, IBAN DE89370400440532013000.")])
print(result["last_message"].text)
result = agent.run(messages=[ChatMessage.from_user("Log in with password=hunter22")])
print(result["last_message"].text)
```

Output:

```text
The model read: I am [EMAIL], IBAN [IBAN].
The model read: [This message was removed because it contained personal data or secrets.] Found: CREDENTIAL. Do not ask for, repeat or guess these values.
```

List the hook first at each point: a hook listed before it sees unmasked messages.

## Step 5: Choose what happens to findings

Every class takes `categories` (`["pii", "dlp"]` by default). The cleaners and the hook take
`replacement` (`"[{label}]"`; `{label}` is the kind of finding). The hook also takes:

| Parameter | Default | What it does |
|---|---|---|
| `label_actions` | `{}` | action per label: `redact` masks the finding, `block` replaces the whole message and tells the model what was found, `stop` masks it and ends the run with `exit_reason` `"patronus_privacy"`; labels not listed are redacted |
| `on_error` | `block` | if a check fails: `block` the message, `stop` the run, or `pass` it unchanged |
| `block_message` | see above | the text of a blocked message |

Labels are, for example, `EMAIL`, `PHONE`, `IBAN`, `CREDITCARD`, `IP_ADDRESS`, `CREDENTIAL` and
`PAYMENT_KEY`. A message takes the strictest action among its findings.

Every class also takes `scanner_config` and `timeout_ms`, described in the next step.

## Step 6: Fine-tune detection

1. Find the Core key in the [configuration reference](../../../docs/reference/configuration.md). For example
   `pii_mode`: `"strict"`, `"balanced"` or `"recall"` for the personal-data rules.

2. Pass it as `scanner_config`. It is laid over the configuration the class builds from
   `categories`: a mapping merges into the default, `None` removes a key, any other value
   replaces it. `timeout_ms` limits each scan; a slower scan fails, the cleaners and the extractor
   then raise `TimeoutError` and the hook follows `on_error`:

   ```python
   from haystack_integrations.hooks.patronus_privacy import PatronusPrivacyHook

   privacy = PatronusPrivacyHook(scanner_config={"pii_mode": "strict"}, timeout_ms=200)
   ```

See [Fine-tune detection](../README.md#step-4-fine-tune-detection) for the rules and how to check the
result.

## Step 7: Mask names, addresses and more

The rules find data with a fixed shape, such as e-mail addresses. For names, addresses and other things
without one, every class takes `dynamic_labels`: up to 30 labels in your own words.

```python
from haystack_integrations.components.preprocessors.patronus_privacy import PatronusTextCleaner

cleaner = PatronusTextCleaner(dynamic_labels=["person", "street address"], dynamic_label_thresholds={"person": 0.7})
```

[mGLiNERx](https://huggingface.co/patronus-studio/mGLiNERx) then looks for them on your CPU, and `Jane Doe` becomes
`[person]`. Without labels it is neither downloaded nor loaded.

- `dynamic_experts`: specialists to load as well, `A` to `I` and `K`. Default none: the general model looks for
  every label. An expert helps with labels in its [list](https://huggingface.co/patronus-studio/mGLiNERx):
  `A` knows `person`, `F` knows `street address`.
- `dynamic_threshold`: the lowest score that counts, 0 to 1. Default 0.5; lower finds more and masks more by
  mistake. `dynamic_label_thresholds` sets it per label, for example `{person: 0.7}`.
- `threads`: ONNX threads per model run, default 1; more answer faster and use more cores. `model_dir` is where the
  model is stored, and `download="never"` works offline.

Choose narrow labels: broad ones, such as `organization`, mask more than you may want. `warm_up()` downloads about
320 MB, plus about 6 MB per expert, and the model stays in memory while it is used. It reads every text, so
checks take longer than with the rules alone.

## What it covers

- The hook checks user and assistant text and tool results, each message once. It does not check
  system messages, tool-call arguments, reasoning, images or files.
- With a `streaming_callback`, the answer reaches the user before `after_run`; the hook then only
  masks the answer stored in the run's messages.
- The model only sees placeholders, so tool calls it writes contain placeholders too: a tool that
  needs the real e-mail address receives `[EMAIL]`.
- Tracing records, per hook run, how many messages were checked, the action and the count of each
  label; never the texts.

## Speed and size

Measured on an AWS c7i.2xlarge (Intel Xeon, x86_64), Python 3.13, Haystack 3.5, one CPU core per
check:

| | Time |
|---|---:|
| A chat message, median | 0.1 ms |
| A chat message, 95th percentile | 0.9 ms |
| A 4 KiB document | 1.1 ms |
| A 100 KiB document | 15 ms (95th percentile 16 ms) |
| First `warm_up` in a process | 1.1 s; further components reuse the loaded rules |

The Python process grows to about 225 MB with Haystack and Core loaded.

## Serialization

All classes support `to_dict` / `from_dict`. They live in the `haystack_integrations` namespace,
which Haystack trusts, so `Pipeline.loads` and an Agent's hooks load them without an import
allowlist.
