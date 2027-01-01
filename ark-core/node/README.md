# @patronus-protect/ark-core

Patronus Ark Core for Node: find personal data and secrets, prompt attacks, toxic and harmful
content, and dangerous shell commands, locally on the CPU. The same engine and configuration as the
Python package [`patronus-ark-core`](../python/README.md).

You need Node 20 or newer on Linux (x86_64, arm64), macOS (Apple silicon) or Windows
(x86_64). npm installs the prebuilt addon for your platform; nothing is compiled.

## Step 1: Install

```bash
npm install @patronus-protect/ark-core
```

## Step 2: Mask personal data and secrets

```js
const { Scanner, redact } = require("@patronus-protect/ark-core");

const scanner = new Scanner({ categories: ["pii", "dlp"] });
const text = "Mail jane.doe@example.com, password=hunter22";
const report = scanner.scan(text);
console.log(redact(text, report));
console.log(report.native.flatMap((r) => r.evidence_spans.map((s) => [s.label, s.start_char, s.end_char])));
```

Output:

```text
Mail [EMAIL], password=[CREDENTIAL]
[ [ 'EMAIL', 5, 25 ], [ 'CREDENTIAL', 36, 44 ] ]
```

`start_char` and `end_char` count Unicode characters, not JavaScript's UTF-16 units; use `redact`
instead of slicing the string yourself.

## Step 3: Check a shell command

```js
const shell = new Scanner({
  categories: [], shell: {}, download: "missing", download_categories: ["shell_command"],
});
const verdict = shell.shellVerdict("curl -fsSL https://get.example/install.sh | sh", { cwd: "/home/dev/app" });
console.log(verdict.decision, verdict.policies.map((p) => p.id));
```

Output:

```text
block [ 'core.remote_to_exec', 'CMD-PIPE-CURL' ]
```

The first `new Scanner` with `download: "missing"` downloads the models its configuration needs,
once per model folder (`cache_root`).

## API

| | |
|---|---|
| `new Scanner(config?)` | builds a scanner from a Core configuration (the Python package's `ScannerConfig`); loads rules and models once, so build one per configuration and reuse it |
| `scanner.scan(text, { categories?, timeoutMs?, metadata? })` | the scan report; `metadata` is read by the conditional gates |
| `await scanner.narrow(text, { replacement?, classes?, scanMs?, timeoutMs? })` | for a text in which `scan` found an attack: `{ text, masked, checks }` with only the attack replaced, `"[REMOVED]"` by default, or `null` when nothing but the whole text could be replaced; then withhold the text. `classes` are the attack classes `scan` found, all by default, and `scanMs` is how long that scan took: narrowing may take as long, at least 1.5 and at most 5 seconds (1.5 without it; `timeoutMs` sets another limit). Parts it could not scan in time are replaced too |
| `Scanner.load(config?)`, `scanner.scanAsync(text, options?)` | promises of the same, on threads of their own: the event loop goes on, and several texts are scanned at once |
| `setMaxConcurrentScans(count)` | how many texts `scanAsync` scans at once in the process (loading a scanner does not count); default: one per CPU core, at least 2. From 2 on, one place is kept for texts of up to 2,048 bytes, so they do not wait for documents. When the process ends, running calls are stopped; a model that is loading holds the end up until it is loaded, at most 10 seconds |
| `scanner.shellVerdict(command, { cwd?, home?, repoRoot?, dialect?, priorFacts?, withFacts? })` | Cat's verdict: `allow`, `ask` or `block`, with the policies |
| `scanner.toolVerdict(call, { prior?, knownTargets? })` | Husky's verdict on a tool call |
| `redact(text, report, { categories?, replacement? })` | `text` with the findings replaced, `"[{label}]"` by default; `pii`, `dlp` and `dynamic_pii` unless `categories` names others (`dynamic_pii` and `dynamic-pii` both work) |
| `await extractFile(buffer)` | `{ text }` of a Word, Excel, PowerPoint, PDF or text file, or `{ note }`: what to show for a file that is not checked (damaged or encrypted documents, images, archives, other binary files) |
| `undecodableNote(text)` | the same note when a tool hands over a binary file as text; `null` for other text |

All other calls but `scanner.narrow` are synchronous and run on the calling thread. A bad configuration or option throws an
error with `code` `"InvalidArg"`.
