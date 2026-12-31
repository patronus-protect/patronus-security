// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, configs, same } from "../../../common/testing.ts";
import { fakePi } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: privacy } = await import("../src/index.ts");

const messages = (text: string) => [
  { role: "user", content: text },
  { role: "assistant", content: [{ type: "text", text }, { type: "toolCall", id: "1", name: "bash", arguments: { command: text, env: [{ to: text }], timeout: 5 } }] },
  { role: "toolResult", toolCallId: "1", toolName: "bash", content: [{ type: "text", text }], isError: false },
  { role: "bashExecution", command: "cat x", output: text },
];

for (const [text, want] of [
  ["Mail jane@x.io", "Mail [EMAIL_x]"],
  ["BOOM jane@x.io", "Patronus Privacy could not check this (scanner failed), so it was withheld."],
]) {
  test(`every message is masked before the model reads it: ${text}`, async () => {
    const { pi, emit } = fakePi();
    privacy(pi);
    const { messages: masked } = same(await emit("context", { messages: messages(text) }));
    assert.deepEqual(masked.map((m: any) => m.output ?? (typeof m.content === "string" ? m.content : m.content[0].text)),
      [want, want, want, want]);
    assert.deepEqual(masked[1].content[1],
      { type: "toolCall", id: "1", name: "bash", arguments: { command: want, env: [{ to: want }], timeout: 5 } });
  });
}

test("masking the arguments of a past tool call leaves the session's own message alone", async () => {
  const { pi, emit } = fakePi();
  privacy(pi);
  const session = messages("Mail jane@x.io");
  await emit("context", { messages: session });
  assert.deepEqual(session, messages("Mail jane@x.io"));
});

for (const label of ["street address", "Gebäude", "姓名"]) {
  test(`what a label names is masked, and an edit gets it back: ${label}`, async () => {
    const { pi, emit } = fakePi({ "patronus-dynamic-labels": `${label}, city`, "patronus-dynamic-experts": "A,F",
      "patronus-dynamic-threshold": "0.6", "patronus-dynamic-label-thresholds": `${label}=0.7` });
    privacy(pi);
    const { messages: [{ content }] } = await emit("context", { messages: [{ role: "user", content: "Jane Doe, jane@x.io" }] });
    assert.match(content, /^\[[A-Z0-9_]+_[b-z]{4}\], \[EMAIL_[b-z]{4}\]$/);
    assert.deepEqual(configs.at(-1).dynamic_pii, { labels: [label, "city"], experts: ["A", "F"], threshold: 0.6, label_thresholds: { [label]: 0.7 } });
    const edit = { path: "a", content };
    await emit("tool_call", { toolName: "write", input: edit });
    assert.equal(edit.content, "Jane Doe, jane@x.io");
    // The model repeats the placeholders; they are not masked again.
    assert.equal(await emit("context", { messages: [{ role: "assistant", content }] }), undefined);
  });
}

for (const [flags, reason] of [
  [{ "patronus-dynamic-experts": "A" }, "need dynamicLabels"],
  [{ "patronus-dynamic-labels": "person", "patronus-dynamic-threshold": "high" }, "is not a number from 0 to 1"],
  [{ "patronus-dynamic-labels": "person", "patronus-dynamic-label-thresholds": "person" }, "such as person=0.7"],
] as const) {
  test(`flags that cannot be used withhold the text and say why: ${reason}`, async () => {
    const { pi, emit, notes } = fakePi(flags);
    privacy(pi);
    const { messages: [{ content }] } = await emit("context", { messages: [{ role: "user", content: "Jane Doe" }] });
    assert.match(content, new RegExp(`^Patronus Privacy could not check this .*${reason}.*withheld`));
    assert.equal(notes.length, 1);
  });
}

test("a context without findings is left as it is", async () => {
  const { pi, emit } = fakePi();
  privacy(pi);
  assert.equal(await emit("context", { messages: messages("git status") }), undefined);
});

test("a tool gets personal data back, only a file tool a secret", async () => {
  const { pi, emit } = fakePi();
  privacy(pi);
  const { messages: [{ content }] } = await emit("context", { messages: [{ role: "user", content: "Mail jane@x.io hunter22" }] });
  const edit = { path: "a", edits: [{ oldText: content, newText: `Dear ${content}` }] };
  await emit("tool_call", { toolName: "edit", input: edit });
  assert.deepEqual(edit, { path: "a", edits: [{ oldText: "Mail jane@x.io hunter22", newText: "Dear Mail jane@x.io hunter22" }] });
  for (const toolName of ["bash", "calendar_create"]) {
    const input = { text: `echo ${content}` };
    await emit("tool_call", { toolName, input });
    assert.equal(same(input.text), "echo Mail jane@x.io [CREDENTIAL_x]");
    // Pi keeps this input in the history: the model reads what it wrote.
    const { messages: [message] } = await emit("context", { messages: [{ role: "assistant", content: [{ type: "toolCall", arguments: input }] }] });
    assert.deepEqual(message.content[0].arguments, { text: `echo ${content}` });
  }
});

test("an edit with an unknown placeholder does not run", async () => {
  const { pi, emit } = fakePi();
  privacy(pi);
  const { block, reason } = await emit("tool_call", { toolName: "write", input: { path: "a", content: "Mail [EMAIL_bcdf]" } });
  assert.equal(block, true);
  assert.match(reason, /does not know the original of \[EMAIL_bcdf\]/);
});

for (const [text, want] of [["Mail jane@x.io", "Mail [EMAIL_x]"], ["BOOM", "Patronus Privacy could not check this (scanner failed), so it was withheld."]]) {
  test(`what Pi summarizes is masked, the session keeps the original: ${text}`, async () => {
    const { pi, emit } = fakePi();
    privacy(pi);
    const message = { role: "user", content: text };
    const compact = { messagesToSummarize: [message], turnPrefixMessages: [message], previousSummary: text };
    await emit("session_before_compact", { preparation: compact });
    assert.deepEqual(same(compact), { messagesToSummarize: [{ role: "user", content: want }], turnPrefixMessages: [{ role: "user", content: want }], previousSummary: want });
    const entriesToSummarize = [{ type: "message", id: "jane@x.io", message }, { type: "compaction", summary: text }];
    await emit("session_before_tree", { preparation: { entriesToSummarize } });
    assert.deepEqual(same(entriesToSummarize), [{ type: "message", id: "jane@x.io", message: { role: "user", content: want } }, { type: "compaction", summary: want }]);
    assert.equal(message.content, text);
  });
}

test("a first compaction has no summary before it", async () => {
  const { pi, emit } = fakePi();
  privacy(pi);
  const preparation = { messagesToSummarize: [], turnPrefixMessages: [], previousSummary: undefined };
  await emit("session_before_compact", { preparation });
  assert.equal(preparation.previousSummary, undefined);
});

test("every setting of the shared list is a flag, under its published name", () => {
  const { pi, registered } = fakePi();
  privacy(pi);
  assert.deepEqual(registered, ["patronus-privacy", "patronus-dynamic-labels", "patronus-dynamic-experts", "patronus-dynamic-threshold", "patronus-dynamic-label-thresholds", "patronus-restore"]);
});
