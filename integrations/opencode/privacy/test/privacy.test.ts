// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE } from "../../../common/testing.ts";
import { openCode1, openCode2 } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: privacy } = await import("../src/index.ts");

const TRANSFORM = "experimental.chat.messages.transform";
const REQUESTS = ["session.context", "session.compaction", "session.generate", "session.title"];
const CASES = [["Mail jane@x.io", "Mail [EMAIL]"],
  ["BOOM jane@x.io", "Patronus Privacy could not check this (scanner failed), so it was withheld."]];

const one = (text: string) => [
  { info: { id: "jane@x.io" }, parts: [{ id: "jane@x.io", type: "text", text }, { type: "reasoning", text }, { type: "file", url: "data:jane@x.io", filename: text }] },
  { info: {}, parts: [{ type: "tool", callID: "1", state: { status: "completed", input: { command: text, env: [{ to: text }], timeout: 5 }, output: text } },
    { type: "tool", callID: "2", state: { status: "error", input: {}, error: text } }, { type: "subtask", prompt: text, description: text }] },
];
const two = (text: string) => [
  { role: "user", metadata: { keep: "jane@x.io" }, content: [{ type: "text", text }, { type: "media", media: { source: { type: "base64", data: "jane@x.io" } } }] },
  { role: "assistant", content: [{ type: "reasoning", text, native: { sig: "jane@x.io" } }, { type: "tool-call", id: "jane@x.io", name: "read", input: { path: text } }] },
  { role: "tool", content: [{ type: "tool-result", id: "1", name: "read", result: { type: "text", value: text } },
    { type: "tool-result", id: "2", name: "read", result: { type: "json", value: { a: [text] } } },
    { type: "tool-result", id: "3", name: "read", result: { type: "content", value: [{ type: "text", text }, { type: "file", source: { data: "jane@x.io" } }] } }] },
];

for (const [text, want] of CASES) {
  test(`OpenCode 1: every text of a request is masked, ids and files stay: ${text}`, async () => {
    const { emit } = await openCode1(privacy);
    assert.deepEqual((await emit(TRANSFORM, {}, { messages: one(text) })).messages, one(want));
  });
  for (const hook of REQUESTS) {
    test(`OpenCode 2, ${hook}: every text is masked, ids, provider data and images stay: ${text}`, async () => {
      const { emit } = await openCode2(privacy);
      assert.deepEqual((await emit(hook, { messages: two(text) })).messages, two(want));
    });
  }
}

test("the session's own parts stay as they are", async () => {
  const session = one("Mail jane@x.io");
  const { emit } = await openCode1(privacy);
  await emit(TRANSFORM, {}, { messages: session.map((m) => ({ ...m })) });
  assert.deepEqual(session, one("Mail jane@x.io"));
});

test("a failed check is shown to the user in OpenCode 1", async () => {
  const { emit, notes } = await openCode1(privacy);
  await emit(TRANSFORM, {}, { messages: one("BOOM") });
  assert.deepEqual(notes, ["Patronus Privacy could not check this (scanner failed), so it was withheld."]);
});
