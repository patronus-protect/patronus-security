// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, fakePi } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: privacy } = await import("../src/index.ts");

const messages = (text: string) => [
  { role: "user", content: text },
  { role: "assistant", content: [{ type: "text", text }, { type: "toolCall", id: "1", name: "bash", arguments: {} }] },
  { role: "toolResult", toolCallId: "1", toolName: "bash", content: [{ type: "text", text }], isError: false },
  { role: "bashExecution", command: "cat x", output: text },
];

for (const [text, want] of [
  ["Mail jane@x.io", "Mail [EMAIL]"],
  ["BOOM jane@x.io", "Patronus Privacy could not check this (scanner failed), so it was withheld."],
]) {
  test(`every message is masked before the model reads it: ${text}`, async () => {
    const { pi, emit } = fakePi();
    privacy(pi);
    const { messages: masked } = await emit("context", { messages: messages(text) });
    assert.deepEqual(masked.map((m: any) => m.output ?? (typeof m.content === "string" ? m.content : m.content[0].text)),
      [want, want, want, want]);
    assert.equal(masked[1].content[1].type, "toolCall");
  });
}

test("a context without findings is left as it is", async () => {
  const { pi, emit } = fakePi();
  privacy(pi);
  assert.equal(await emit("context", { messages: messages("git status") }), undefined);
});
