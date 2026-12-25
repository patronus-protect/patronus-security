// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, configs, inline } from "../../../common/testing.ts";
import { openClaw } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
mock.module("../src/shared/worker.ts", inline((await import("../src/shared/guard.ts")).Guard));
const { default: moderation } = await import("../src/index.ts");

for (const [prompt, note] of [["TOXIC words", "Patronus Moderation blocked this message (toxic_language)"], ["BOOM", "could not check"], ["ATTACK", ""]]) {
  test(`message "${prompt}" is ${note ? "blocked" : "sent"}`, async () => {
    const { outcome, message = "" } = await openClaw(moderation).emit("before_agent_run", { prompt });
    assert.equal(outcome, note ? "block" : "pass");
    assert.ok(message.includes(note), message);
  });
}

for (const [text, note] of [["TOXIC you", "Patronus Moderation removed this answer (toxic_language)."], ["BOOM", "Patronus Moderation could not check this (scanner failed), so it was withheld."]]) {
  test(`answer "${text}": the model has to answer again, and a chat app gets the note`, async () => {
    const { emit } = openClaw(moderation);
    assert.deepEqual(await emit("before_agent_finalize", { lastAssistantMessage: text }),
      { action: "revise", reason: "Reply with only this sentence: Patronus Moderation removed this answer." });
    assert.deepEqual(await emit("message_sending", { content: text }), { content: note });
  });
}

test("a harmless answer passes, and so does a turn without one", async () => {
  const { emit } = openClaw(moderation);
  assert.equal(await emit("before_agent_finalize", { lastAssistantMessage: "Done." }), undefined);
  assert.equal(await emit("before_agent_finalize", {}), undefined);
  assert.equal(await emit("message_sending", { content: "Done." }), undefined);
});

test("Tiger Guard is on by default and off with tigerGuard: false", async () => {
  for (const tigerGuard of [undefined, false]) {
    await openClaw(moderation, { tigerGuard }).emit("before_agent_run", { prompt: "Hello" });
    assert.equal("tiger_guard" in configs.findLast((c) => c.categories.includes("toxic_language")), tigerGuard !== false);
  }
});
