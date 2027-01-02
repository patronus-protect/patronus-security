// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mock, test } from "node:test";

import { ARK_CORE, configs } from "../../../common/testing.ts";
import { fakePi } from "../../common/testing.ts";

// Not the folder of a Pi on this computer.
const folder = process.env.PI_CODING_AGENT_DIR = mkdtempSync(join(tmpdir(), "pi-"));
mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: moderation } = await import("../src/index.ts");

function setup() {
  const fake = fakePi();
  moderation(fake.pi);
  return fake;
}
const answer = (text: string) => ({ message: { role: "assistant", model: "m",
  content: [{ type: "text", text }, { type: "toolCall", id: "1", name: "bash", arguments: {} }] } });

for (const [text, handled] of [["TOXIC words", true], ["BOOM", true], ["ATTACK now", false]] as const) {
  test(`user message "${text}" is ${handled ? "stopped" : "sent"}`, async () => {
    assert.deepEqual(await setup().emit("input", { text }), { action: handled ? "handled" : "continue" });
  });
}

for (const [text, note] of [["TOXIC words", "removed this answer (toxic_language)"], ["BOOM", "could not check"]]) {
  test(`answer "${text}" is replaced, its tool calls kept`, async () => {
    const { message } = await setup().emit("message_end", answer(text));
    assert.ok(message.content[0].text.includes(note));
    assert.deepEqual([message.role, message.model, message.content[1].type], ["assistant", "m", "toolCall"]);
  });
}

test("a fine answer and other roles pass unchanged", async () => {
  const { emit } = setup();
  assert.equal(await emit("message_end", answer("Done.")), undefined);
  assert.equal(await emit("message_end", { message: { role: "user", content: "TOXIC" } }), undefined);
});

for (const [flags, tiger] of [[{}, true], [{ "patronus-no-tiger": true }, false]] as const) {
  test(`Tiger Guard is ${tiger ? "on by default" : "off with --patronus-no-tiger"}`, async () => {
    const { pi, emit } = fakePi(flags);
    moderation(pi);
    await emit("input", { text: "hello" });
    assert.equal("tiger_guard" in configs.findLast((c) => c.categories.includes("toxic_language")), tiger);
  });
}

test("every setting of the shared list is a flag, under its published name", () => {
  const { pi, registered } = fakePi();
  moderation(pi);
  assert.deepEqual(registered, ["patronus-moderation", "patronus-no-tiger"]);
});

test("the setup asks only about Tiger Guard, and can leave it out", async () => {
  const { answers, emit, run } = setup();
  await emit("session_start");
  answers.push("none");
  await run("patronus-setup");
  assert.deepEqual(JSON.parse(readFileSync(join(folder, "patronus.json"), "utf8")), { tigerGuard: false });
  assert.equal("tiger_guard" in configs.at(-1), false);
});
