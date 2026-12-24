// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, configs, inline } from "../../../common/testing.ts";
import { openCode1, openCode2 } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
mock.module("../src/shared/worker.ts", inline((await import("../src/shared/guard.ts")).Guard));
const { default: moderation } = await import("../src/index.ts");

for (const [text, note] of [["TOXIC words", "Patronus Moderation blocked this message (toxic_language)"], ["BOOM", "could not check"], ["ATTACK now", "ATTACK now"]]) {
  test(`message "${text}" is ${note === text ? "sent" : "replaced"} in OpenCode 1 and 2`, async () => {
    const { parts } = await (await openCode1(moderation)).emit("chat.message", {}, { message: { id: "m", sessionID: "s" }, parts: [{ id: "p", type: "text", text }] });
    const { prompt } = await (await openCode2(moderation)).emit("session.prompt", { prompt: { text } });
    for (const got of [parts[0].text, prompt.text]) assert.ok(got.includes(note), got);
  });
}

for (const [text, note] of [["TOXIC words", "removed this answer (toxic_language)"], ["BOOM", "could not check"], ["Done.", "Done."]]) {
  test(`OpenCode 1: answer "${text}" becomes "${note}"`, async () => {
    const { emit } = await openCode1(moderation);
    const { text: got } = await emit("experimental.text.complete", {}, { text });
    assert.ok(got.includes(note), got);
  });
}

for (const tigerGuard of [undefined, false]) {
  test(`Tiger Guard is ${tigerGuard === false ? "off with tigerGuard: false" : "on by default"}`, async () => {
    const { emit } = await openCode1(moderation, { tigerGuard });
    await emit("experimental.text.complete", {}, { text: "hello" });
    assert.equal("tiger_guard" in configs.findLast((c) => c.categories.includes("toxic_language")), tigerGuard !== false);
  });
}
