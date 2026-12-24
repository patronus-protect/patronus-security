// SPDX-License-Identifier: MIT
// What OpenCode 2 keeps in its history: attached files and answers (../../common/opencode.ts, checkMessages2).
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, inline } from "../../../common/testing.ts";
import { openCode2 } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
mock.module("../src/shared/worker.ts", inline((await import("../src/shared/guard.ts")).Guard));
const { default: moderation } = await import("../src/index.ts");

const REQUESTS = ["session.context", "session.compaction", "session.generate", "session.title"];
const message = (role: string, ...texts: string[]) => ({ role, content: [...texts.map((text) => ({ type: "text", text })), { type: "media" }] });
const BLOCKED = "Patronus Moderation blocked this message (toxic_language). It was not sent to the model.";
const REMOVED = "Patronus Moderation removed this answer (toxic_language).";

for (const hook of REQUESTS) {
  test(`${hook}: an attached file and an answer are withheld, the rest stays`, async () => {
    const { emit } = await openCode2(moderation);
    const messages = [message("user", "Look at @a", "Attached file: TOXIC"), message("assistant", "Fine.", "TOXIC you"), message("tool", "TOXIC")];
    const want = [message("user", "Look at @a", BLOCKED), message("assistant", "Fine.", REMOVED), message("tool", "TOXIC")];
    assert.deepEqual((await emit(hook, { messages })).messages, want);
    assert.deepEqual((await emit(hook, { messages: want })).messages, want);
  });
}

for (const [text, note] of [["TOXIC you", REMOVED], ["Done.", undefined]]) {
  test(`the user ${note ? "sees the note below" : "sees no note below"} the answer "${text}", once the session is idle`, async () => {
    const { emit, idle, shown } = await openCode2(moderation, {}, undefined, [{ type: "user" }, { type: "assistant", content: [{ type: "text", text }] }]);
    await emit("session.experimental.idle", { sessionID: "s" });
    assert.deepEqual(shown, []);
    await idle("s");
    assert.deepEqual(shown, note ? [{ sessionID: "s", text: note, description: note, resume: false }] : []);
    await idle("s");
    assert.equal(shown.length, note ? 1 : 0);
  });
}

test("the same toxic answer in two sessions is noted in both", async () => {
  const { emit, idle, shown } = await openCode2(moderation, {}, undefined, [{ type: "assistant", content: [{ type: "text", text: "TOXIC you" }] }]);
  for (const sessionID of ["a", "b"]) {
    await emit("session.experimental.idle", { sessionID });
    await idle(sessionID);
  }
  assert.deepEqual(shown.map((note: any) => [note.sessionID, note.text]), [["a", REMOVED], ["b", REMOVED]]);
});

test("the user sees the note about an attached file, once", async () => {
  const { emit, idle, shown } = await openCode2(moderation);
  for (let request = 0; request < 2; request++) {
    await emit("session.context", { sessionID: "s", messages: [message("user", "Attached file: TOXIC")] });
    await idle("s");
  }
  assert.deepEqual(shown, [{ sessionID: "s", text: BLOCKED, description: BLOCKED, resume: false }]);
});
