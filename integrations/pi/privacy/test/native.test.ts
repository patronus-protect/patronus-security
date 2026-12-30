// SPDX-License-Identifier: MIT
// With the real Ark Core; only the test with mGLiNERx downloads a model.
import assert from "node:assert/strict";
import { test } from "node:test";

import { same } from "../../../common/testing.ts";
import { fakePi } from "../../common/testing.ts";
import privacy from "../src/index.ts";

test("Ark Core masks an email and a password in a tool result", async () => {
  const { pi, emit } = fakePi({ "patronus-privacy": "pii,dlp" });
  privacy(pi);
  const text = "Mail jane.doe@example.com, password=hunter22";
  const { messages } = await emit("context", { messages: [{ role: "toolResult", content: [{ type: "text", text }] }] });
  const masked = messages[0].content[0].text;
  assert.equal(same(masked), "Mail [EMAIL_x], password=[CREDENTIAL_x]");
  // The model repeats it, and it is not masked again.
  assert.equal(await emit("context", { messages: [{ role: "assistant", content: masked }] }), undefined);
});

const models = process.env.PATRONUS_TEST_MODELS;
for (const experts of ["", "A"]) {
  test(`mGLiNERx masks what a label names, experts "${experts}"`, { skip: !models && "downloads mGLiNERx: set PATRONUS_TEST_MODELS" }, async () => {
    process.env.PATRONUS_MODEL_DIR = models;
    const { pi, emit } = fakePi({ "patronus-dynamic-labels": "person", "patronus-dynamic-experts": experts });
    privacy(pi);
    const { messages } = await emit("context", { messages: [{ role: "user", content: "Jane Doe lives in Springfield, mail jane.doe@example.com" }] });
    assert.equal(same(messages[0].content), "[PERSON_x] lives in Springfield, mail [EMAIL_x]");
    // The model repeats it, and it is not masked again.
    assert.equal(await emit("context", { messages: [{ role: "assistant", content: messages[0].content }] }), undefined);
  });
}
