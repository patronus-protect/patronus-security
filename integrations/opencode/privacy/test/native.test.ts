// SPDX-License-Identifier: MIT
// With the real Ark Core; only the test with mGLiNERx downloads a model.
import assert from "node:assert/strict";
import { test } from "node:test";

import { same } from "../../../common/testing.ts";
import { openCode2 } from "../../common/testing.ts";
import privacy from "../src/index.ts";

for (const [options, want] of [[{}, "Mail [EMAIL_x], password=[CREDENTIAL_x]"], [{ classes: ["dlp"] }, "Mail jane.doe@example.com, password=[CREDENTIAL_x]"]] as const) {
  test(`Ark Core masks a tool result with the options ${JSON.stringify(options)}`, async () => {
    const { emit } = await openCode2(privacy, options);
    const result = { type: "text", value: "Mail jane.doe@example.com, password=hunter22" };
    const { messages } = await emit("session.context", { system: [], messages: [{ role: "tool", content: [{ type: "tool-result", result }] }] });
    assert.equal(same(messages[0].content[0].result.value), want);
  });
}

const models = process.env.PATRONUS_TEST_MODELS;
for (const dynamicExperts of [[], ["A"]]) {
  test(`mGLiNERx masks what a label names, experts ${JSON.stringify(dynamicExperts)}`, { skip: !models && "downloads mGLiNERx: set PATRONUS_TEST_MODELS" }, async () => {
    process.env.PATRONUS_MODEL_DIR = models;
    const { emit } = await openCode2(privacy, { dynamicLabels: ["person"], dynamicExperts });
    const text = "Jane Doe lives in Springfield, mail jane.doe@example.com";
    const { messages } = await emit("session.context", { system: [], messages: [{ role: "user", content: [{ type: "text", text }] }] });
    assert.equal(same(messages[0].content[0].text), "[PERSON_x] lives in Springfield, mail [EMAIL_x]");
  });
}
