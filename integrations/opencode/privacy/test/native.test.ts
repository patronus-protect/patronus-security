// SPDX-License-Identifier: MIT
// With the real Ark Core: Privacy needs no model download.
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
