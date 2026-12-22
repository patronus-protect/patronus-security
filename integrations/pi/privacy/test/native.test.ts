// SPDX-License-Identifier: MIT
// With the real Ark Core: Privacy needs no model download.
import assert from "node:assert/strict";
import { test } from "node:test";

import { fakePi } from "../../common/testing.ts";
import privacy from "../src/index.ts";

test("Ark Core masks an email and a password in a tool result", async () => {
  const { pi, emit } = fakePi({ "patronus-privacy": "pii,dlp" });
  privacy(pi);
  const text = "Mail jane.doe@example.com, password=hunter22";
  const { messages } = await emit("context", { messages: [{ role: "toolResult", content: [{ type: "text", text }] }] });
  assert.equal(messages[0].content[0].text, "Mail [EMAIL], password=[CREDENTIAL]");
});
