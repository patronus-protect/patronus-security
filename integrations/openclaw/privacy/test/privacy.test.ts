// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, inline, same } from "../../../common/testing.ts";
import { openClaw } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
mock.module("../src/shared/worker.ts", inline((await import("../src/shared/guard.ts")).Guard));
const { default: privacy } = await import("../src/index.ts");

const request = (text: string) => ({ model: "jane@x.io", system: [{ type: "text", text }], tools: [{ description: "jane@x.io" }],
  messages: [{ role: "user", content: text }, { role: "assistant", content: [{ type: "tool_use", id: "jane@x.io", name: "exec", input: { command: text } }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "jane@x.io", content: text }, { type: "image", source: { data: "jane@x.io" } }] }] });

test("every text of a request is masked; ids, tools and images stay, and so does OpenClaw's own copy", async () => {
  const { emit } = openClaw(privacy);
  const payload = request("Mail jane@x.io");
  assert.deepEqual(same((await emit("before_model_request", { payload })).payload), request("Mail [EMAIL_x]"));
  assert.deepEqual(payload, request("Mail jane@x.io"));
});

test("a request that cannot be checked is not sent", async () => {
  const { emit, log } = openClaw(privacy);
  await assert.rejects(emit("before_model_request", { payload: request("BOOM") }), /could not check this \(scanner failed\)/);
  assert.match(log[0], /could not check/);
});

test("a file tool gets the originals back, a shell command does not, an unknown placeholder stops it", async () => {
  const { emit } = openClaw(privacy);
  const { payload } = await emit("before_model_request", { payload: { messages: ["Mail jane@x.io"] } });
  const [masked] = payload.messages;
  assert.deepEqual(await emit("before_tool_call", { toolName: "edit", params: { path: "a", oldText: masked } }), { params: { path: "a", oldText: "Mail jane@x.io" } });
  assert.equal(await emit("before_tool_call", { toolName: "exec", params: { command: masked } }), undefined);
  const { block, blockReason } = await emit("before_tool_call", { toolName: "write", params: { content: "[EMAIL_bcdf]" } });
  assert.equal(block, true);
  assert.match(blockReason, /does not know the original of \[EMAIL_bcdf\]/);
});
