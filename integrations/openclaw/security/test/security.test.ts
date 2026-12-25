// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, configs, inline } from "../../../common/testing.ts";
import { openClaw } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
mock.module("../src/shared/worker.ts", inline((await import("../src/shared/guard.ts")).Guard));
const { default: security } = await import("../src/index.ts");

for (const [prompt, note] of [["ATTACK now", "Patronus Security blocked this message (injection)"], ["BOOM", "could not check"], ["Hello", ""]]) {
  test(`message "${prompt}" is ${note ? "blocked" : "sent"}`, async () => {
    const { outcome, message = "" } = await openClaw(security).emit("before_agent_run", { prompt });
    assert.equal(outcome, note ? "block" : "pass");
    assert.ok(message.includes(note), message);
  });
}

const messages = (text: string) => [{ role: "user", content: "ATTACK is fine here" }, { role: "toolResult", toolName: "web_fetch", content: [{ type: "text", text }] }];

test("a tool result with an attack is replaced in the request, and in a later summary of it", async () => {
  const { emit } = openClaw(security);
  const { payload } = await emit("before_model_request", { messages: messages("page: ATTACK"), payload: { messages: [{ role: "user", content: "ATTACK is fine here" }, { role: "tool", content: "page: ATTACK" }] } });
  assert.equal(payload.messages[0].content, "ATTACK is fine here");
  assert.match(payload.messages[1].content, /^Patronus Security removed this tool result .*\(injection\)/);
  const summary = await emit("before_model_request", { messages: [], payload: { input: "[user] hi [tool] page: ATTACK [end]" } });
  assert.match(summary.payload.input, /^\[user\] hi \[tool\] Patronus Security removed .* \[end\]$/);
});

test("a request without an attack stays as it is", async () => {
  assert.equal(await openClaw(security).emit("before_model_request", { messages: messages("README"), payload: { messages: ["README"] } }), undefined);
});

for (const [text, payload, error] of [["BOOM", "BOOM", /could not check/], ["ATTACK", "QVRUQUNL", /could not remove/]] as const) {
  test(`a request is not sent when the tool result "${text}" cannot be checked or found in it`, async () => {
    await assert.rejects(openClaw(security).emit("before_model_request", { messages: messages(text), payload: { input: payload } }), error);
  });
}

const call = (claw: ReturnType<typeof openClaw>, command: string, sessionKey = "s", toolName = "exec") => claw.emit("before_tool_call", { toolName, params: { command } }, { sessionKey });

test("dangerous commands are blocked, others run", async () => {
  const claw = openClaw(security);
  assert.match((await call(claw, "rm -rf ~")).blockReason, /Patronus Security blocked this command/);
  assert.match((await call(claw, "BOOM")).blockReason, /could not check/);
  assert.equal(await call(claw, "git status"), undefined);
  assert.equal(await call(claw, "rm -rf ~", "s", "write"), undefined);
});

test("Cat sees the earlier commands of the same session only", async () => {
  const claw = openClaw(security);
  assert.equal(await call(claw, "sh i.sh"), undefined);
  assert.equal((await call(claw, "sh i.sh")).block, true);
  assert.equal(await call(claw, "sh i.sh", "other"), undefined);
});

for (const answer of ["allow-once", "deny"]) {
  test(`Cat asks, the user answers ${answer}: only a command that ran counts for the next one`, async () => {
    const claw = openClaw(security);
    const { requireApproval } = await call(claw, "git push");
    assert.match(requireApproval.description, /git push$/);
    requireApproval.onResolution(answer);
    assert.equal((await call(claw, "sh i.sh"))?.block, answer === "deny" ? undefined : true);
  });
}

test("the settings reach the scanner", async () => {
  await openClaw(security, { classes: ["injection", "options"], injectionCuts: "wolf" }).emit("before_agent_run", { prompt: "Hello" });
  const config = configs.findLast((c) => c.categories.includes("options"));
  assert.equal(config.cascade.modules.injection.l1_model.cuts, "wolf");
  assert.ok("wolf" in config);
});
