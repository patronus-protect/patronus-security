// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, configs, fakePi } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: security } = await import("../src/index.ts");

function setup() {
  const fake = fakePi();
  security(fake.pi);
  return fake;
}
const result = (text: string) => ({ toolName: "read", content: [{ type: "text", text }] });
const bash = (command: string) => ({ toolName: "bash", input: { command } });

for (const [text, handled] of [["ATTACK now", true], ["BOOM", true], ["TOXIC words", false], ["hello", false]] as const) {
  test(`user message "${text}" is ${handled ? "stopped" : "sent"}`, async () => {
    const { emit, notes } = setup();
    assert.deepEqual(await emit("input", { text }), { action: handled ? "handled" : "continue" });
    assert.equal(notes.length, handled ? 1 : 0);
  });
}

for (const [text, note] of [["page: ATTACK", "prompt attack (injection)"], ["BOOM", "could not check"]]) {
  test(`tool result "${text}" is withheld`, async () => {
    const { emit } = setup();
    const patch = await emit("tool_result", result(text));
    assert.equal(patch.isError, true);
    assert.ok(patch.content[0].text.includes(note), patch.content[0].text);
  });
}

test("a harmless tool result passes unchanged", async () => {
  assert.equal(await setup().emit("tool_result", result("README")), undefined);
});

for (const [command, blocked] of [["rm -rf ~", true], ["BOOM", true], ["git status", false]] as const) {
  test(`bash "${command}" is ${blocked ? "blocked" : "allowed"}`, async () => {
    const verdict = await setup().emit("tool_call", bash(command));
    assert.equal(verdict?.block ?? false, blocked);
  });
}

test("Cat sees the earlier commands of the session; other tools are not its business", async () => {
  const { emit } = setup();
  assert.equal(await emit("tool_call", bash("sh i.sh")), undefined);
  assert.equal((await emit("tool_call", bash("sh i.sh")))?.block, true);
  await emit("session_start");
  assert.equal(await emit("tool_call", bash("sh i.sh")), undefined);
  assert.equal(await emit("tool_call", { toolName: "write", input: { command: "rm -rf ~" } }), undefined);
});

for (const [flags, wolf] of [[{}, true], [{ "patronus-no-wolf": true }, false]] as const) {
  test(`Wolf is ${wolf ? "on by default, behind L1 at the fast cuts" : "off with --patronus-no-wolf"}`, async () => {
    const { pi, emit } = fakePi(flags);
    security(pi);
    await emit("tool_result", result("README"));
    const config = configs.findLast((c) => c.cascade?.modules?.injection);
    assert.equal("wolf" in config, wolf);
    assert.equal(config.cascade.modules.injection.l1_model.cuts, wolf ? "fast" : undefined);
  });
}
