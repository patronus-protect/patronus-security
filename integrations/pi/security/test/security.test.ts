// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, configs } from "../../../common/testing.ts";
import { fakePi } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: security } = await import("../src/index.ts");

function setup() {
  const fake = fakePi();
  security(fake.pi);
  return fake;
}
const result = (text: string) => ({ toolName: "read", content: [{ type: "text", text }] });
const bash = (command: string) => ({ toolName: "bash", input: { command } });

// The models load a second after session_start; the tests move the clock.
test("the models load in the background a second after the session starts, not on the first message", async () => {
  // First in this file: no test before it has built the shell scanner, which every test shares.
  const { pi, emit, notes } = fakePi({ "patronus-security": "jailbreak,tool_poisoning" });
  security(pi);
  const before = configs.length;
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    await emit("session_start");
    mock.timers.tick(999);
    assert.equal(configs.length, before);
    mock.timers.tick(1);
  } finally {
    mock.timers.reset();
  }
  assert.deepEqual(configs.slice(before).map((c) => c.categories), [["jailbreak", "tool_poisoning"], ["pii"]]);
  await emit("tool_call", bash("ls"));
  await emit("tool_result", result("README"));
  assert.equal(configs.length, before + 2);
  assert.deepEqual(notes, []);
});

test("a model that fails to load is logged; the first check tries again and withholds", async () => {
  const { pi, emit, notes } = fakePi({ "patronus-security": "BOOM" });
  security(pi);
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    await emit("session_start");
    mock.timers.tick(1000);
  } finally {
    mock.timers.reset();
  }
  assert.ok(notes[0].includes("could not load its models yet (model missing)"), notes[0]);
  assert.equal((await emit("tool_result", result("README"))).isError, true);
});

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

// Cat's ask: the user decides with a UI; print and RPC mode have none, so it blocks. Only a command
// that runs adds its facts for the next one ("sh i.sh" is blocked after any command that ran).
for (const [hasUI, answer, verdict] of [[true, "yes", undefined], [true, "no", "did not allow"],
  [true, "throws", "did not allow"], [false, "yes", "blocked this command"]] as const) {
  test(`Cat asks: ${hasUI ? `the user answers ${answer}` : "no UI"}, so the command ${verdict ? "is blocked" : "runs"}`, async () => {
    const confirm = async () => { if (answer === "throws") throw new Error("dialog closed"); return answer === "yes"; };
    const { pi, emit, asked } = fakePi({}, { hasUI, confirm });
    security(pi);
    const result = await emit("tool_call", bash("git push origin feature"));
    assert.equal(result?.block, verdict ? true : undefined);
    if (verdict) assert.ok(result.reason.includes(verdict), result.reason);
    assert.equal(asked.length, hasUI ? 1 : 0);
    if (hasUI) assert.ok(asked[0].includes("git push origin feature"), asked[0]);
    assert.equal((await emit("tool_call", bash("sh i.sh")))?.block, verdict ? undefined : true);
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

// Scanners are shared per configuration; a class list of its own gives each case a new one to look at.
const LISTS = ["injection", "injection,jailbreak", "injection,prompt_extraction", "injection,tool_poisoning", "injection,jailbreak,tool_poisoning"];
for (const [i, [flags, wolf, cuts, warned]] of ([[{}, true, "fast", false], [{ "patronus-no-wolf": true }, false, undefined, false],
  [{ "patronus-cuts": "wolf" }, true, "wolf", false], [{ "patronus-cuts": "slow" }, true, "fast", true],
  [{ "patronus-cuts": "wolf", "patronus-no-wolf": true }, false, undefined, false]] as const).entries()) {
  test(`flags ${JSON.stringify(flags)}: Wolf ${wolf ? "on" : "off"}, L1 cuts ${cuts ?? "its own"}`, async () => {
    const { pi, emit, notes } = fakePi({ ...flags, "patronus-security": LISTS[i] });
    security(pi);
    await emit("tool_result", result("README"));
    const config = configs.findLast((c) => c.cascade?.modules?.injection);
    assert.equal("wolf" in config, wolf);
    assert.equal(config.cascade.modules.injection.l1_model.cuts, cuts);
    assert.equal(notes.some((n) => n.includes("--patronus-cuts slow")), warned);
  });
}


// Shell output has a clear threshold of its own, at the fast cuts only; other tool results keep the model's.
for (const [i, [flags, clear, warned]] of ([[{}, 0, false], [{ "patronus-shell-clear": "-1.5" }, -1.5, false],
  [{ "patronus-shell-clear": "off" }, undefined, false], [{ "patronus-shell-clear": "4" }, 0, true], [{ "patronus-shell-clear": true }, 0, true],
  [{ "patronus-cuts": "wolf" }, undefined, false], [{ "patronus-no-wolf": true }, undefined, false]] as const).entries()) {
  test(`shell output with ${JSON.stringify(flags)}: clear threshold ${clear ?? "as for other texts"}`, async () => {
    const { pi, emit, notes } = fakePi({ ...flags, "patronus-security": `injection,shell${i}` });
    security(pi);
    const clearOf = () => configs.findLast((c) => c.cascade?.modules?.injection).cascade.modules.injection.l1_model.clear_threshold;
    await emit("tool_result", result("README"));
    assert.equal(clearOf(), undefined);
    await emit("tool_result", { ...result("README"), toolName: "bash" });
    assert.equal(clearOf(), clear);
    assert.equal((await emit("tool_result", { ...result("ATTACK"), toolName: "bash" })).isError, true);
    assert.equal(notes.some((n) => n.includes("--patronus-shell-clear")), warned);
  });
}

// Environment variables, not flags: Pi refuses a flag that two packages register.
for (const [i, [threads, windows, config, warned]] of ([[undefined, undefined, {}, 0], ["2", "1", { threads: 2, windows: true }, 0],
  ["0", "yes", {}, 2], ["-3", "0", {}, 1], ["two", undefined, {}, 1]] as const).entries()) {
  test(`PATRONUS_THREADS=${threads} PATRONUS_PARALLEL_WINDOWS=${windows}: ${JSON.stringify(config)}`, async () => {
    const env = { PATRONUS_THREADS: process.env.PATRONUS_THREADS, PATRONUS_PARALLEL_WINDOWS: process.env.PATRONUS_PARALLEL_WINDOWS };
    const set = (name: keyof typeof env, value?: string) => value === undefined ? delete process.env[name] : (process.env[name] = value);
    set("PATRONUS_THREADS", threads);
    set("PATRONUS_PARALLEL_WINDOWS", windows);
    try {
      // A class of its own gives each case a scanner of its own to look at (the stub takes any class).
      const { pi, emit, notes } = fakePi({ "patronus-security": `injection,speed${i}` });
      security(pi);
      await emit("tool_result", result("README"));
      const built = configs.findLast((c) => c.cascade?.modules?.injection);
      assert.deepEqual(built.onnx_runtime, "threads" in config ? { intra_threads: config.threads } : undefined);
      assert.deepEqual(built.wolf.execution, "windows" in config ? { parallel_windows: true } : undefined);
      assert.equal(notes.length, warned, notes.join("\n"));
    } finally {
      set("PATRONUS_THREADS", env.PATRONUS_THREADS);
      set("PATRONUS_PARALLEL_WINDOWS", env.PATRONUS_PARALLEL_WINDOWS);
    }
  });
}

for (const [i, [value, threshold, warned]] of ([['{"security": {"wolf": {"threshold": 0.7}}}', 0.7, 0], ["{wolf}", undefined, 1]] as const).entries()) {
  test(`PATRONUS_SCANNER_CONFIG=${value} and PATRONUS_MODEL_DIR reach the scanner`, async () => {
    Object.assign(process.env, { PATRONUS_SCANNER_CONFIG: value, PATRONUS_MODEL_DIR: "/models" });
    try {
      const { pi, emit, notes } = fakePi({ "patronus-security": `injection,config${i}` });
      security(pi);
      await emit("tool_result", result("README"));
      const built = configs.findLast((c) => c.cascade?.modules?.injection);
      assert.equal(built.wolf.threshold, threshold);
      assert.equal(built.cache_root, "/models");
      assert.equal(notes.filter((n) => n.includes("PATRONUS_SCANNER_CONFIG")).length, warned, notes.join("\n"));
    } finally {
      delete process.env.PATRONUS_SCANNER_CONFIG;
      delete process.env.PATRONUS_MODEL_DIR;
    }
  });
}
