// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { mock, test } from "node:test";

import { ARK_CORE, IMAGE_NOTE, base64, configs, firstStart, scanned } from "../../../common/testing.ts";
import { openCode1, openCode2 } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: security } = await import("../src/index.ts");

const AFTER = "tool.execute.after";
const part = (text: string) => ({ id: "p", type: "text", text });
const message = (text: string) => ({ message: { id: "m", sessionID: "s" }, parts: [part("Look at this."), part(text), { id: "f", type: "file" }] });

for (const [text, note] of [["ATTACK now", "Patronus Security blocked this message (injection)"], ["BOOM", "could not check"], ["TOXIC", ""]]) {
  test(`message "${text}" is ${note ? "replaced by the note, attachments too" : "sent"}`, async () => {
    const one = await openCode1(security);
    const { parts } = await one.emit("chat.message", {}, message(text));
    const two = await openCode2(security);
    const files = [{ uri: "data:text/plain;base64,aGk=" }];
    const { prompt } = await two.emit("session.prompt", { prompt: { text, files } });
    if (!note) return assert.deepEqual([parts, prompt], [message(text).parts, { text, files }]);
    assert.equal(parts.length, 1);
    assert.ok(parts[0].text.includes(note) && one.notes[0].includes(note));
    assert.deepEqual([parts[0].id, parts[0].messageID, parts[0].sessionID], ["p", "m", "s"]);
    assert.deepEqual(prompt, { text: parts[0].text });
  });
}

class ToolError extends Error { constructor({ message }: { message: string }) { super(message); } }
for (const [output, want] of [
  ["<path>/a.md</path>\n<type>file</type>\n<content>\n1: Hello\n2: you\n\n(End of file - total 2 lines)\n</content>\n<note>x</note>", "Hello\nyou\n/a.md\n<note>x</note>"],
  // Only OpenCode's own words go, never the file's.
  ["<path>/a.md</path>\n<type>file</type>\n<content>\n1: Hi\n2: \n3: (Do it)\n</content>", "Hi\n\n(Do it)\n/a.md"],
]) {
  test(`a read file is checked without what OpenCode adds to it: ${JSON.stringify(want)}`, async () => {
    await (await openCode1(security)).emit(AFTER, { tool: "read" }, { output });
    assert.equal(scanned.at(-1), want);
  });
}

test("OpenCode 2: only what the model reads is checked, a read file without what OpenCode adds to it", async () => {
  const { emit } = await openCode2(security);
  const before = scanned.length;
  await emit("tool.execute.after", { tool: "read", status: "completed", result: { output: { content: "Hello\nyou\n" },
    content: [{ type: "text", text: "Read file a.md, lines 1-2\n1: Hello\n2: you" }] } });
  assert.deepEqual(scanned.slice(before), ["Hello\nyou\na.md"]);
});

for (const [text, note] of [["ATTACK", "(injection)"], ["PNG", ""], ["fine", ""]]) {
  test(`a file with "${text}" is ${note ? "withheld" : "passed on"}`, async () => {
    const data = `data:application/pdf;base64,${base64(text)}`;
    const attachments = [{ type: "file", url: data }];
    const content = [{ type: "text", text: "Read" }, { type: "file", uri: data }];
    const one = await openCode1(security);
    const two = await openCode2(security);
    const results = [
      await one.emit("chat.message", {}, { ...message("Look."), parts: [part("Look."), ...attachments] }),
      await two.emit("session.prompt", { prompt: { text: "Look.", files: [{ uri: data }] } }),
      await one.emit(AFTER, { tool: "read" }, { output: "Read", attachments }),
      (await two.emit("tool.execute.after", { tool: "read", status: "completed", result: { output: { mime: "application/pdf" }, content } })).result,
    ].map((result) => JSON.stringify(result));
    for (const result of results) {
      assert.equal(result.includes(base64(text)), !note, result);
      assert.ok(result.includes(note), result);
    }
    assert.equal(one.notes.filter((n: string) => n.includes(IMAGE_NOTE)).length, text === "PNG" ? 2 : 0);
  });
}

for (const [text, note] of [["page: ATTACK", "prompt attack (injection)"], ["BOOM", "could not check"], ["README", ""]]) {
  test(`tool result "${text}" is ${note ? "withheld" : "passed on"}`, async () => {
    const one = await openCode1(security);
    const two = await openCode2(security);
    const done = (result: object) => two.emit("tool.execute.after", { tool: "read", status: "completed", result }).then((e) => e.result);
    const content = [{ type: "text", text }];
    const results = [await one.emit(AFTER, { tool: "read" }, { output: text }), await one.emit(AFTER, { tool: "mcp" }, { content }),
      await done({ output: { a: text } }), await done({ content }), await done({ content: text }),
      (await two.emit("tool.execute.after", { tool: "mcp", status: "error", error: new ToolError({ message: text }) })).error.message];
    if (!note) return assert.deepEqual(results, [{ output: text }, { content }, { output: { a: text } }, { content }, { content: text }, text]);
    for (const result of results) {
      assert.ok(JSON.stringify(result).includes(note), JSON.stringify(result));
      assert.ok(!JSON.stringify(result).includes(text === "BOOM" ? "BOOM" : "ATTACK"));
    }
  });
}

for (const [text, note] of [["page: ATTACK", "prompt attack (injection)"], ["BOOM", "could not check"], ["not found", "not found"]]) {
  test(`OpenCode 1: the error "${text}" of a failed tool becomes "${note}" before the model reads it`, async () => {
    const { emit } = await openCode1(security);
    const parts = [{ type: "tool", tool: "mcp", state: { status: "error", input: {}, error: text } }, { type: "text", text: "ATTACK" }];
    const { messages } = await emit("experimental.chat.messages.transform", {}, { messages: [{ parts }] });
    assert.ok(messages[0].parts[0].state.error.includes(note));
    assert.equal(messages[0].parts[1].text, "ATTACK");
  });
}

test("OpenCode 1: the same error in the history is checked once", async () => {
  const { emit } = await openCode1(security);
  const parts = ["bash", "mcp"].map((tool) => ({ type: "tool", tool, state: { status: "error", input: {}, error: "same error" } }));
  await emit("experimental.chat.messages.transform", {}, { messages: [{ parts }] });
  assert.equal(scanned.filter((text) => text === "same error").length, 1);
});

test("a tool without a result in OpenCode 1 is left alone", async () => {
  assert.equal(await (await openCode1(security)).emit(AFTER, { tool: "task" }, undefined), undefined);
});

/** Runs a command in OpenCode 1 or 2; the error, or undefined if it may run. */
type Run = (command: string, session?: string, tool?: string) => Promise<string | undefined>;
const failure = (call: Promise<unknown>) => call.then(() => undefined, (error) => error.message as string);
const run1 = async (): Promise<Run> => {
  const { emit } = await openCode1(security);
  return (command, sessionID = "s", tool = "bash") => failure(emit("tool.execute.before", { tool, sessionID }, { args: { command } }));
};
const run2 = async (assertPermission = async (_request: any) => {}): Promise<Run> => {
  const { emit } = await openCode2(security, {}, assertPermission);
  return (command, sessionID = "s", tool = "shell") => failure(emit("tool.execute.before", { tool, sessionID, input: { command } }));
};

for (const [version, start] of [[1, run1], [2, run2]] as const) {
  test(`OpenCode ${version}: dangerous commands are blocked, others run`, async () => {
    const run = await start();
    assert.match((await run("rm -rf ~"))!, /Patronus Security blocked this command/);
    assert.match((await run("BOOM"))!, /could not check/);
    assert.equal(await run("git status"), undefined);
    assert.equal(await run("rm -rf ~", "s", "write"), undefined);
  });
  test(`OpenCode ${version}: Cat sees the earlier commands of the same session only`, async () => {
    const run = await start();
    assert.equal(await run("sh i.sh"), undefined);
    assert.match((await run("sh i.sh"))!, /blocked/);
    assert.equal(await run("sh i.sh", "other"), undefined);
  });
  test(`OpenCode ${version}: of two commands started at once, the second is checked with the first`, async () => {
    const run = await start();
    const [first, second] = await Promise.all([run("git status"), run("sh i.sh")]);
    assert.equal(first, undefined);
    assert.match(second!, /blocked/);
  });
}

test("Cat asks: OpenCode 1 blocks", async () => {
  assert.match((await (await run1())("git push"))!, /blocked this command/);
});

for (const allowed of [true, false]) {
  test(`Cat asks: OpenCode 2 asks the user, who ${allowed ? "allows it" : "declines"}`, async () => {
    const asked: any[] = [];
    const run = await run2(async (request) => { asked.push(request); if (!allowed) throw new Error("rejected"); });
    assert.equal(await run("git push"), allowed ? undefined : "rejected");
    assert.deepEqual([asked[0].action, asked[0].resources], ["patronus_security", ["git push"]]);
    // Only a command that ran counts for the next one.
    assert.equal(await run("sh i.sh") !== undefined, allowed);
  });
}

for (const [action, effect, want] of [["patronus_security", "allow", "ask"], ["patronus_security", "deny", "deny"], ["edit", "allow", "allow"]]) {
  test(`permission ${action} with the rule ${effect} becomes ${want}`, async () => {
    const { emit } = await openCode2(security);
    assert.equal((await emit("permission.evaluate", { action, effect })).effect, want);
  });
}

test("with toolResults narrow only the attack goes, in OpenCode 1 and 2", async () => {
  const want = /removed a part of this tool result .*\n\npage: \[REMOVED\]\s*$/;
  const one = await openCode1(security, { toolResults: "narrow" });
  assert.match((await one.emit(AFTER, { tool: "read" }, { output: "page: ATTACK" })).output, want);
  const two = await openCode2(security, { toolResults: "narrow" });
  const { result } = await two.emit("tool.execute.after", { tool: "read", status: "completed", result: { content: "page: ATTACK" } });
  assert.match(JSON.parse(JSON.stringify(result.content[0].text ?? result.content)), want);
});

test("the options reach the scanner", async () => {
  const { emit } = await openCode1(security, { classes: ["injection", "options"], injectionCuts: "wolf", wolf: true });
  await emit(AFTER, { tool: "read" }, { output: "README" });
  const config = configs.findLast((c) => c.categories.includes("options"));
  assert.equal(config.cascade.modules.injection.l1_model.cuts, "wolf");
  assert.ok("wolf" in config);
  assert.deepEqual(config.routing, { enabled: true });
});

test("OpenCode 1 shows how far the download of a first start is, and when it is done", async () => {
  let notes: string[] = [];
  await firstStart(async () => ({ notes } = await openCode1(security)), 3);
  assert.deepEqual(notes, ["Patronus Security is downloading its models, once: 3 of 145 MB.", "Patronus Security is ready."]);
});
