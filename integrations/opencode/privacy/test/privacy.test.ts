// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mock, test } from "node:test";

import { ARK_CORE, configs, same } from "../../../common/testing.ts";
import { openCode1, openCode2 } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { default: privacy } = await import("../src/index.ts");
const { OPTIONS } = await import("../src/shared/agent.ts");

const TRANSFORM = "experimental.chat.messages.transform";
const REQUESTS = ["session.context", "session.compaction", "session.generate", "session.title"];
const CASES = [["Mail jane@x.io", "Mail [EMAIL_x]"],
  ["BOOM jane@x.io", "Patronus Privacy could not check this (scanner failed), so it was withheld."]];

const one = (text: string) => [
  { info: { id: "jane@x.io" }, parts: [{ id: "jane@x.io", type: "text", text }, { type: "reasoning", text }, { type: "file", url: "data:jane@x.io", filename: text }] },
  { info: {}, parts: [{ type: "tool", callID: "1", state: { status: "completed", input: { command: text, env: [{ to: text }], timeout: 5 }, output: text } },
    { type: "tool", callID: "2", state: { status: "error", input: {}, error: text } }, { type: "subtask", prompt: text, description: text }] },
];
const two = (text: string) => [
  { role: "user", metadata: { keep: "jane@x.io" }, content: [{ type: "text", text }, { type: "media", media: { source: { type: "base64", data: "jane@x.io" } } }] },
  { role: "assistant", content: [{ type: "reasoning", text, native: { sig: "jane@x.io" } }, { type: "tool-call", id: "jane@x.io", name: "read", input: { path: text } }] },
  { role: "tool", content: [{ type: "tool-result", id: "1", name: "read", result: { type: "text", value: text } },
    { type: "tool-result", id: "2", name: "read", result: { type: "json", value: { a: [text] } } },
    { type: "tool-result", id: "3", name: "read", result: { type: "content", value: [{ type: "text", text }, { type: "file", source: { data: "jane@x.io" } }] } }] },
];

for (const [text, want] of CASES) {
  test(`OpenCode 1: every text of a request is masked, ids and files stay: ${text}`, async () => {
    const { emit } = await openCode1(privacy);
    assert.deepEqual(same((await emit(TRANSFORM, {}, { messages: one(text) })).messages), one(want));
    const output = { system: [text] };
    await emit("experimental.chat.system.transform", {}, output);
    assert.deepEqual(same(output), { system: [want] });
  });
  for (const hook of REQUESTS) {
    test(`OpenCode 2, ${hook}: every text is masked, ids, provider data and images stay: ${text}`, async () => {
      const { emit } = await openCode2(privacy);
      const { system, messages } = same(await emit(hook, { system: [{ type: "text", text }], messages: two(text) }));
      assert.deepEqual([system, messages], [[{ type: "text", text: want }], two(want)]);
    });
  }
}

test("what dynamicLabels name is masked in OpenCode 1 and 2, with options as lists and objects", async () => {
  const options = { dynamicLabels: ["person"], dynamicExperts: ["A"], dynamicThreshold: 0, dynamicLabelThresholds: { person: 0.7 } };
  const one = await openCode1(privacy, options);
  const { system } = same(await one.emit("experimental.chat.system.transform", {}, { system: ["Jane Doe, jane@x.io"] }));
  assert.deepEqual(system, ["[PERSON_x], [EMAIL_x]"]);
  assert.deepEqual(configs.at(-1).dynamic_pii, { labels: ["person"], experts: ["A"], threshold: 0, label_thresholds: { person: 0.7 } });
  const two = await openCode2(privacy, options);
  const { messages } = same(await two.emit("session.context", { system: [], messages: [{ role: "user", content: [{ type: "text", text: "Jane Doe" }] }] }));
  assert.equal(messages[0].content[0].text, "[PERSON_x]");
});

for (const options of [{ dynamicLabels: { person: true } }, { dynamicLabels: 42 }, { dynamicLabels: ["person"], dynamicExperts: true },
  { dynamicLabels: ["person"], dynamicLabelThresholds: 0.7 }]) {
  test(`a dynamic option that is no list withholds the text: ${JSON.stringify(options)}`, async () => {
    const { emit } = await openCode2(privacy, options);
    const { messages } = same(await emit("session.context", { system: [], messages: [{ role: "user", content: [{ type: "text", text: "Jane Doe" }] }] }));
    assert.match(messages[0].content[0].text, /could not check this .*is not a list/);
  });
}

test("line numbers of a read file hide nothing and stay; a value over several lines comes back without them", async () => {
  const { Masker } = await import("../src/shared/agent.ts");
  const seen: string[] = [];
  const masker = new Masker();
  const masked = await masker.mask((mask) => mask("Read file /a, lines 1-6\n1: KEY\n2: a\n3: b\n4: \n5: END\n6: "), async (text) => {
    seen.push(text);
    return ["Read file /a, lines 1-6\n", { label: "KEY", value: "KEY", from: ["dlp"] }, "\n", { label: "PEM", value: "a\nb", from: ["dlp"] }, "\n\nEND\n"];
  });
  assert.deepEqual(seen, ["Read file /a, lines 1-6\nKEY\na\nb\n\nEND\n"]);
  assert.equal(same(masked), "Read file /a, lines 1-6\n1: [KEY_x]\n2: [PEM_x]\n4: \n5: END\n6: ");
  assert.equal(masker.restore("edit", masked), "Read file /a, lines 1-6\n1: KEY\n2: a\nb\n4: \n5: END\n6: ");
});

for (const [name, text, plain] of [
  ["OpenCode 1", "<path>/a</path>\n<type>file</type>\n<content>\n9: a\n10: b\n\n(End of file - total 10 lines)\n</content>",
    "<path>/a</path>\n<type>file</type>\n<content>\na\nb\n\n(End of file - total 10 lines)\n</content>"],
  ["OpenCode 2", "Read file /a, lines 1-2\n1: a\n2: b", "Read file /a, lines 1-2\na\nb"],
  ["Claude Code", "     1→a\n     2→b", "a\nb"],
  ["an IBAN over two lines", "IBAN: DE89\n3704\t0044 0532 0130 00", undefined],
  ["a text that starts with a number", "3704\t0044 0532 0130 00", undefined],
  ["numbers that do not count up", "1: a\n3704: b", "a\n3704: b"],
] as const) {
  test(`only the line numbers of a read file are left out: ${name}`, async () => {
    const { unnumbered } = await import("../src/shared/agent.ts");
    assert.equal(unnumbered(text).plain, plain ?? text);
  });
}

test("a secret that looks like a placeholder is masked; our own placeholder is not masked again", async () => {
  const { Masker } = await import("../src/shared/agent.ts");
  const masker = new Masker();
  const mask = (value: string) => masker.mask((m) => m(value), async (text) => [{ label: "CREDENTIAL", value: text, from: ["dlp"] }]);
  const masked = await mask("PROD_DB_2026_bcdf");
  assert.equal(same(masked), "[CREDENTIAL_x]");
  for (const own of [masked, masked.slice(1, -1)]) assert.equal(await mask(own), own);
});

test("the session's own parts stay as they are", async () => {
  const session = one("Mail jane@x.io");
  const { emit } = await openCode1(privacy);
  await emit(TRANSFORM, {}, { messages: session.map((m) => ({ ...m })) });
  assert.deepEqual(session, one("Mail jane@x.io"));
});

test("a failed check is shown to the user in OpenCode 1", async () => {
  const { emit, notes } = await openCode1(privacy);
  await emit(TRANSFORM, {}, { messages: one("BOOM") });
  assert.deepEqual(notes, ["Patronus Privacy could not check this (scanner failed), so it was withheld."]);
});

test("OpenCode 1 does not ask the model for a title; the user's other settings stay", async () => {
  const { emit } = await openCode1(privacy);
  const config = { agent: { build: { model: "a/b" }, title: { model: "c/d" } } };
  await emit("config", config, {});
  assert.deepEqual(config, { agent: { build: { model: "a/b" }, title: { model: "c/d", disable: true } } });
});

for (const [session, title] of [[{ title: "New session - 2026-12-23T17:00:00.000Z" }, "Mail [EMAIL_x]"], [{ title: "My own" }, undefined],
  [{ title: "New session - 2026-12-23T17:00:00.000Z", parentID: "p" }, undefined]] as const) {
  test(`OpenCode 1: a session ${JSON.stringify(session)} ${title ? "gets the masked message as its title" : "keeps its title"}`, async () => {
    const titles: string[] = [];
    const { emit } = await openCode1(privacy, {}, { get: async () => ({ data: session }), update: async ({ body }: any) => void titles.push(body.title) });
    const parts = [{ type: "text", text: "Mail jane@x.io\nSecond line" }];
    await emit("chat.message", { sessionID: "s" }, { parts });
    assert.deepEqual(same(titles), title ? [title] : []);
    assert.equal(parts[0].text, "Mail jane@x.io\nSecond line");
  });
}

for (const version of [1, 2]) {
  test(`OpenCode ${version}: a tool gets personal data back, only a file tool a secret; an unknown placeholder stops it`, async () => {
    const text = "Mail jane@x.io hunter22";
    const { emit } = version === 1 ? await openCode1(privacy) : await openCode2(privacy);
    const { messages: [message] } = version === 1 ? await emit(TRANSFORM, {}, { messages: [{ parts: [{ type: "text", text }] }] })
      : await (emit as any)("session.context", { system: [], messages: [{ role: "user", content: [{ type: "text", text }] }] });
    const masked = (message.parts ?? message.content)[0].text;
    const run = async (tool: string, args: object) => version === 1 ? (await emit("tool.execute.before", { tool }, { args })).args
      : (await (emit as any)("tool.execute.before", { tool, input: args })).input;
    assert.deepEqual(await run("edit", { oldString: masked, newString: `Dear ${masked}` }), { oldString: text, newString: `Dear ${text}` });
    for (const tool of ["bash", "calendar_create"]) {
      const { to } = await run(tool, { to: masked }) as { to: string };
      assert.equal(same(to), "Mail jane@x.io [CREDENTIAL_x]");
      // OpenCode keeps this input in the history: the model reads what it wrote.
      const again = version === 1 ? (await emit(TRANSFORM, {}, { messages: [{ parts: [{ type: "text", text: to }] }] })).messages[0].parts
        : (await (emit as any)("session.context", { system: [], messages: [{ role: "user", content: [{ type: "text", text: to }] }] })).messages[0].content;
      assert.equal(again[0].text, masked);
    }
    await assert.rejects(run("write", { content: "[EMAIL_bcdf]" }), /does not know the original of \[EMAIL_bcdf\]/);
  });
}

/** A masker that finds `value` as `from`, and its placeholder. */
async function masked(value: string, from: string[], restore?: unknown) {
  const { Masker } = await import("../src/shared/agent.ts");
  const masker = new Masker(() => restore);
  return { masker, name: await masker.mask((m) => m(value), async (text) => [{ label: "X", value: text, from }]) };
}

for (const [from, restore, back] of [
  [["pii"], undefined, true], [["person"], undefined, true], [["street address"], "", true], [["employer"], undefined, false],
  [["employer"], "pii,Employer", true], [["pii"], "none", false], [["pii"], ["person"], false],
  // A secret never, also when it overlaps with personal data or the setting names it.
  [["dlp"], undefined, false], [["pii", "dlp"], undefined, false], [["dlp"], "pii,dlp", false],
] as const) {
  test(`restore=${JSON.stringify(restore)}: a tool ${back ? "gets" : "does not get"} back what ${from} found, a file tool does`, async () => {
    const { masker, name } = await masked("Jane", [...from], restore);
    assert.deepEqual(masker.restore("calendar_create", { to: [name] }), { to: [back ? "Jane" : name] });
    assert.equal(masker.restore("Edit", name), "Jane");
    // Another model or the user reads these.
    for (const tool of ["Task", "AskUserQuestion"]) assert.equal(masker.restore(tool, name), name);
  });
}

test("a value that is found once more as a secret does not go back", async () => {
  const { masker, name } = await masked("Jane", ["pii"]);
  assert.equal(await masker.mask((m) => m("Jane "), async () => [{ label: "X", value: "Jane", from: ["dlp"] }, " "]), `${name} `);
  assert.equal(masker.restore("mail", name), name);
});

test("a value that is found as a secret under another label does not go back either", async () => {
  const { masker, name } = await masked("jane@x.io", ["pii"]);
  const other = await masker.mask((m) => m("password=jane@x.io"), async () => ["password=", { label: "CREDENTIAL", value: "jane@x.io", from: ["dlp"] }]);
  assert.match(other, /^password=\[CREDENTIAL_/);
  assert.equal(masker.restore("mail", name), name);
  assert.equal(masker.restore("write", name), "jane@x.io");
});

test("a value a shell would run stays a placeholder in a command, and goes back elsewhere", async () => {
  for (const value of ["a;b@x.io", "$(id)", "`id`@x.io", "a|b", "a\nb", "O'Brien", "-rf", "a > b"]) {
    const { masker, name } = await masked(value, ["pii"]);
    for (const tool of ["bash", "shell", "Monitor"]) assert.equal(masker.restore(tool, name), name);
    assert.equal(masker.restore("mail", name), value);
  }
  for (const value of ["jane.doe+a@x.io", "+49 30 123456", "DE89 3704 0044 0532 0130 00", "Jörg Müller"]) {
    const { masker, name } = await masked(value, ["pii"]);
    assert.equal(masker.restore("bash", name), value);
  }
});

test("the README of each package names every option of the shared list", () => {
  for (const [check, options] of Object.entries(OPTIONS)) {
    const readme = readFileSync(new URL(`../../${check}/README.md`, import.meta.url), "utf8");
    assert.deepEqual(Object.keys(options).filter((name) => !readme.includes(`\`${name}\``)), []);
  }
});
