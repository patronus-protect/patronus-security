// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { mock, test } from "node:test";

import { ARK_CORE, IMAGE_NOTE, base64, configs, eventLog, firstStart, same } from "../../common/testing.ts";

mock.module("@patronus-protect/ark-core", ARK_CORE);
const { optionName, patronus } = await import("../src/patronus.ts");
const { OPTIONS } = await import("../src/shared/agent.ts");
const { register } = await import("../hooks/register.js");

const FAILED = /could not check this/;
const text = (value: string) => [{ type: "text", text: value }];
const result = (content: unknown) => [{ type: "tool_result", tool_use_id: "jane@x.io", content }];

/** The mod and the program together: `emit` raises an event of Claude Code and returns what it goes on with, or the refusal. */
function claudeCode(options: Record<string, string> = {}, connected = true, env: Record<string, string> = {}, node?: string) {
  const ask = patronus(options, "/");
  const hooks: { event: string; tools?: string[]; hook: Function; failed?: Function }[] = [];
  const toasts: string[] = [];
  const config = new Map<string, unknown>();
  /** Each question of the setup, and what the user answers; without an answer the user dismisses it. */
  const asked: string[] = [];
  const answers: string[] = [];
  const statuses: (string | undefined)[] = [];
  const $ = {
    ui: { toast: (message: string) => toasts.push(message), status: (line?: string) => void statuses.push(line),
      ask: async (question: string) => {
        asked.push(question);
        if (!answers.length) throw new Error("dismissed");
        return answers.shift();
      } },
    command: { register: async () => {} },
    config: { set: async ({ key, value }: { key: string; value: unknown }) => (config.set(key, value), { value }) },
    clock: { every: (ms: number, run: () => void) => { const timer = setInterval(run, ms); return { cancel: () => clearInterval(timer) }; } },
    env: { get: async (name: string) => env[name], set: async (name: string, value: string) => void (env[name] = value) },
    // Like Claude Code, it rejects when the program is not there.
    process: { run: async () => { if (!node) throw new Error("spawn node ENOENT"); return { exitCode: 0, stdout: `${node}\n` }; } },
    mcp: {
      connect: async () => (connected ? { isConnected: true, server: "plugin:patronus:patronus" } : { isConnected: false, reason: "failed", message: "off" }),
      call: async (_server: string, _tool: string, { check, ...args }: { check: string }) => {
        try {
          return { content: text(JSON.stringify(await ask(check, args))) };
        } catch (error) {
          return { isError: true, content: text((error as Error).message) };
        }
      },
    },
  };
  register((event: string, ...rest: any[]) => {
    const entry: (typeof hooks)[0] = { event, tools: rest.length > 1 ? [rest[0].tool].flat() : undefined, hook: rest.at(-1) };
    // Claude Code loads none of the hooks then.
    assert.ok(entry.tools || !hooks.some((h) => h.event === event && !h.tools), `${event} is registered twice`);
    hooks.push(entry);
    return { catch: (failed: Function) => void (entry.failed = failed) };
  }, { privacy: options.privacy !== "false" });
  const emit = async (event: string, e: { tool?: string; [key: string]: unknown }, answer: unknown = undefined) => {
    const run = async ([entry, ...rest]: typeof hooks, value: unknown): Promise<any> => {
      if (!entry) return answer ?? value;
      const next = Object.assign((v: unknown) => (next.called = true, run(rest, v)), { called: false, error: undefined as unknown });
      try {
        return await entry.hook($, value, next);
      } catch (error) {
        next.error = error;
        return entry.failed!($, value, next);
      }
    };
    return run(hooks.filter((h) => h.event === event && (!h.tools || h.tools.includes(e.tool!))), e);
  };
  const row = async (door: string, content: unknown, more: { name?: string } = {}) =>
    (await emit("session.append", { door, message: { name: more.name, content } })).message.content;
    const setUp = async (...given: string[]) => (answers.push(...given), (await emit("command.run", { command: "patronus-setup" })).text);
  return { ask, asked, config, emit, env, row, setUp, statuses, toasts };
}

test("a message is masked, or blocked with the reason", async () => {
  const { emit } = claudeCode();
  assert.deepEqual(same(await emit("prompt.submit", { text: "Mail jane@x.io" })), { text: "Mail [EMAIL_x]" });
  assert.match((await emit("prompt.submit", { text: "ATTACK" })).drop, /^Patronus Security blocked this message \(injection\)/);
  assert.match((await emit("prompt.submit", { text: "TOXIC" })).drop, /^Patronus Moderation blocked/);
  assert.match((await emit("prompt.submit", { text: "BOOM" })).drop, FAILED);
});

test("a slash command goes on unchanged, or not at all", async () => {
  const { emit } = claudeCode();
  const e = { text: "/review jane@x.io", command: { name: "review" } };
  assert.equal(await emit("prompt.submit", e), e);
  assert.ok((await emit("prompt.submit", { ...e, text: "/review ATTACK" })).drop);
});

test("every row for the model is masked; ids and pictures stay, and so does an unchanged row", async () => {
  const { row, emit } = claudeCode();
  assert.deepEqual(same(await row("attachment", text("jane@x.io"), { name: "instructions" })), text("[EMAIL_x]"));
  assert.deepEqual(same(await row("tool-result", result("jane@x.io"))), result("[EMAIL_x]"));
  const image = { type: "image", source: { data: "jane@x.io" } };
  assert.deepEqual(same(await row("tool-result", result([...text("jane@x.io"), image]))), result([...text("[EMAIL_x]"), image]));
  for (const e of [{ door: "tool-result", message: { content: result("fine") } }, { door: "notice", message: { content: text("jane@x.io") } }]) {
    assert.equal(await emit("session.append", e), e);
  }
});

test("an attack in a tool result or an attached file is replaced", async () => {
  const { row } = claudeCode();
  const NOTE = /removed this tool result because it contained a prompt attack/;
  assert.match((await row("tool-result", result("ATTACK jane@x.io")))[0].content, NOTE);
  assert.match((await row("tool-result", result(text("ATTACK"))))[0].content, NOTE);
  assert.match((await row("attachment", text("ATTACK"), { name: "file" }))[0].text, NOTE);
  // Skills and CLAUDE.md are instructions on purpose.
  assert.deepEqual(await row("attachment", text("ATTACK"), { name: "instructions" }), text("ATTACK"));
});

test("with tool_results narrow only the attack goes, and the rest is masked", async () => {
  let content: any;
  const events = await eventLog(async () => { content = (await claudeCode({ tool_results: "narrow" }).row("tool-result", result("page: ATTACK jane@x.io")))[0].content; });
  assert.match(content, /removed a part of this tool result .* \(injection\)\. .*\n\npage: \[REMOVED\] \[EMAIL_\w{4}\]$/);
  assert.equal(events.find((e) => e.hook === "tool_result").outcome, "narrow");
});

test("a file is checked for attacks, and an image passes with a note", async () => {
  const file = (data: string, type = "document") => ({ type, source: { type: "base64", data: base64(data) } });
  for (const [door, withheld] of [["prompt", /blocked this message \(injection\)/], ["tool-result", /removed this tool result/]] as const) {
    const { row, toasts } = claudeCode();
    const content = (block: object) => (door === "prompt" ? [...text("Look."), block] : result([...text("page 1"), block]));
    assert.deepEqual(await row(door, content(file("fine"))), content(file("fine")));
    assert.deepEqual(toasts, []);
    assert.deepEqual(await row(door, content(file("PNG", "image"))), content(file("PNG", "image")));
    assert.deepEqual(toasts, [IMAGE_NOTE]);
    const blocked = await row(door, content(file("ATTACK")));
    assert.match(blocked[0].text ?? blocked[0].content, withheld);
    assert.ok(!JSON.stringify(blocked).includes(base64("ATTACK")));
  }
  assert.match((await claudeCode().row("prompt", [file("TOXIC")]))[0].text, /Moderation blocked this message/);
});

test("a toxic answer is replaced in the conversation and on the screen; tool calls stay", async () => {
  const { emit, row } = claudeCode();
  const call = { type: "tool_use", id: "1", name: "Bash", input: { command: "ls" } };
  const NOTE = "Patronus Moderation removed this answer (toxic_language).";
  assert.deepEqual(await row("response", [...text("TOXIC"), call]), [call, ...text(NOTE)]);
  assert.deepEqual(await row("response", text("fine")), text("fine"));
  assert.deepEqual(await emit("classic.MessageDisplay", { delta: "TOXIC" }), { displayContent: NOTE });
  assert.match((await emit("classic.MessageDisplay", { delta: "BOOM" })).displayContent, FAILED);
  assert.deepEqual(await emit("classic.MessageDisplay", { delta: "fine" }, {}), {});
});

test("a tool gets personal data back, only a file tool a secret; an unknown placeholder stops it", async () => {
  const { emit } = claudeCode();
  const { text: both } = await emit("prompt.submit", { text: "jane@x.io hunter22" });
  assert.deepEqual(same(await emit("tool.call", { tool: "mcp__calendar__create", to: both })), { tool: "mcp__calendar__create", to: "jane@x.io [CREDENTIAL_x]" });
  assert.deepEqual(same(await emit("tool.call", { tool: "Bash", command: both })), { tool: "Bash", command: "jane@x.io [CREDENTIAL_x]" });
  assert.equal((await emit("tool.call", { tool: "Write", content: both })).content, "jane@x.io hunter22");
  const none = claudeCode({ restore: "none" });
  const { text: kept } = await none.emit("prompt.submit", { text: "jane@x.io" });
  assert.equal((await none.emit("tool.call", { tool: "mcp__calendar__create", to: kept })).to, kept);
  const { text: masked } = await emit("prompt.submit", { text: "jane@x.io" });
  const edit = { tool: "Edit", file_path: "/a", old_string: masked, new_string: `${masked}!` };
  assert.deepEqual(await emit("tool.call", edit), { tool: "Edit", file_path: "/a", old_string: "jane@x.io", new_string: "jane@x.io!" });
  assert.match((await emit("tool.call", { ...edit, old_string: "[EMAIL_bbbb]" })).deny, /Read the text it is from again/);
});

test("no file is sent to have its tokens counted, and too long a read is refused", async () => {
  const LIMIT = "CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS";
  const { emit, env } = claudeCode();
  await emit("session.start", {});
  assert.equal(env[LIMIT], "1000000");
  const own = claudeCode({}, true, { [LIMIT]: "5" });
  await own.emit("session.start", {});
  assert.equal(own.env[LIMIT], "5");
  assert.deepEqual(await emit("tool.call", { tool: "Read", file_path: "/a", allow_large: true }), { tool: "Read", file_path: "/a" });
  const read = (length: number, more = {}) => emit("tool.call", { tool: "Read", ...more }, { result: { file: { content: "x".repeat(length) } } });
  assert.match((await read(100_001)).deny, /Read a part of it with offset and limit/);
  assert.ok((await read(100_001, { allow_large: true })).result);
  assert.ok((await read(100_000)).result);
});

test("a command is blocked, or the user is asked; a rule that denies it stays", async () => {
  const { emit } = claudeCode();
  const check = (command: string, decision = "allow") => emit("tool.check", { tool: "Bash", input: { command } }, { decision });
  assert.deepEqual(await check("ls"), { decision: "allow" });
  assert.equal((await check("rm -rf /")).decision, "deny");
  assert.match((await check("git push")).reason, /run this command\?/);
  assert.deepEqual(await check("git push", "deny"), { decision: "deny" });
  assert.match((await check("BOOM")).reason, FAILED);
});

test("only commands that ran count for the next one", async () => {
  const { emit } = claudeCode();
  const check = async (command: string, tool_use_id: string) => (await emit("tool.check", { tool: "Bash", input: { command }, tool_use_id }, { decision: "allow" })).decision;
  assert.equal(await check("curl x", "1"), "allow");
  assert.equal(await check("sh i.sh", "2"), "allow");
  await emit("tool.run", { tool: "Bash", command: "curl x", tool_use_id: "1" });
  assert.equal(await check("sh i.sh", "3"), "deny");
});

test("each check can be turned off", async () => {
  const { emit, row } = claudeCode({ privacy: "false", security: "false", moderation: "false" });
  assert.deepEqual(await emit("prompt.submit", { text: "ATTACK TOXIC jane@x.io" }), { text: "ATTACK TOXIC jane@x.io" });
  assert.deepEqual(await row("response", text("TOXIC")), text("TOXIC"));
  assert.deepEqual(await emit("tool.check", { tool: "Bash", input: { command: "rm -rf /" } }, { decision: "allow" }), { decision: "allow" });
});

test("plugin.json has every option of every check, and hands it to the program", () => {
  const { userConfig, mcpServers } = JSON.parse(readFileSync(new URL("../.claude-plugin/plugin.json", import.meta.url), "utf8"));
  const switches = Object.keys(OPTIONS).map((check) => [check, userConfig[check]]);
  const options = Object.entries(OPTIONS).flatMap(([check, options]) => Object.entries(options).map(([name, { title, description, default: value, values }]) =>
    [optionName(check as keyof typeof OPTIONS, name), { type: typeof value, title: `${check[0].toUpperCase()}${check.slice(1)}: ${title}`, description, default: value,
      ...(values && { options: [...values] }) }]));
  assert.deepEqual(userConfig, Object.fromEntries([...switches, ...options]));
  assert.deepEqual(mcpServers.patronus.env, Object.fromEntries(Object.keys(userConfig).map((name) => [name, `\${user_config.${name}}`])));
});

test("what the user names is masked too", async () => {
  const { emit } = claudeCode({ dynamic_labels: "person, street address", dynamic_experts: "A", dynamic_threshold: "0.4", dynamic_label_thresholds: "person=0.7" });
  assert.deepEqual(same(await emit("prompt.submit", { text: "Ask Jane Doe" })), { text: "Ask [PERSON_x]" });
  assert.deepEqual(configs.at(-1).dynamic_pii, { labels: ["person", "street address"], experts: ["A"], threshold: 0.4, label_thresholds: { person: 0.7 } });
});

test("an unusable option is reported and the default used", async () => {
  const { emit, toasts } = claudeCode({ injection_cuts: "slow", tool_results: "cut" });
  await emit("prompt.submit", { text: "fine" });
  assert.match(toasts.join(), /injection_cuts slow is not one of fast.*tool_results cut is not one of block, narrow; using block/);
});

test("the event log has a line per check, and of a text only its hash unless it was stopped", async () => {
  const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");
  const attack = `ATTACK ${"x".repeat(400)}`;
  const events = await eventLog(async () => {
    const { emit, row } = claudeCode();
    await emit("prompt.submit", { text: "Mail jane@x.io" });
    await row("tool-result", result(attack));
    await row("response", text("TOXIC"));
    for (const command of ["ls", "git push", "BOOM"]) await emit("tool.check", { tool: "Bash", input: { command } }, { decision: "allow" });
  });
  const event = (check: string, hook: string, text: string, more: object) =>
    ({ agent: "claude-code", check, hook, ...more, chars: text.length, sha256: sha256(text) });
  const found = (category: string) => [{ category, score: 0.9, decided_by: "l3" }];
  assert.deepEqual(events.filter((e) => e.hook === "load"), ["privacy", "security", "moderation"].map((check) => ({ agent: "claude-code", check, hook: "load" })));
  // What Privacy reads after a note took the place of a text is left out.
  assert.deepEqual(events.filter((e) => e.hook !== "load" && !(e.check === "privacy" && e.outcome === "pass")), [
    event("security", "input", "Mail jane@x.io", { outcome: "pass", found: [] }),
    event("moderation", "input", "Mail jane@x.io", { outcome: "pass", found: [] }),
    event("privacy", "mask", "Mail jane@x.io", { outcome: "mask", found: [{ category: "EMAIL" }] }),
    { ...event("security", "tool_result", attack, { outcome: "block", found: found("injection") }), excerpt: attack.slice(0, 300) },
    { ...event("moderation", "answer", "TOXIC", { outcome: "block", found: found("toxic_language") }), excerpt: "TOXIC" },
    event("security", "tool_call", "ls", { outcome: "pass", found: [] }),
    { ...event("security", "tool_call", "git push", { outcome: "ask", found: [{ category: "cat", score: 3 }] }), excerpt: "git push" },
    event("security", "tool_call", "BOOM", { outcome: "block", error: "scanner failed" }),
  ]);
});

test("an event log that cannot be written is one warning, and the checks go on", async () => {
  process.env.PATRONUS_EVENT_LOG = "/dev/null/events.jsonl";
  try {
    const { emit, toasts } = claudeCode({ privacy: "false", moderation: "false" });
    assert.ok((await emit("prompt.submit", { text: "ATTACK" })).drop);
    assert.deepEqual(await emit("prompt.submit", { text: "fine" }), { text: "fine" });
    assert.match(toasts.join("|"), /^Patronus cannot write PATRONUS_EVENT_LOG: [^|]+$/);
  } finally {
    delete process.env.PATRONUS_EVENT_LOG;
  }
});

test("without the program nothing goes through", async () => {
  const { emit, row } = claudeCode({}, false);
  assert.match((await emit("prompt.submit", { text: "fine" })).drop, FAILED);
  assert.match((await row("tool-result", result("fine")))[0].content, FAILED);
  assert.match((await row("attachment", text("fine")))[0].text, FAILED);
  assert.match((await emit("classic.MessageDisplay", { delta: "fine" })).displayContent, FAILED);
  assert.match((await emit("tool.call", { tool: "Edit" })).deny, FAILED);
  assert.equal((await emit("tool.check", { tool: "Bash", input: { command: "ls" } })).decision, "deny");
});

test("without the mod a message is blocked", async () => {
  const { ask, emit } = claudeCode();
  assert.match((await ask("connected", {}) as { reason: string }).reason, /could not load its mod/);
  await emit("prompt.submit", { text: "fine" });
  assert.deepEqual(await ask("connected", {}), {});
});

for (const [node, reason] of [[undefined, "Node.js is missing; install version 20 or newer"], ["v18.19.1", "Node.js v18.19.1 is too old; install version 20 or newer"], ["v24.1.0", "did not start; to try again, run /mcp reconnect"]]) {
  test(`the program does not start, with Node.js ${node}: the message says why`, async () => {
    const { drop } = await claudeCode({}, false, {}, node).emit("prompt.submit", { text: "Hello" });
    assert.ok(drop.includes(reason), drop);
  });
}

test("a first start shows how far the downloads are in the status line, until all is loaded", async () => {
  let code: ReturnType<typeof claudeCode>;
  const line = "Patronus Security is downloading its models, once: 3 of 145 MB. Patronus Moderation is downloading its models, once: 3 of 272 MB.";
  await firstStart(() => (code = claudeCode(), code.emit("session.start", {})), 3, () => assert.equal(code.statuses.at(-1), line));
  assert.deepEqual([code!.statuses.at(-1), code!.toasts], [undefined, ["Patronus Security is ready.", "Patronus Moderation is ready."]]);
});

test("the setup saves the answers, uses them at once, and tests each check", async () => {
  const { asked, config, emit, setUp } = claudeCode({ moderation: "false" });
  const before = same(await emit("prompt.submit", { text: "Mail jane@x.io" }));
  const text = await setUp("Privacy, Security (downloads 145 MB)", "Wolf Defender Edge: recommended", "wolf: finds more", "narrow: only the attack");
  assert.equal(asked.length, 4);
  assert.deepEqual(Object.fromEntries(config), { "patronus.privacy": true, "patronus.security": true, "patronus.moderation": false,
    "patronus.wolf": true, "patronus.injection_cuts": "wolf", "patronus.tool_results": "narrow" });
  assert.deepEqual(configs.at(-1).cascade.modules.injection.l1_model.cuts, "wolf");
  assert.equal(text.split("\n").length, 4);
  // The placeholders of the conversation still hold.
  assert.deepEqual(same(await emit("prompt.submit", { text: "Mail jane@x.io" })), before);
});

test("each large model can be left out; without Wolf its cuts are not a question", async () => {
  const { asked, config, setUp } = claudeCode();
  const before = configs.length;
  await setUp("Privacy, Security, Moderation", "none: downloads 4 MB", "block");
  assert.equal(asked.length, 3);
  assert.deepEqual([config.get("patronus.wolf"), config.get("patronus.tiger_guard")], [false, false]);
  assert.equal(configs.slice(before).some((scanner) => scanner.wolf || scanner.tiger_guard), false);
  await setUp("Security, Moderation", "Tiger Guard: without Wolf Defender Edge", "block");
  assert.deepEqual([config.get("patronus.wolf"), config.get("patronus.tiger_guard")], [false, true]);
});

test("a download that the setup makes needless is no longer shown", async () => {
  let code: ReturnType<typeof claudeCode>;
  let done: Promise<string>;
  await firstStart(() => (code = claudeCode(), code.emit("session.start", {})), 3, async () => {
    done = code.setUp("Privacy, Security, Moderation", "none", "block");
    await new Promise(setImmediate);
    mock.timers.tick(1000);
    assert.deepEqual(await code.ask("status", {}), { loading: true, text: undefined });
  });
  assert.match(await done!, /Patronus is/);
  assert.deepEqual(await code!.ask("status", {}), { loading: false, text: undefined });
});

test("without Security there is no question about attacks; a dismissed or unknown answer changes nothing", async () => {
  const { asked, config, setUp } = claudeCode();
  assert.match(await setUp("just moderation", "Tiger Guard"), /Patronus is/);
  assert.equal(asked.length, 2);
  config.clear();
  assert.match(await setUp("Security"), /cancelled/);
  assert.match(await setUp("no idea"), /did not understand/);
  assert.match(await setUp("Moderation", "whatever"), /did not understand/);
  assert.equal(config.size, 0);
});

test("the setup's test also works for a Privacy that looks only for secrets", async () => {
  assert.match(await claudeCode({ privacy_classes: "dlp" }).setUp("Privacy"), /✓ Privacy/);
});
