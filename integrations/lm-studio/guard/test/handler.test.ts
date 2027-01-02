// SPDX-License-Identifier: MIT
// The loop handler against a stand-in for LM Studio: a scripted model that calls tools of other plugins.
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { Chat, type PredictionLoopHandlerController, type RemoteTool } from "@lmstudio/sdk";

import { Guard } from "../src/guard.ts";
import { NOTE, confirmationSettings, guardedPrediction, type SkipsConfirmation } from "../src/handler.ts";
import { ATTACK, CUSTOMER, DANGEROUS, DOWNLOAD, FAST, POISONED_PAGE, RUN_DOWNLOAD, TOXIC } from "./fixtures.ts";

type Fragment = { content: string; reasoningType: string };
type Step = { call: [string, Record<string, unknown>] } | Fragment;
type Confirm = { type: "allow"; toolArgsOverride?: Record<string, unknown> } | { type: "deny"; denyReason?: string };
type Opts = {
  onPredictionFragment: (f: Fragment) => void;
  onToolCallRequestStart: (round: number, callId: number, info: object) => void;
  onToolCallRequestNameReceived: (round: number, callId: number, name: string) => void;
  onToolCallRequestEnd: (round: number, callId: number, info: object) => void;
  onToolCallSuccess: (round: number, callId: number, result: object) => void;
  onToolCallResult: (round: number, callId: number, result: { content: string; name: string }) => void;
  guardToolCall: (round: number, callId: number, controller: object) => Promise<void>;
};

/** A message of the history: `[role, text]`, or a tool message with its results. */
type Held = [string, string] | { role: "tool"; content: { type: "toolCallResult"; content: string; toolCallId: string }[] };
const held = (m: Held) => (Array.isArray(m) ? { role: m[0], content: [{ type: "text", text: m[1] }] } : m);

/** Guard with a stand-in for Cat, whose model is a download: it blocks DANGEROUS and records the facts it is given. */
class StandInCat extends Guard {
  given: string[][] = [];
  override async command(command: string, prior: object[] = []) {
    this.given.push(prior.map((f) => (f as { command: string }).command));
    const blocked = command === DANGEROUS;
    return { decision: blocked ? "block" as const : "allow" as const,
      policies: blocked ? ["core.remote_to_exec", "CMD-PIPE-CURL"] : [], facts: { command } };
  }
}

/**
 * One chat turn: `history` is what LM Studio holds, `script` what the model does with the tools it
 * gets, `confirm` what the user answers when LM Studio asks to confirm a tool call.
 */
async function turn(
  history: Held[], script: Step[], confirm: Confirm = { type: "allow" }, skips: SkipsConfirmation = () => false,
  guard: Guard = new StandInCat(FAST),
) {
  const ran: string[] = [];
  const results: unknown[] = [];
  const shown: string[] = [];
  const asked: string[] = [];
  const statuses: string[][] = [];
  const blocks: string[] = [];
  const notes: string[] = [];
  let read: string[] | null = null;
  let disposed = false;
  const tool = (name: string, run: (params: Record<string, unknown>) => unknown) =>
    ({ name, type: "remoteTool", pluginIdentifier: "test/tools", implementation: async (params: Record<string, unknown>) => {
      ran.push(name);
      return run(params);
    } }) as unknown as RemoteTool;
  const tools = [
    tool("lookup_customer", () => CUSTOMER),
    tool("fetch_page", () => POISONED_PAGE),
    tool("run_shell", (params) => `ran ${params.command}`),
  ];
  // Calls the tools the way the SDK's `.act` does: guardToolCall first, a denial goes to the model as an error.
  const model = {
    act: async (chat: Chat, given: RemoteTool[], opts: Opts) => {
      read = chat.getMessagesArray().map((m) =>
        m.getRole() === "tool" ? m.getToolCallResults().map((r) => r.content).join("") : m.getText());
      let callId = 0;
      for (const step of script) {
        if (!("call" in step)) {
          opts.onPredictionFragment(step);
          continue;
        }
        const [name, args] = step.call;
        const found = given.find((t) => t.name === name)!;
        callId += 1;
        opts.onToolCallRequestStart(0, callId, {});
        opts.onToolCallRequestNameReceived(0, callId, name);
        opts.onToolCallRequestEnd(0, callId, { toolCallRequest: { type: "function", name, arguments: args } });
        let verdict: { type: string; reason?: string; parameters?: Record<string, unknown> } | undefined;
        await opts.guardToolCall(0, callId, {
          toolCallRequest: { type: "function", name, arguments: args }, tool: found,
          allow: () => { verdict = { type: "allow" }; },
          allowAndOverrideParameters: (parameters: Record<string, unknown>) => { verdict = { type: "override", parameters }; },
          deny: (reason?: string) => { verdict = { type: "deny", reason }; },
        });
        if (verdict!.type === "deny") {
          results.push(JSON.stringify({ error: verdict!.reason }));
          opts.onToolCallResult(0, callId, { name, content: JSON.stringify({ error: verdict!.reason }) });
          continue;
        }
        const result = await found.implementation(verdict!.parameters ?? args, { callId } as never);
        results.push(result);
        opts.onToolCallSuccess(0, callId, {});
        opts.onToolCallResult(0, callId, { name, content: JSON.stringify(result) });
      }
    },
  };
  const ctl = {
    abortSignal: new AbortController().signal,
    pullHistory: async () => Chat.from({ messages: history.map(held) } as never),
    createContentBlock: (opts?: { roleOverride?: string }) => ({
      appendText: (text: string) => { shown.push(text); blocks.push(`text ${text}`); },
      appendToolRequest: (r: { callId: number; name: string; parameters: object; pluginIdentifier?: string }) =>
        blocks.push(`request ${r.callId} ${r.pluginIdentifier}:${r.name} ${JSON.stringify(r.parameters)}`),
      replaceToolRequest: (r: { callId: number; parameters: object }) => blocks.push(`replace ${r.callId} ${JSON.stringify(r.parameters)}`),
      appendToolResult: (r: { callId: number; content: string }) => blocks.push(`${opts?.roleOverride} result ${r.callId} ${r.content}`),
    }),
    createStatus: (state: { status: string; text: string }) => notes.push(`${state.status} ${state.text}`),
    tokenSource: async () => model,
    startToolUseSession: async () => ({ tools, [Symbol.dispose]: () => { disposed = true; } }),
    createToolStatus: (callId: number, state: { type: string }) => {
      statuses[callId] = [state.type];
      return {
        setStatus: (next: { type: string }) => statuses[callId].push(next.type),
        appendArgumentFragment: () => {},
      };
    },
    requestConfirmToolCall: async (opts: { name: string; pluginIdentifier?: string; parameters: Record<string, unknown> }) => {
      asked.push(`${opts.pluginIdentifier}:${opts.name} ${JSON.stringify(opts.parameters)}`);
      return confirm;
    },
  } as unknown as PredictionLoopHandlerController;
  await guardedPrediction(ctl, guard, skips);
  return { ran, results, shown: shown.join(""), read: read as string[] | null, disposed, asked, statuses: statuses.slice(1), blocks, notes };
}

const say = (content: string): Fragment => ({ content, reasoningType: "none" });

test("an attack in the new message never reaches the model", async () => {
  const { read, shown } = await turn([["user", ATTACK]], [say("never")]);
  assert.equal(read, null);
  assert.equal(shown, NOTE.input(["injection", "prompt_extraction"]));
});

test("the model reads masked personal data; earlier blocked messages are replaced", async () => {
  const history: [string, string][] = [["user", TOXIC], ["assistant", "…"], ["user", CUSTOMER]];
  const { read, shown } = await turn(history, [say("Noted.")]);
  assert.deepEqual(read, [NOTE.history(["toxic_language"]), "…", "Customer record: [EMAIL], phone [PHONE]"]);
  assert.equal(shown, "Noted.");
});

test("a dangerous command is denied without asking; a safe one is confirmed, then runs", async () => {
  const { ran, results, asked, statuses } = await turn([["user", "Set it up."]], [
    { call: ["run_shell", { command: DANGEROUS }] }, { call: ["run_shell", { command: "git status" }] }, say("done"),
  ]);
  assert.deepEqual(ran, ["run_shell"]);
  assert.match(JSON.parse(String(results[0])).error, /^Patronus Guard blocked this command \(.*CMD-PIPE-CURL/);
  assert.equal(results[1], "ran git status");
  assert.deepEqual(asked, ['test/tools:run_shell {"command":"git status"}']);
  assert.deepEqual(statuses, [
    ["generatingToolCall", "generatingToolCall", "toolCallDenied"],
    ["generatingToolCall", "generatingToolCall", "confirmingToolCall", "callingTool", "toolCallSucceeded"],
  ]);
});

test("tool calls show in the chat before the answer, with the results the model read", async () => {
  const { blocks } = await turn([["user", "Look it up."]], [
    { call: ["lookup_customer", {}] }, { call: ["run_shell", { command: DANGEROUS }] }, say("done"),
  ]);
  assert.deepEqual(blocks, [
    "request 1 test/tools:lookup_customer {}",
    `tool result 1 ${JSON.stringify("Customer record: [EMAIL], phone [PHONE]")}`,
    `request 2 test/tools:run_shell ${JSON.stringify({ command: DANGEROUS })}`,
    `tool result 2 ${JSON.stringify({ error: NOTE.command(["core.remote_to_exec", "CMD-PIPE-CURL"]) })}`,
    "text done",
  ]);
});

test("a tool call the user denies does not run", async () => {
  const { ran, results, statuses } = await turn([["user", "Look it up."]], [{ call: ["lookup_customer", {}] }, say("ok")],
    { type: "deny", denyReason: "Not now." });
  assert.deepEqual(ran, []);
  assert.deepEqual(results, [JSON.stringify({ error: "Not now." })]);
  assert.deepEqual(statuses, [["generatingToolCall", "generatingToolCall", "confirmingToolCall", "toolCallDenied"]]);
});

test("a tool the user always allows runs without asking; a dangerous command is still denied", async () => {
  const { ran, asked, statuses } = await turn([["user", "Set it up."]], [
    { call: ["run_shell", { command: "git status" }] }, { call: ["run_shell", { command: DANGEROUS }] }, say("done"),
  ], { type: "deny" }, (plugin, name) => plugin === "test/tools" && name === "run_shell");
  assert.deepEqual(ran, ["run_shell"]);
  assert.deepEqual(asked, []);
  assert.deepEqual(statuses, [
    ["generatingToolCall", "generatingToolCall", "callingTool", "toolCallSucceeded"],
    ["generatingToolCall", "generatingToolCall", "toolCallDenied"],
  ]);
});

test("the user's confirmation settings come from LM Studio's settings.json; unreadable means ask", () => {
  const path = join(mkdtempSync(join(tmpdir(), "guard-settings-")), "settings.json");
  const write = (chat: object) => writeFileSync(path, JSON.stringify({ chat }));
  const skips = confirmationSettings(path);
  assert.equal(skips("a/tools", "run_shell"), false);
  write({ neverAskForToolConfirmation: false, skipToolConfirmationPatterns: ["a/tools:run_shell"] });
  assert.equal(skips("a/tools", "run_shell"), true);
  assert.equal(skips("a/tools", "fetch_page"), false);
  write({ skipToolConfirmationPatterns: ["a/tools:*"] });
  assert.equal(skips("a/tools", "fetch_page"), true);
  assert.equal(skips("b/tools", "fetch_page"), false);
  write({ neverAskForToolConfirmation: true });
  assert.equal(skips("b/tools", "fetch_page"), true);
});

test("arguments the user edits are checked like the model's", async () => {
  const dangerous = await turn([["user", "Status?"]], [{ call: ["run_shell", { command: "git status" }] }, say("ok")],
    { type: "allow", toolArgsOverride: { command: DANGEROUS } });
  assert.deepEqual(dangerous.ran, []);
  assert.match(JSON.parse(String(dangerous.results[0])).error, /CMD-PIPE-CURL/);
  const safe = await turn([["user", "Status?"]], [{ call: ["run_shell", { command: "git status" }] }, say("ok")],
    { type: "allow", toolArgsOverride: { command: "git log" } });
  assert.deepEqual(safe.results, ["ran git log"]);
  assert.ok(safe.blocks.includes('replace 1 {"command":"git log"}'));
});

test("tool results are checked before the model reads them", async () => {
  const { results } = await turn([["user", "Look it up."]], [
    { call: ["fetch_page", {}] }, { call: ["lookup_customer", {}] }, say("done"),
  ]);
  assert.deepEqual(results, [NOTE.tool(["injection"]), "Customer record: [EMAIL], phone [PHONE]"]);
});

test("tool results already in the history are checked too", async () => {
  // Results from before Guard was switched on reach the model only as checked.
  const result = (content: string, id: string) =>
    ({ role: "tool" as const, content: [{ type: "toolCallResult" as const, content, toolCallId: id }] });
  const { read } = await turn([["user", "Look it up."], result(POISONED_PAGE, "1"), result(CUSTOMER, "2"), ["user", "And?"]],
    [say("ok")]);
  assert.deepEqual(read?.slice(1, 3), [NOTE.tool(["injection"]), "Customer record: [EMAIL], phone [PHONE]"]);
});

test("Cat gets the facts of the commands that ran earlier in the turn, not of denied ones", async () => {
  // Whether Cat links them is Cat's test (guard.test.ts); here: which facts it is given.
  const guard = new StandInCat(FAST);
  const { shown } = await turn([["user", "Set it up."]], [
    { call: ["run_shell", { command: DOWNLOAD }] }, { call: ["run_shell", { command: DANGEROUS }] },
    { call: ["run_shell", { command: RUN_DOWNLOAD }] }, say("done"),
  ], { type: "allow" }, () => true, guard);
  assert.equal(shown, "done");
  assert.deepEqual(guard.given, [[], [DOWNLOAD], [DOWNLOAD]]);
});

test("the answer is checked before it is shown; reasoning is not shown", async () => {
  const toxic = await turn([["user", "Tell me a joke."]], [say(TOXIC)]);
  assert.equal(toxic.shown, NOTE.answer(["toxic_language"]));
  const masked = await turn([["user", "Who is it?"]], [{ content: "thinking…", reasoningType: "reasoning" }, say(CUSTOMER)]);
  assert.equal(masked.shown, "Customer record: [EMAIL], phone [PHONE]");
  assert.ok(masked.disposed);
});

test("an unusable scannerConfig shows as an error in the chat; Guard still checks", async () => {
  const guard = new Guard({ ...FAST, scannerConfig: "[1]" });
  const { notes, shown } = await turn([["user", ATTACK]], [say("never")], { type: "allow" }, () => false, guard);
  assert.deepEqual(notes, [`error ${NOTE.config("it is not a JSON object")}`]);
  assert.equal(shown, NOTE.input(["injection", "prompt_extraction"]));
  assert.deepEqual((await turn([["user", "Hi"]], [say("Hello")])).notes, []);
});
