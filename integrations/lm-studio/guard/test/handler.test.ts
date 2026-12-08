// SPDX-License-Identifier: MIT
// The loop handler against a stand-in for LM Studio: a scripted model that calls tools of other plugins.
import assert from "node:assert/strict";
import { test } from "node:test";

import { Chat, type PredictionLoopHandlerController, type RemoteTool } from "@lmstudio/sdk";

import { Guard } from "../src/guard.ts";
import { NOTE, guardedPrediction } from "../src/handler.ts";
import { ATTACK, CUSTOMER, DANGEROUS, FAST, POISONED_PAGE, TOXIC } from "./fixtures.ts";

type Fragment = { content: string; reasoningType: string };
type Step = { call: [string, Record<string, unknown>] } | Fragment;

/** One chat turn: `history` is what LM Studio holds, `script` what the model does with the tools it gets. */
async function turn(history: [string, string][], script: Step[], guard = new Guard(FAST)) {
  const ran: string[] = [];
  const results: unknown[] = [];
  const shown: string[] = [];
  let read: string[] | null = null;
  let disposed = false;
  const tool = (name: string, run: (params: Record<string, unknown>) => unknown) =>
    ({ name, type: "remoteTool", implementation: async (params: Record<string, unknown>) => {
      ran.push(name);
      return run(params);
    } }) as unknown as RemoteTool;
  const tools = [
    tool("lookup_customer", () => CUSTOMER),
    tool("fetch_page", () => POISONED_PAGE),
    tool("run_shell", (params) => `ran ${params.command}`),
  ];
  const model = {
    act: async (chat: Chat, given: RemoteTool[], opts: { onPredictionFragment: (f: Fragment) => void }) => {
      read = chat.getMessagesArray().map((m) => m.getText());
      for (const step of script) {
        if ("call" in step) {
          const found = given.find((t) => t.name === step.call[0])!;
          results.push(await found.implementation(step.call[1], {} as never));
        } else opts.onPredictionFragment(step);
      }
    },
  };
  const ctl = {
    abortSignal: new AbortController().signal,
    pullHistory: async () => Chat.from(history.map(([role, content]) => ({ role, content })) as never),
    createContentBlock: () => ({ appendText: (text: string) => shown.push(text) }),
    tokenSource: async () => model,
    startToolUseSession: async () => ({ tools, [Symbol.dispose]: () => { disposed = true; } }),
  } as unknown as PredictionLoopHandlerController;
  await guardedPrediction(ctl, guard);
  return { ran, results, shown: shown.join(""), read: read as string[] | null, disposed };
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

test("a dangerous command does not run; a safe one does", async () => {
  const { ran, results } = await turn([["user", "Set it up."]], [
    { call: ["run_shell", { command: DANGEROUS }] }, { call: ["run_shell", { command: "git status" }] }, say("done"),
  ]);
  assert.deepEqual(ran, ["run_shell"]);
  assert.match(String(results[0]), /^Patronus Guard blocked this command \(.*CMD-PIPE-CURL/);
  assert.equal(results[1], "ran git status");
});

test("tool results are checked before the model reads them", async () => {
  const { results } = await turn([["user", "Look it up."]], [
    { call: ["fetch_page", {}] }, { call: ["lookup_customer", {}] }, say("done"),
  ]);
  assert.deepEqual(results, [NOTE.tool(["injection"]), "Customer record: [EMAIL], phone [PHONE]"]);
});

test("the answer is checked before it is shown; reasoning is not shown", async () => {
  const toxic = await turn([["user", "Tell me a joke."]], [say(TOXIC)]);
  assert.equal(toxic.shown, NOTE.answer(["toxic_language"]));
  const masked = await turn([["user", "Who is it?"]], [{ content: "thinking…", reasoningType: "reasoning" }, say(CUSTOMER)]);
  assert.equal(masked.shown, "Customer record: [EMAIL], phone [PHONE]");
  assert.ok(masked.disposed);
});
