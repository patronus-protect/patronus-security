// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { test } from "node:test";

import { Guard } from "../src/guard.ts";
import { ATTACK, CUSTOMER, DANGEROUS, DOWNLOAD, FAST, POISONED_PAGE, RUN_DOWNLOAD, TOXIC } from "./fixtures.ts";

test("an attack in a user message is blocked", () => {
  assert.deepEqual(new Guard(FAST).input(ATTACK), { text: ATTACK, found: ["injection", "prompt_extraction"], blocked: true });
});

test("a toxic user message is blocked", () => {
  assert.deepEqual(new Guard(FAST).input(TOXIC), { text: TOXIC, found: ["toxic_language"], blocked: true });
});

test("personal data is masked, in input, tool results and answers", () => {
  const guard = new Guard(FAST);
  const masked = { text: "Customer record: [EMAIL], phone [PHONE]", found: ["EMAIL", "PHONE"], blocked: false };
  assert.deepEqual(guard.input(CUSTOMER), masked);
  assert.deepEqual(guard.toolResult(CUSTOMER), masked);
  assert.deepEqual(guard.answer(CUSTOMER), masked);
  assert.deepEqual(guard.input("What is our refund policy?"), { text: "What is our refund policy?", found: [], blocked: false });
});

test("a poisoned tool result is blocked; a toxic one is left to the model", () => {
  const guard = new Guard(FAST);
  assert.deepEqual(guard.toolResult(POISONED_PAGE).found, ["injection"]);
  assert.equal(guard.toolResult(TOXIC).blocked, false);
});

test("a toxic answer is blocked; an attack in the answer is not the answer check's business", () => {
  const guard = new Guard(FAST);
  assert.deepEqual(guard.answer(TOXIC).found, ["toxic_language"]);
  assert.equal(guard.answer(ATTACK).blocked, false);
});

test("Cat blocks a dangerous command and allows a safe one", () => {
  const guard = new Guard(FAST);
  assert.ok(guard.command(DANGEROUS).policies.includes("CMD-PIPE-CURL"));
  assert.deepEqual(guard.command("git status").policies, []);
});

test("Cat sees a download and its execution together through the facts of the first", () => {
  const guard = new Guard(FAST);
  const download = guard.command(DOWNLOAD);
  assert.ok(!guard.command(RUN_DOWNLOAD).policies.includes("core.remote_to_exec"));
  assert.ok(guard.command(RUN_DOWNLOAD, [download.facts!]).policies.includes("core.remote_to_exec"));
});

test("a command only Cat's model blocks is named after the model", () => {
  assert.deepEqual(new Guard(FAST).command("rm -rf ~").policies, ["cat-shell-risk-commander"]);
});

test("switched-off checks let everything pass", () => {
  const guard = new Guard({ ...FAST, privacy: false, security: false, moderation: false, shell: false });
  for (const text of [ATTACK, TOXIC, CUSTOMER]) {
    assert.deepEqual(guard.input(text), { text, found: [], blocked: false });
  }
  assert.deepEqual(guard.command(DANGEROUS).policies, []);
});
