// SPDX-License-Identifier: MIT
// The thread of ../../../common/worker.ts with the real Ark Core; Privacy needs no model download.
import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { Worker } from "node:worker_threads";

import { WorkerGuard } from "../src/shared/worker.ts";

const PRIVACY = { privacy: true, security: false, moderation: false, shell: false };

test("the checks answer from a thread, each call its own text", async () => {
  const guard = new WorkerGuard(PRIVACY);
  await guard.load();
  const texts = await Promise.all(["Mail jane.doe@example.com", "Hello"].map((text) => guard.input(text)));
  assert.deepEqual(texts.map((t) => t.text), ["Mail [EMAIL]", "Hello"]);
});

test("an error of a check reaches the caller, and other settings still work", async () => {
  await assert.rejects(new WorkerGuard({ ...PRIVACY, onnxThreads: 0 }).input("Hello"), /onnxThreads/);
  assert.equal((await new WorkerGuard(PRIVACY).input("Hello")).text, "Hello");
});

test("when the thread ends, waiting calls fail and the next call starts a new one", async () => {
  const guard = new WorkerGuard(PRIVACY);
  mock.method(Worker.prototype, "postMessage", function (this: Worker) { void this.terminate(); }, { times: 1 });
  await assert.rejects(guard.input("Hello"), /the check thread ended/);
  assert.equal((await guard.input("Hello")).text, "Hello");
});

test("findings come back as pieces of the text, counted in bytes", async () => {
  assert.deepEqual(await new WorkerGuard(PRIVACY).pieces("Grüße an jane.doe@example.com – bye"),
    ["Grüße an ", { label: "EMAIL", value: "jane.doe@example.com", from: ["pii"] }, " – bye"]);
});
