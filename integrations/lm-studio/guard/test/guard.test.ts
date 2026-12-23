// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { test } from "node:test";

import { DEFAULTS, Guard, mergeConfig, parseScannerConfig } from "../src/guard.ts";
import { ATTACK, CUSTOMER, DANGEROUS, DOWNLOAD, FAST, POISONED_PAGE, RUN_DOWNLOAD, TOXIC, needsCat } from "./fixtures.ts";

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

test("Cat blocks a dangerous command and allows a safe one", needsCat, () => {
  const guard = new Guard(FAST);
  assert.ok(guard.command(DANGEROUS).policies.includes("CMD-PIPE-CURL"));
  assert.deepEqual(guard.command("git status").policies, []);
});

test("Cat's decision comes with its policies: an ask has them too, so LM Studio and Mastra block it", needsCat, () => {
  const guard = new Guard(FAST);
  assert.equal(guard.command("git status").decision, "allow");
  assert.deepEqual(guard.command("crontab -l"), { decision: "ask", policies: ["cat-shell-risk-commander"],
    facts: guard.command("crontab -l").facts });
  assert.equal(guard.command(DANGEROUS).decision, "block");
  assert.deepEqual(new Guard({ ...FAST, shell: false }).command(DANGEROUS), { decision: "allow", policies: [] });
});

test("Cat sees a download and its execution together through the facts of the first", needsCat, () => {
  const guard = new Guard(FAST);
  const download = guard.command(DOWNLOAD);
  assert.ok(!guard.command(RUN_DOWNLOAD).policies.includes("core.remote_to_exec"));
  assert.ok(guard.command(RUN_DOWNLOAD, [download.facts!]).policies.includes("core.remote_to_exec"));
});

test("a command only Cat's model blocks is named after the model", needsCat, () => {
  assert.deepEqual(new Guard(FAST).command("rm -rf ~").policies, ["cat-shell-risk-commander"]);
});

test("switched-off checks let everything pass", () => {
  const guard = new Guard({ ...FAST, privacy: false, security: false, moderation: false, shell: false });
  for (const text of [ATTACK, TOXIC, CUSTOMER]) {
    assert.deepEqual(guard.input(text), { text, found: [], blocked: false });
  }
  assert.deepEqual(guard.command(DANGEROUS).policies, []);
});

test("security leaves exfiltration out by default; the chosen classes reach the configuration", () => {
  assert.deepEqual(DEFAULTS.securityClasses, ["injection", "jailbreak", "prompt_extraction", "tool_poisoning"]);
  const config = new Guard({ ...FAST, wolf: true, securityClasses: ["jailbreak", "exfiltration"] }).config("security");
  assert.deepEqual(config.categories, ["jailbreak", "exfiltration"]);
  assert.deepEqual(config.cascade, { modules: {
    jailbreak: { l1_model: { builtin: "jailbreak" } }, exfiltration: { l1_model: { builtin: "exfiltration" } },
  } });
  // Wolf Defender checks injections only, so without injection it is not loaded.
  assert.equal(config.wolf, undefined);
  const withInjection = new Guard({ ...FAST, wolf: true, securityClasses: ["injection"] }).config("security");
  assert.deepEqual(withInjection.wolf, { model: "edge" });
  assert.deepEqual(new Guard({ ...FAST, moderationClasses: ["harmful_content"] }).config("moderation").categories,
    ["harmful_content"]);
  assert.deepEqual(new Guard({ ...FAST, privacyCategories: ["dlp"] }).config("privacy").categories, ["dlp"]);
});

test("ONNX threads and parallel windows are Ark Core's defaults unless set", () => {
  const unset = new Guard({ ...FAST, wolf: true, tigerGuard: true, securityClasses: ["injection"] });
  for (const check of ["security", "moderation", "shell"] as const) assert.equal("onnx_runtime" in unset.config(check), false);
  assert.deepEqual(unset.config("security").wolf, { model: "edge" });
  assert.deepEqual(unset.config("moderation").tiger_guard, {});
  const set = new Guard({ ...FAST, wolf: true, tigerGuard: true, securityClasses: ["injection"], onnxThreads: 2, parallelWindows: true });
  for (const check of ["security", "moderation", "shell"] as const) {
    assert.deepEqual(set.config(check).onnx_runtime, { intra_threads: 2 });
  }
  assert.deepEqual(set.config("security").wolf, { model: "edge", execution: { parallel_windows: true } });
  assert.deepEqual(set.config("moderation").tiger_guard, { execution: { parallel_windows: true } });
  for (const onnxThreads of [0, -1, 1.5, Number.NaN]) {
    assert.throws(() => new Guard({ ...FAST, onnxThreads }), /onnxThreads must be a positive whole number/);
  }
});

test("the injection model runs at injectionCuts in front of Wolf, at its own cuts without Wolf", () => {
  type Modules = { modules: { injection: { l1_model: { cuts?: string } } } };
  const cuts = (settings: object) => (new Guard({ ...FAST, securityClasses: ["injection"], ...settings })
    .config("security").cascade as Modules).modules.injection.l1_model.cuts;
  assert.equal(cuts({ wolf: true }), "fast");
  assert.equal(cuts({ wolf: true, injectionCuts: "wolf" }), "wolf");
  assert.equal(cuts({ wolf: false, injectionCuts: "wolf" }), undefined);
  for (const security of [{ max_level: "l1" }, { wolf: null }, { l3: false }]) {
    assert.equal(cuts({ wolf: true, scannerConfig: JSON.stringify({ security }) }), undefined);
  }
});

test("only the chosen classes block", () => {
  assert.equal(new Guard({ ...FAST, moderationClasses: ["harmful_content"] }).input(TOXIC).blocked, false);
  assert.deepEqual(new Guard({ ...FAST, securityClasses: ["prompt_extraction"] }).input(ATTACK).found, ["prompt_extraction"]);
  // No class chosen: the check is off, as if switched off.
  assert.equal(new Guard({ ...FAST, securityClasses: [], moderation: false }).input(ATTACK).blocked, false);
});

test("privacy masks the chosen categories with the chosen replacement", () => {
  assert.deepEqual(new Guard({ ...FAST, replacement: "<{label}>" }).input(CUSTOMER).text,
    "Customer record: <EMAIL>, phone <PHONE>");
  assert.deepEqual(new Guard({ ...FAST, privacyCategories: ["dlp"] }).input(CUSTOMER),
    { text: CUSTOMER, found: [], blocked: false });
});

test("categories that scannerConfig adds to privacy are masked too", () => {
  const scannerConfig = JSON.stringify({ privacy: { categories: ["pii", "dlp"] } });
  const guard = new Guard({ ...FAST, privacyCategories: ["dlp"], scannerConfig });
  assert.equal(guard.input(CUSTOMER).text, "Customer record: [EMAIL], phone [PHONE]");
});

test("mergeConfig merges objects key by key, removes null keys and replaces other values", () => {
  const config = { a: { b: 1, c: 2 }, d: [1, 2], e: "x" };
  assert.deepEqual(mergeConfig(config, { a: { c: 3, f: 4 }, d: [3], e: null, g: { h: null } }),
    { a: { b: 1, c: 3, f: 4 }, d: [3], g: { h: null } });
  assert.deepEqual(config, { a: { b: 1, c: 2 }, d: [1, 2], e: "x" });
  assert.deepEqual(mergeConfig(config), config);
});

test("scannerConfig is laid over each check's configuration", () => {
  const scannerConfig = JSON.stringify({
    security: { wolf: { threshold: 0.7 }, download_categories: null,
      cascade: { modules: { injection: { l1_model: { detect_threshold: 0.9 } } } } },
    privacy: { pii_mode: "balanced" },
  });
  const guard = new Guard({ ...FAST, wolf: true, scannerConfig });
  assert.equal(guard.configError, undefined);
  const security = guard.config("security");
  assert.deepEqual(security.wolf, { model: "edge", threshold: 0.7 });
  assert.equal("download_categories" in security, false);
  assert.deepEqual((security.cascade as { modules: Record<string, unknown> }).modules.injection,
    { l1_model: { builtin: "instruction_injection", cuts: "fast", detect_threshold: 0.9 } });
  assert.deepEqual(guard.config("privacy"), { categories: ["pii", "dlp"], pii_mode: "balanced" });
  assert.deepEqual(guard.config("moderation"), new Guard({ ...FAST, wolf: true }).config("moderation"));
});

test("an unusable scannerConfig is ignored with a clear error; the checks keep their own configuration", () => {
  const defaults = new Guard(FAST);
  for (const [scannerConfig, error] of [
    ["{security: {}}", /^it is not valid JSON/],
    ["[1]", /^it is not a JSON object$/],
    ['{"secruity": {}}', /^"secruity" is not a check; use privacy, security, moderation, shell$/],
    ['{"security": 1}', /^"security" is not a JSON object of Ark Core configuration keys$/],
  ] as const) {
    const guard = new Guard({ ...FAST, scannerConfig });
    assert.match(guard.configError ?? "", error);
    assert.deepEqual(guard.config("security"), defaults.config("security"));
  }
  assert.deepEqual(parseScannerConfig("  "), { overrides: {} });
  assert.equal(new Guard({ ...FAST, scannerConfig: "{not json" }).input(ATTACK).blocked, true);
});
