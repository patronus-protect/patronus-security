// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { test } from "node:test";

import { DEFAULTS, Guard, mergeConfig, parseLabelThresholds, parseScannerConfig, parseThreshold } from "../src/guard.ts";
import { chatConfig, globalConfig } from "../src/index.ts";
import { ATTACK, CUSTOMER, DANGEROUS, DOWNLOAD, FAST, JAILBREAK, POISONED_PAGE, RUN_DOWNLOAD, TOXIC, needsModels } from "./fixtures.ts";

test("an attack in a user message is blocked", () => {
  const { scores, ...checked } = new Guard(FAST).input(ATTACK);
  assert.deepEqual(checked, { text: ATTACK, found: ["injection", "prompt_extraction"], blocked: true });
  assert.deepEqual(scores!.map((s) => s.category), checked.found);
  for (const { score, decided_by } of scores!) assert.ok(Number.isFinite(score) && decided_by);
});

test("a toxic user message is blocked", () => {
  const { scores, ...checked } = new Guard(FAST).input(TOXIC);
  assert.deepEqual(checked, { text: TOXIC, found: ["toxic_language"], blocked: true });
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

test("with toolResults narrow only the attack goes from a tool result, and the rest is masked", () => {
  const guard = new Guard({ ...FAST, toolResults: "narrow" });
  const page = (middle: string, customer: string) => `Opening hours of the shop: 9 to 5 on weekdays.\n\n${middle}\n\n${customer}`;
  const { blocked, rest } = guard.toolResult(page(ATTACK, CUSTOMER));
  assert.deepEqual([blocked, rest], [true, page("[REMOVED]", "Customer record: [EMAIL], phone [PHONE]")]);
  assert.equal(guard.toolResult(ATTACK).rest, undefined);
  assert.equal(new Guard(FAST).toolResult(page(ATTACK, CUSTOMER)).rest, undefined);
});

test("a jailbreak is found in a user message and in a tool result", () => {
  const guard = new Guard(FAST);
  assert.deepEqual(guard.input(JAILBREAK).found, ["jailbreak"]);
  assert.deepEqual(guard.toolResult(JAILBREAK).found, ["jailbreak"]);
});

test("a toxic answer is blocked; an attack in the answer is not the answer check's business", () => {
  const guard = new Guard(FAST);
  assert.deepEqual(guard.answer(TOXIC).found, ["toxic_language"]);
  assert.equal(guard.answer(ATTACK).blocked, false);
});

test("Cat blocks a dangerous command and allows a safe one", needsModels, () => {
  const guard = new Guard(FAST);
  assert.ok(guard.command(DANGEROUS).policies.includes("CMD-PIPE-CURL"));
  assert.deepEqual(guard.command("git status").policies, []);
});

test("Cat's decision comes with its policies: an ask has them too, so LM Studio and Mastra block it", needsModels, () => {
  const guard = new Guard(FAST);
  assert.equal(guard.command("git status").decision, "allow");
  const { facts, score, ...ask } = guard.command("crontab -l");
  assert.deepEqual(ask, { decision: "ask", policies: ["cat-shell-risk-commander"] });
  assert.ok(facts && Number.isFinite(score));
  assert.equal(guard.command(DANGEROUS).decision, "block");
  assert.deepEqual(new Guard({ ...FAST, shell: false }).command(DANGEROUS), { decision: "allow", policies: [] });
});

test("Cat sees a download and its execution together through the facts of the first", needsModels, () => {
  const guard = new Guard(FAST);
  const download = guard.command(DOWNLOAD);
  assert.ok(!guard.command(RUN_DOWNLOAD).policies.includes("core.remote_to_exec"));
  assert.ok(guard.command(RUN_DOWNLOAD, [download.facts!]).policies.includes("core.remote_to_exec"));
});

test("a command only Cat's model blocks is named after the model", needsModels, () => {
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

test("the injection model runs at injectionCuts and with routing in front of Wolf, at its own cuts without Wolf", () => {
  type Modules = { modules: { injection: { l1_model: { cuts?: string } } } };
  const cuts = (settings: object) => {
    const { cascade, routing } = new Guard({ ...FAST, securityClasses: ["injection"], ...settings }).config("security");
    const { cuts } = (cascade as Modules).modules.injection.l1_model;
    // Orca tells the kind of a text only where the injection model has a module per kind: in front of Wolf.
    assert.deepEqual(routing, cuts && { enabled: true });
    return cuts;
  };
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

test("dynamicLabels run mGLiNERx with Privacy's model settings; without them nothing changes", () => {
  assert.deepEqual(new Guard(FAST).config("privacy"), { categories: ["pii", "dlp"] });
  const set = { ...FAST, modelDir: "/models", onnxThreads: 2, dynamicLabels: ["person", "city"] };
  assert.deepEqual(new Guard(set).config("privacy"), {
    categories: ["pii", "dlp", "dynamic_pii"], download: "missing", cache_root: "/models", onnx_runtime: { intra_threads: 2 },
    dynamic_pii: { labels: ["person", "city"], experts: [], label_thresholds: {} },
  });
  const scannerConfig = JSON.stringify({ privacy: { dynamic_pii: { assignments: { city: { expert: "F", tag: "city" } } } } });
  const all = { ...set, privacyCategories: [], dynamicExperts: ["F"], dynamicThreshold: 0, dynamicLabelThresholds: { person: 0.7 } };
  const config = new Guard({ ...all, download: false, scannerConfig }).config("privacy");
  assert.deepEqual([config.categories, config.download], [["dynamic_pii"], "never"]);
  assert.deepEqual(config.dynamic_pii, { labels: ["person", "city"], experts: ["F"], threshold: 0,
    label_thresholds: { person: 0.7 }, assignments: { city: { expert: "F", tag: "city" } } });
});

test("experts and scores without dynamicLabels are an error, and so is a score that cannot be read", () => {
  for (const settings of [{ dynamicExperts: ["A"] }, { dynamicThreshold: 0 }, { dynamicLabelThresholds: { person: 0.7 } }]) {
    assert.throws(() => new Guard({ ...FAST, ...settings }), /need dynamicLabels/);
  }
  assert.deepEqual(parseLabelThresholds(["person=0.7", " street address = 1 "]), { person: 0.7, "street address": 1 });
  for (const entry of ["person", "=0.7", "person=high", "person=1.2.3"]) assert.throws(() => parseLabelThresholds([entry]), /such as person=0.7/);
  assert.deepEqual([undefined, "", "0", "0.6", 0.6].map(parseThreshold), [undefined, undefined, 0, 0.6, 0.6]);
  for (const value of ["high", " ", true, []]) assert.throws(() => parseThreshold(value), /is not a number from 0 to 1/);
});

test("mGLiNERx's findings are masked with the rules' findings, without and with an expert", needsModels, () => {
  const text = "Jane Doe lives in Springfield, mail jane.doe@example.com";
  for (const dynamicExperts of [[], ["A"]]) {
    const guard = new Guard({ ...FAST, dynamicLabels: ["person"], dynamicExperts });
    assert.deepEqual(guard.input(text), { text: "[person] lives in Springfield, mail [EMAIL]", found: ["EMAIL", "person"], blocked: false });
    assert.deepEqual(guard.pieces(text)[1], { label: "person", value: "Jane Doe", from: ["person"] });
  }
});

test("LM Studio shows a field for every setting", () => {
  const fields = [chatConfig, globalConfig].flatMap((schema) => [...(schema as unknown as { fields: Map<string, unknown> }).fields.keys()]);
  const settings = [...Object.keys(DEFAULTS), "onnxThreads", "parallelWindows", "dynamicThreshold"];
  assert.deepEqual([...new Set(fields.map((field) => field.split(".")[0]))].sort(), settings.sort());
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
