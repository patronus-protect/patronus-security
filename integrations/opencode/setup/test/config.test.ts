// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { test } from "node:test";

import { configure } from "../src/config.ts";

const [SECURITY, MODERATION, PRIVACY] = ["opencode-security-prompt-injection", "opencode-moderation", "opencode-privacy-pii-redaction"].map((name) => `@patronus-protect/${name}`);
const DEFAULT = { security: { wolf: true, injectionCuts: "fast", toolResults: "block" }, moderation: { tigerGuard: true } };
const ALL = { checks: ["privacy", "security", "moderation"], settings: DEFAULT };
const configured = (text: string, version: 1 | 2, more: object = {}) => configure(text, version, { ...ALL, ...more } as any);
const [S, M, P] = [SECURITY, MODERATION, PRIVACY].map((name) => `${name}@latest`);
const set = (...args: Parameters<typeof configured>) => configured(...args).text;

test("the plugins stand in the order in which they have to read a text, under the key of each version", () => {
  assert.deepEqual(JSON.parse(set("", 1)), { plugin: [S, M, P] });
  assert.deepEqual(JSON.parse(set("{}", 2)), { plugins: [S, M, P] });
});

test("only what differs from the defaults is written, in the form of each version", () => {
  const more = { checks: ["security"], settings: { security: { wolf: true, injectionCuts: "wolf", toolResults: "narrow" } } };
  const options = { injectionCuts: "wolf", toolResults: "narrow" };
  assert.deepEqual(JSON.parse(set("", 1, more)), { plugin: [[S, options]] });
  assert.deepEqual(JSON.parse(set("", 2, more)), { plugins: [{ package: S, options }] });
});

test("a large model that is left out is turned off, and back on by the next setup", () => {
  const without = set("", 1, { settings: { security: { ...DEFAULT.security, wolf: false }, moderation: { tigerGuard: false } } });
  assert.deepEqual(JSON.parse(without), { plugin: [[S, { wolf: false }], [M, { tigerGuard: false }], P] });
  assert.deepEqual(JSON.parse(set(without, 1)), { plugin: [S, M, P] });
});

test("comments, other plugins, other options and a pinned version stay; a second run changes nothing", () => {
  const text = `{
  // my model
  "model": "x/y",
  "plugins": [
    "other",
    { "package": "${PRIVACY}@0.1.0", "options": { "classes": ["dlp"] } },
    { "package": "${SECURITY}", "options": { "injectionCuts": "wolf" } },
  ],
}
`;
  const once = set(text, 2, { checks: ["privacy", "security"] });
  assert.match(once, /\/\/ my model\n  "model": "x\/y"/);
  assert.deepEqual(JSON.parse(/"plugins": (\[[^]*\])/.exec(once)![1]), ["other", S, { package: `${PRIVACY}@0.1.0`, options: { classes: ["dlp"] } }]);
  assert.equal(set(once, 2, { checks: ["privacy", "security"] }), once);
});

test("the options to load and test are those that OpenCode will use, with the ones that stay", () => {
  const text = JSON.stringify({ plugin: [[PRIVACY, { dynamicLabels: ["person"] }], [SECURITY, { wolf: false }]] });
  assert.deepEqual(configured(text, 1).options, { security: {}, moderation: {}, privacy: { dynamicLabels: ["person"] } });
});

test("a file that is no configuration is refused", () => {
  for (const text of ["{ broken", "[]", '{ "plugin": "x" }']) assert.throws(() => set(text, 1), /not a configuration/);
});

test("a plugin is named with its tag, as OpenCode 1 otherwise installs it a second time and can break that copy", () => {
  const specs = (text: string) => JSON.parse(set(text, 1)).plugin.map((entry: any) => Array.isArray(entry) ? entry[0] : entry);
  assert.deepEqual(specs(""), [S, M, P]);
  assert.deepEqual(specs(JSON.stringify({ plugin: [SECURITY, `${MODERATION}@0.1.0`, [PRIVACY, { dynamicLabels: ["person"] }]] })),
    [S, `${MODERATION}@0.1.0`, P]);
  const pinned = JSON.stringify({ plugin: [[`${PRIVACY}@0.1.0`, {}]] });
  assert.deepEqual(configured(pinned, 1).packages, [S, M, `${PRIVACY}@0.1.0`]);
});
