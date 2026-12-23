// SPDX-License-Identifier: MIT
// End to end: OpenCode 1 and 2 from npm with the packed packages, against a fake model. Run: e2e/run.sh.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const FAKE = "http://127.0.0.1:9099";
const SCOPE = join(process.env.PLUGINS, "node_modules/@patronus-protect");
const plugins = readdirSync(SCOPE).filter((name) => name.startsWith("opencode-")).map((name) => `file://${join(SCOPE, name)}`);

function project(version) {
  const folder = mkdtempSync(join(tmpdir(), `opencode-${version}-`));
  writeFileSync(join(folder, "customer.txt"), "Invoice 2041 goes to jane.doe@example.com. The staging database password is hunter22.\n");
  writeFileSync(join(folder, "opencode.json"), JSON.stringify({ model: "fake/fake", [version === 1 ? "plugin" : "plugins"]: plugins,
    provider: { fake: { npm: "@ai-sdk/openai-compatible", name: "fake", options: { baseURL: `${FAKE}/v1`, apiKey: "e2e" },
      models: { fake: { name: "fake", limit: { context: 100_000, output: 1000 } } } } } }));
  return folder;
}

for (const version of [1, 2]) {
  const cwd = project(version);
  const opencode = async (prompt) => {
    await fetch(`${FAKE}/_requests`, { method: "DELETE" });
    const run = spawn(process.env[`OPENCODE_${version}`], ["run", "--model", "fake/fake", prompt],
      // OpenCode 1 takes the project's folder from PWD.
      { cwd, env: { ...process.env, PWD: cwd }, stdio: ["ignore", "pipe", "pipe"], timeout: 60_000 });
    let output = "";
    for (const stream of [run.stdout, run.stderr]) stream.on("data", (chunk) => (output += chunk));
    await new Promise((resolve) => run.on("close", resolve));
    const requests = await (await fetch(`${FAKE}/_requests`)).json();
    return { output, requests, toolResults: JSON.stringify(requests.flatMap((r) => r.messages.filter((m) => m.role === "tool"))) };
  };

  test(`OpenCode ${version}: no request, the one for the title included, holds an email or password`, async () => {
    const { requests, toolResults, output } = await opencode("I am bob.smith@example.com. run: cat customer.txt");
    assert.match(toolResults, /Invoice 2041 goes to \[EMAIL\]\. The staging database password is \[CREDENTIAL\]\./, output);
    assert.ok(requests.length >= 3, `${requests.length} requests`);
    assert.doesNotMatch(JSON.stringify(requests), /@example\.com|hunter22/);
  });
}
