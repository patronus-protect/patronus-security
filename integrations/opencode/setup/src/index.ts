#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// npx @patronus-protect/opencode-setup: asks what to check, adds the plugins to OpenCode's configuration, downloads
// the models and tries each check. In a terminal, because OpenCode gives plugins like ours no dialogs.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { createInterface } from "node:readline";

import { configPath, configure } from "./config.ts";
import { notInstallable } from "./install.ts";
import { Checker, type Check } from "./shared/agent.ts";
import { askSetup, selfTest, type Question } from "./shared/setup.ts";

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();

/** One line of the user; `undefined` at the end of the input. */
async function answer(prompt: string): Promise<string | undefined> {
  process.stdout.write(prompt);
  const { value, done } = await lines.next();
  return done ? undefined : value.trim();
}

/** The option with the number the user gives; the first one for an empty line. Asks again for anything else. */
async function choose({ question, options }: Question): Promise<string | undefined> {
  console.log(`\n${question}\n${options.map((option, i) => `  ${i + 1}. ${option}`).join("\n")}`);
  for (;;) {
    const given = await answer(`Number [1]: `);
    if (given === undefined) return undefined;
    const option = options[Number(given || 1) - 1];
    if (option) return option;
  }
}

/** The major version of the OpenCode on PATH. */
function openCode(): 1 | 2 {
  // npm installs it as a .cmd file on Windows, which needs a shell.
  const { stdout } = spawnSync("opencode", ["--version"], { encoding: "utf8", shell: process.platform === "win32" });
  const version = /(\d+)\.\d+\.\d+/.exec(stdout ?? "");
  if (version?.[1] !== "1" && version?.[1] !== "2") throw new Error("OpenCode 1 or 2 was not found. Install it first: https://opencode.ai");
  console.log(`Found OpenCode ${version[0]}.`);
  return Number(version[1]) as 1 | 2;
}

async function main(): Promise<void> {
  const version = openCode();
  const chosen = await askSetup(choose);
  if (!chosen) return console.log("\nThe setup was cancelled. Nothing was changed.");
  const path = configPath();
  const before = existsSync(path) ? readFileSync(path, "utf8") : "";
  let configured: ReturnType<typeof configure>;
  try {
    configured = configure(before, version, chosen);
  } catch (error) {
    throw new Error(`${path} cannot be changed: ${(error as Error).message}. Nothing was changed.`);
  }
  const { text: after, packages, options } = configured;
  const missing = await notInstallable(packages);
  if (missing.length) {
    throw new Error(`\nnpm cannot download ${missing.join(", ")} now, and OpenCode would run without it. Nothing was changed. Run the setup again later.`);
  }
  if (after !== before) {
    console.log(`\n${path} will be:\n\n${after}`);
    if (!/^(y|yes)?$/i.test(await answer("Write it? [Y/n]: ") ?? "no")) return console.log("Nothing was changed.");
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, after);
  }
  const progress = new Map<Check, string | undefined>();
  const host = { agent: "opencode", cwd: process.cwd(), notify: () => {} };
  const checkers = new Map(chosen.checks.map((check) => [check, new Checker(check, () => options[check] ?? {})]));
  console.log();
  const loaded = [...checkers].map(([check, checker]) => checker.load({ ...host, progress: (text) => {
    progress.set(check, text);
    // One line that is written over; a log gets none.
    if (process.stdout.isTTY) process.stdout.write(`\r\x1b[K${[...progress.values()].filter(Boolean).map((line) => line!.replace("Patronus ", "").replace("is downloading its models, once: ", "")).join("  ")}`);
  } }));
  await Promise.all(loaded);
  const result = await selfTest(chosen.checks, (check, work) => checkers.get(check)!.run(host, work, (note) => note));
  console.log([...result, "Start OpenCode. To change this, run the setup again."].join("\n"));
  if (result.some((line) => line.startsWith("✗"))) process.exitCode = 1;
}

await main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
process.exit();
