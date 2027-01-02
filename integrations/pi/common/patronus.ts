// SPDX-License-Identifier: MIT
// What the three Patronus Pi packages share beyond ../../common/agent.ts: flags, session start and messages.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { getAgentDir, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";

import { Checker, NOTE, OPTIONS, filesOf, type Check, type Choices, type Host } from "./agent.ts";
import type { Guard } from "./guard.ts";
import { CHECKS, askSetup, selfTest } from "./setup.ts";

const hostOf = (ctx: ExtensionContext): Host => ({ agent: "pi", cwd: ctx.cwd,
  notify: (message, level) => ctx.hasUI ? ctx.ui.notify(message, level) : console.error(message) });

/** The flags of the settings in agent.ts; those of `classes` are named after the check. */
const FLAGS: Record<Exclude<keyof Choices, "classes">, string> = {
  dynamicLabels: "patronus-dynamic-labels", dynamicExperts: "patronus-dynamic-experts", dynamicThreshold: "patronus-dynamic-threshold",
  dynamicLabelThresholds: "patronus-dynamic-label-thresholds", restore: "patronus-restore",
  injectionCuts: "patronus-cuts", toolResults: "patronus-tool-results", wolf: "patronus-no-wolf", tigerGuard: "patronus-no-tiger",
};

const SETUP = "patronus-setup";
/** On Pi's event bus: each installed package adds itself to the map it gets. */
const INSTALLED = "patronus:installed";

/** Where the setup keeps its answers, as Pi has no settings for extensions. */
const savedPath = () => join(getAgentDir(), "patronus.json");

/** The answers of the setup; none without a file, or with one that cannot be read. */
function saved(): Choices {
  try {
    return JSON.parse(readFileSync(savedPath(), "utf8")) ?? {};
  } catch {
    return {};
  }
}

/** One check of one package: its flags, and the checker built from them for each session. */
export class Patronus {
  private readonly pi: ExtensionAPI;
  private readonly check: Check;
  private readonly checker: Checker;

  constructor(pi: ExtensionAPI, check: Check) {
    this.pi = pi;
    this.check = check;
    const options = Object.entries(OPTIONS[check]).map(([name, option]) =>
      ({ ...option, name, flag: name === "classes" ? `patronus-${check}` : FLAGS[name as keyof typeof FLAGS] }));
    this.checker = new Checker(check, () => Object.fromEntries(options.map(({ name, flag, default: value }) =>
      [name, value === true ? pi.getFlag(flag) !== true : pi.getFlag(flag) ?? saved()[name as keyof Choices]])), (name) => `--${FLAGS[name as keyof typeof FLAGS]}`);
    for (const { flag, title, description, default: value } of options) {
      const about = `Patronus ${this.checker.name}, ${title}: ${description}`;
      if (value === true) pi.registerFlag(flag, { type: "boolean", default: false, description: `Turn off ${about}` });
      else pi.registerFlag(flag, { type: "string", description: value ? `${about} (default ${value})` : about });
    }
    pi.events.on(INSTALLED, (packages) => void (packages as Map<Check, Patronus>).set(check, this));
    pi.on("session_start", (_event, ctx) => {
      // The first of the packages has the command for all.
      if (!pi.getCommands().some(({ name }) => name === SETUP)) {
        pi.registerCommand(SETUP, { description: "Choose how Patronus checks, download its models and test them", handler: (_args, ctx) => this.setUp(ctx) });
      }
      this.load(ctx);
    });
    // Pi throws when a session's context is used after its end.
    pi.on("session_shutdown", () => this.checker.reset());
  }

  /** Loads the models with the settings of now. */
  private load(ctx: ExtensionContext): void {
    const { hasUI, ui } = ctx;
    this.checker.reset();
    // What an earlier load showed: it is silent from now on.
    ui.setWidget(`patronus-${this.check}`, undefined);
    void this.checker.load({ ...hostOf(ctx),
      ...(hasUI ? { progress: (text) => ui.setWidget(`patronus-${this.check}`, text ? [text] : undefined) } : {}) });
  }

  /** Asks the questions for the installed packages, keeps the answers, and tests the checks. */
  private async setUp(ctx: ExtensionContext): Promise<void> {
    const packages = new Map<Check, Patronus>();
    this.pi.events.emit(INSTALLED, packages);
    const installed = CHECKS.filter((check) => packages.has(check));
    const chosen = await askSetup(({ question, options }) => ctx.ui.select(question, options), installed);
    if (!chosen) return ctx.ui.notify("The setup was cancelled. Nothing was changed.", "info");
    const { injectionCuts, toolResults } = chosen;
    if (packages.has("security")) writeFileSync(savedPath(), `${JSON.stringify({ ...saved(), injectionCuts, toolResults }, null, 2)}\n`);
    for (const patronus of packages.values()) patronus.load(ctx);
    const lines = await selfTest(installed, (check, work) => packages.get(check)!.run(ctx, work, (note) => note));
    const missing = CHECKS.filter((check) => !packages.has(check)).map((check) => `Not installed: pi install npm:@patronus-protect/pi-${check}`);
    ctx.ui.notify([...lines, ...missing, `Change this at any time with /${SETUP}.`].join("\n"), "info");
  }

  run<T>(ctx: ExtensionContext, work: (guard: Guard) => Promise<T>, failed: (note: string) => T): Promise<T> {
    return this.checker.run(hostOf(ctx), work, failed);
  }

  /** Blocks a user message the check finds something in; Pi then never sends it. */
  guardInput(): void {
    this.pi.on("input", async (event, ctx) => {
      const { ui } = ctx;
      // Pi has emptied the prompt by now, and shows the message only after the check.
      if (!this.checker.ready) ui.setWidget("patronus", [`> ${event.text.split("\n", 1)[0]}`, "Your message is sent once Patronus has loaded its models and checked it."]);
      try {
        return await this.run<{ action: "continue" | "handled" }>(ctx, async (guard) => {
          const checked = await guard.input(event.text, filesOf(event.images));
          if (!checked.blocked) return { action: "continue" };
          hostOf(ctx).notify(NOTE.input(this.checker.name, checked.found), "warning");
          return { action: "handled" };
        }, () => ({ action: "handled" }));
      } finally {
        ui.setWidget("patronus", undefined);
      }
    });
  }
}
