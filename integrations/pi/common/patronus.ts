// SPDX-License-Identifier: MIT
// What the three Patronus Pi packages share beyond ../../common/agent.ts: flags, session start and messages.
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { Checker, NOTE, OPTIONS, type Check, type Choices, type Host } from "./agent.ts";
import { Guard } from "./guard.ts";

/** Loading earlier, right after session_start, held Pi's RPC mode 3.7 s instead of 0.4 s before its first answer. */
const LOAD_AFTER_MS = 1000;

const hostOf = (ctx: ExtensionContext): Host => ({ agent: "pi", cwd: ctx.cwd,
  notify: (message, level) => ctx.hasUI ? ctx.ui.notify(message, level) : console.error(message) });

/** The flags of the settings in agent.ts; those of `classes` are named after the check. */
const FLAGS: Record<Exclude<keyof Choices, "classes">, string> = {
  dynamicLabels: "patronus-dynamic-labels", dynamicExperts: "patronus-dynamic-experts", dynamicThreshold: "patronus-dynamic-threshold",
  dynamicLabelThresholds: "patronus-dynamic-label-thresholds", restore: "patronus-restore",
  injectionCuts: "patronus-cuts", toolResults: "patronus-tool-results", wolf: "patronus-no-wolf", tigerGuard: "patronus-no-tiger",
};

/** One check of one package: its flags, and the checker built from them for each session. */
export class Patronus {
  private readonly pi: ExtensionAPI;
  private readonly checker: Checker<Guard>;

  constructor(pi: ExtensionAPI, check: Check) {
    this.pi = pi;
    const options = Object.entries(OPTIONS[check]).map(([name, option]) =>
      ({ ...option, name, flag: name === "classes" ? `patronus-${check}` : FLAGS[name as keyof typeof FLAGS] }));
    this.checker = new Checker(check, () => Object.fromEntries(options.map(({ name, flag, default: value }) =>
      [name, value === true ? pi.getFlag(flag) !== true : pi.getFlag(flag)])), (settings) => new Guard(settings), (name) => `--${FLAGS[name as keyof typeof FLAGS]}`);
    for (const { flag, title, description, default: value } of options) {
      const about = `Patronus ${this.checker.name}, ${title}: ${description}`;
      if (value === true) pi.registerFlag(flag, { type: "boolean", default: false, description: `Turn off ${about}` });
      else pi.registerFlag(flag, { type: "string", description: value ? `${about} (default ${value})` : about });
    }
    pi.on("session_start", (_event, ctx) => {
      this.checker.reset();
      // Load the models a second after the session started, once Pi is up, not on the first message.
      // Ark Core loads them on Node's main thread (about 3 s for Security): Pi answers what comes in
      // meanwhile when they are loaded.
      setTimeout(() => this.checker.load(hostOf(ctx)), LOAD_AFTER_MS).unref();
    });
  }

  run<T>(ctx: ExtensionContext, work: (guard: Guard) => T, failed: (note: string) => Awaited<T>): T {
    return this.checker.run(hostOf(ctx), work, failed);
  }

  /** Blocks a user message the check finds something in; Pi then never sends it. */
  guardInput(): void {
    this.pi.on("input", (event, ctx) => this.run(ctx, (guard) => {
      const checked = guard.input(event.text);
      if (!checked.blocked) return { action: "continue" as const };
      hostOf(ctx).notify(NOTE.input(this.checker.name, checked.found), "warning");
      return { action: "handled" as const };
    }, () => ({ action: "handled" as const })));
  }
}
