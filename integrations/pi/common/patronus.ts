// SPDX-License-Identifier: MIT
// What the three Patronus Pi packages share beyond ../../common/agent.ts: flags, session start and messages.
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { Checker, NOTE, OPTIONS, filesOf, type Check, type Choices, type Host } from "./agent.ts";
import type { Guard } from "./guard.ts";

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
  private readonly checker: Checker;

  constructor(pi: ExtensionAPI, check: Check) {
    this.pi = pi;
    const options = Object.entries(OPTIONS[check]).map(([name, option]) =>
      ({ ...option, name, flag: name === "classes" ? `patronus-${check}` : FLAGS[name as keyof typeof FLAGS] }));
    this.checker = new Checker(check, () => Object.fromEntries(options.map(({ name, flag, default: value }) =>
      [name, value === true ? pi.getFlag(flag) !== true : pi.getFlag(flag)])), (name) => `--${FLAGS[name as keyof typeof FLAGS]}`);
    for (const { flag, title, description, default: value } of options) {
      const about = `Patronus ${this.checker.name}, ${title}: ${description}`;
      if (value === true) pi.registerFlag(flag, { type: "boolean", default: false, description: `Turn off ${about}` });
      else pi.registerFlag(flag, { type: "string", description: value ? `${about} (default ${value})` : about });
    }
    pi.on("session_start", (_event, ctx) => {
      this.checker.reset();
      const { hasUI, ui } = ctx;
      void this.checker.load({ ...hostOf(ctx),
        ...(hasUI ? { progress: (text) => ui.setWidget(`patronus-${check}`, text ? [text] : undefined) } : {}) });
    });
    // Pi throws when a session's context is used after its end.
    pi.on("session_shutdown", () => this.checker.reset());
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
