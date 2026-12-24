// SPDX-License-Identifier: MIT
// What the three Patronus Pi packages share beyond ../../common/agent.ts: flags, session start and messages.
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { Checker, LIST, NOTE, SHELL_CLEAR, type Check, type Host } from "./agent.ts";
import { DEFAULTS, Guard, INJECTION_CUTS, SHELL_CLEAR_MAX } from "./guard.ts";

/** Loading earlier, right after session_start, held Pi's RPC mode 3.7 s instead of 0.4 s before its first answer. */
const LOAD_AFTER_MS = 1000;

const hostOf = (ctx: ExtensionContext): Host => ({ cwd: ctx.cwd,
  notify: (message, level) => ctx.hasUI ? ctx.ui.notify(message, level) : console.error(message) });

/** One check of one package: its flags, and the checker built from them for each session. */
export class Patronus {
  private readonly pi: ExtensionAPI;
  private readonly checker: Checker<Guard>;

  constructor(pi: ExtensionAPI, check: Check, flags: ("wolf" | "tiger")[] = []) {
    this.pi = pi;
    this.checker = new Checker(check, () => ({ classes: pi.getFlag(`patronus-${check}`),
      wolf: pi.getFlag("patronus-no-wolf") !== true, tigerGuard: pi.getFlag("patronus-no-tiger") !== true,
      injectionCuts: pi.getFlag("patronus-cuts"), shellClear: pi.getFlag("patronus-shell-clear") }),
    (settings) => new Guard(settings), { injectionCuts: "--patronus-cuts", shellClear: "--patronus-shell-clear" });
    pi.registerFlag(`patronus-${check}`, { type: "string",
      description: `Classes Patronus ${this.checker.name} checks, comma-separated (default ${DEFAULTS[LIST[check]].join(",")})` });
    for (const flag of flags) {
      pi.registerFlag(`patronus-no-${flag}`, { type: "boolean", default: false,
        description: flag === "wolf" ? "Do not check likely injections again with Wolf Defender Edge" : "Do not check likely toxic text again with Tiger Guard" });
    }
    if (flags.includes("wolf")) {
      pi.registerFlag("patronus-cuts", { type: "string",
        description: `How many texts the first check hands to Wolf Defender Edge: ${INJECTION_CUTS.join(", ")} (default ${DEFAULTS.injectionCuts})` });
      pi.registerFlag("patronus-shell-clear", { type: "string",
        description: `At the fast cuts, the score up to which shell output passes without Wolf, up to ${SHELL_CLEAR_MAX}, or off (default ${SHELL_CLEAR})` });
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
