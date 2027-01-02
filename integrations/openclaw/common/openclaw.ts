// SPDX-License-Identifier: MIT
// What the three Patronus OpenClaw packages share beyond ../../common/agent.ts: settings, loading and the checks.
import type { OpenClawPluginApi, OpenClawPluginDefinition } from "openclaw/plugin-sdk/plugin-entry";

import { Checker, NOTE, type Check, type Choices, type Host } from "./agent.ts";
import { WorkerGuard } from "./worker.ts";

/** OpenClaw gives a hook 10 to 15 s, too little for a long text on a slow machine; some hooks then let the original through. */
export const LONG = { timeoutMs: 120_000 };

/** The check of one package: `run` returns what `failed` makes of the note when the check cannot run. */
export interface Patronus {
  name: string;
  run<T>(work: (guard: WorkerGuard) => Promise<T>, failed: (note: string) => Awaited<T>): Promise<T>;
}

/** The default export of a package. */
export const plugin = (check: Check, hooks: (patronus: Patronus, api: OpenClawPluginApi) => void) => ({
  id: `patronus-${check}`,
  register(api: OpenClawPluginApi) {
    const checker = new Checker(check, () => (api.pluginConfig ?? {}) as Choices, (settings) => new WorkerGuard(settings));
    const host: Host = { cwd: api.config.agents?.defaults?.workspace ?? process.cwd(),
      notify: (message, level) => api.logger[level === "warning" ? "warn" : "error"](message) };
    // Not in register: commands such as `openclaw plugins list` run it too.
    api.on("gateway_start", () => checker.load(host));
    hooks({ name: checker.name, run: (work, failed) => checker.run(host, work, failed) }, api);
  },
}) satisfies OpenClawPluginDefinition;

/** What Moderation tells the model to say in place of an answer; OpenClaw sends it as a message, which Security must not take for an attack. */
export const REPLACE = "Reply with only this sentence: Patronus Moderation removed this answer.";

/** Blocks a user message the check finds something in; the user gets the note, the model nothing. */
export function checkMessage({ name, run }: Patronus, api: OpenClawPluginApi): void {
  const block = (message: string) => ({ outcome: "block" as const, reason: `Patronus ${name}`, message });
  api.on("before_agent_run", ({ prompt }) => run(async (guard) => {
    const { blocked, found } = await guard.input(prompt.replace(REPLACE, ""));
    return blocked ? block(NOTE.input(name, found)) : { outcome: "pass" as const };
  }, block), LONG);
}
