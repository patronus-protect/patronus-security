// SPDX-License-Identifier: MIT
// What the three Patronus OpenClaw packages share beyond ../../common/agent.ts: settings, loading and the checks.
import type { OpenClawPluginApi, OpenClawPluginDefinition } from "openclaw/plugin-sdk/plugin-entry";

import { Checker, type Check, type Choices, type Host } from "./agent.ts";
import { WorkerGuard } from "./worker.ts";

/** OpenClaw gives a hook 10 to 15 s, too little for a long text on a slow machine; some hooks then let the original through. */
export const LONG = { timeoutMs: 120_000 };

/** The check of one package: `run` returns what `failed` makes of the note when the check cannot run. */
export interface Patronus {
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
    hooks({ run: (work, failed) => checker.run(host, work, failed) }, api);
  },
}) satisfies OpenClawPluginDefinition;
