// SPDX-License-Identifier: MIT
// Test helper of the three packages (not shipped): a stand-in for OpenClaw.
type Handler = (event: any, ctx: any) => unknown;

/** Registers `plugin` as OpenClaw does; `emit` calls a hook and returns its result, `log` collects what the plugin logs. */
export function openClaw(plugin: any, pluginConfig: object = {}) {
  const hooks = new Map<string, Handler>();
  const log: string[] = [];
  const note = (message: string) => void log.push(message);
  plugin.register({ pluginConfig, config: {}, logger: { warn: note, error: note }, on: (hook: string, handler: Handler) => void hooks.set(hook, handler) });
  return { log, emit: async (hook: string, event: object, ctx: object = { sessionKey: "s" }) => (await hooks.get(hook)!(event, ctx)) as any };
}
