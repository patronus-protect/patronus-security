// SPDX-License-Identifier: MIT
// Test helper of the three packages (not shipped): a stand-in for OpenCode 1 and 2.
import { EventEmitter, on } from "node:events";
import { setImmediate } from "node:timers/promises";

type Handler = (...args: any[]) => unknown;

/** Starts `plugin` as OpenCode 1 does; `emit` calls a hook and returns its output object. */
export async function openCode1(plugin: any, options: object = {}, session: object = {}) {
  const notes: string[] = [];
  const client = { tui: { showToast: async ({ body }: any) => void notes.push(body.message) }, session };
  const hooks: Record<string, Handler> = await plugin.server({ client, directory: "/project" }, options);
  const emit = async (hook: string, input: object, output: any) => (await hooks[hook](input, output), output);
  return { emit, notes };
}

/**
 * Starts `plugin` as OpenCode 2 does; `emit` calls a hook, named with its domain, and returns the event.
 * `history` is what the session holds; `idle` ends a run, and `shown` collects the notes for the user.
 */
export async function openCode2(plugin: any, options: object = {}, assert: Handler = async () => {}, history: object[] = []) {
  const hooks = new Map<string, Handler>();
  const domain = (name: string) => ({ hook: async (hook: string, handler: Handler) => void hooks.set(`${name}.${hook}`, handler) });
  const shown: object[] = [];
  const events = new EventEmitter();
  const event = { async *subscribe() { for await (const [data] of on(events, "idle")) yield { data }; } };
  await plugin.setup({ options, location: { directory: "/project" }, tool: domain("tool"), event, permission: { ...domain("permission"), assert },
    session: { ...domain("session"), context: async () => history, synthetic: async (note: object) => void shown.push(note) } });
  return { shown, emit: async (hook: string, event: any) => (await hooks.get(hook)!(event), event),
    idle: async (sessionID: string) => { events.emit("idle", { sessionID }); await setImmediate(); } };
}
