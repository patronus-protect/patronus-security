// SPDX-License-Identifier: MIT
// Test helper of the three packages (not shipped): a stand-in for OpenCode 1 and 2.
type Handler = (...args: any[]) => unknown;

/** Starts `plugin` as OpenCode 1 does; `emit` calls a hook and returns its output object. */
export async function openCode1(plugin: any, options: object = {}, session: object = {}) {
  const notes: string[] = [];
  const client = { tui: { showToast: async ({ body }: any) => void notes.push(body.message) }, session };
  const hooks: Record<string, Handler> = await plugin.server({ client, directory: "/project" }, options);
  const emit = async (hook: string, input: object, output: any) => (await hooks[hook](input, output), output);
  return { emit, notes };
}

/** Starts `plugin` as OpenCode 2 does; `emit` calls a hook, named with its domain, and returns the event. */
export async function openCode2(plugin: any, options: object = {}, assert: Handler = async () => {}) {
  const hooks = new Map<string, Handler>();
  const domain = (name: string) => ({ hook: async (hook: string, handler: Handler) => void hooks.set(`${name}.${hook}`, handler) });
  await plugin.setup({ options, location: { directory: "/project" }, session: domain("session"), tool: domain("tool"),
    permission: { ...domain("permission"), assert } });
  return { emit: async (hook: string, event: any) => (await hooks.get(hook)!(event), event) };
}
