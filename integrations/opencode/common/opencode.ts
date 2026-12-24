// SPDX-License-Identifier: MIT
// What the three Patronus OpenCode packages share beyond ../../common/agent.ts: one plugin for OpenCode 1 and 2.
import type { Hooks, PluginInput } from "@opencode-ai/plugin";
import type { Plugin } from "@opencode/plugin";

import { Checker, NOTE, type Check, type Choices, type Host } from "./agent.ts";
import type { Guard } from "./guard.ts";

/** Loading the models holds OpenCode's process for a few seconds, so it starts once OpenCode is up. */
const LOAD_AFTER_MS = 1000;

/** The check of one package: `run` returns what `failed` makes of the note when the check cannot run. */
export interface Patronus {
  name: string;
  host: Host;
  run<T>(work: (guard: Guard) => T, failed: (note: string) => T): T;
}

function start(check: Check, options: Choices, host: Host): Patronus {
  const checker = new Checker(check, () => options);
  setTimeout(() => checker.load(host), LOAD_AFTER_MS).unref();
  return { name: checker.name, host, run: (work, failed) => checker.run(host, work, failed) };
}

/** The default export of a package: OpenCode 1 calls `server`, OpenCode 2 calls `setup`. */
export const plugin = (check: Check, version1: (patronus: Patronus) => Hooks,
  version2: (patronus: Patronus, context: Plugin.Context) => Promise<void>) => ({
  id: `patronus-${check}`,
  async server({ client, directory }: PluginInput, options: Choices = {}): Promise<Hooks> {
    return version1(start(check, options, { cwd: directory,
      // Not awaited, and a failure is ignored: without a screen there is nobody to show it to.
      notify: (message, variant) => void client.tui.showToast({ body: { message, variant } }).catch(() => {}) }));
  },
  async setup(context: Plugin.Context): Promise<void> {
    await version2(start(check, context.options, { cwd: context.location.directory, notify: (message) => console.error(message) }), context);
  },
});

/** The note to put in place of a user message, if the check finds something in it or cannot run. */
const blocked = ({ name, host, run }: Patronus, text: string): string | undefined => run((guard) => {
  const checked = guard.input(text);
  if (!checked.blocked) return undefined;
  const note = NOTE.input(name, checked.found);
  host.notify(note, "warning");
  return note;
}, (note) => note);

/**
 * Checks what the user sends. The note replaces a blocked message, and the model answers the note:
 * an error thrown here would show the user "Unexpected server error" and no reason.
 */
export const checkMessage1 = (patronus: Patronus): NonNullable<Hooks["chat.message"]> => async (_input, { message, parts }) => {
  // The content of attached text files is in text parts of its own by now.
  const note = blocked(patronus, parts.flatMap((p) => (p.type === "text" ? [p.text] : [])).join("\n"));
  if (note) parts.splice(0, parts.length, { id: parts[0].id, sessionID: message.sessionID, messageID: message.id, type: "text", text: note });
};

export const checkMessage2 = async (patronus: Patronus, { session }: Plugin.Context): Promise<void> => {
  await session.hook("prompt", (event) => {
    const note = blocked(patronus, event.prompt.text);
    if (note) event.prompt = { text: note };
  });
};
