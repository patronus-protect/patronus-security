// SPDX-License-Identifier: MIT
// What the three Patronus OpenCode packages share beyond ../../common/agent.ts: one plugin for OpenCode 1 and 2.
import type { Hooks, PluginInput } from "@opencode-ai/plugin";
import type { Plugin } from "@opencode/plugin";

import { Checker, NOTE, filesOf, type Check, type Choices, type Host } from "./agent.ts";
import type { Guard } from "./guard.ts";

/** The check of one package: `run` returns what `failed` makes of the note when the check cannot run. */
export interface Patronus {
  name: string;
  options: Choices;
  host: Host;
  run<T>(work: (guard: Guard) => Promise<T>, failed: (note: string) => T): Promise<T>;
}

function start(check: Check, options: Choices, host: Host): Patronus {
  const checker = new Checker(check, () => options);
  void checker.load(host);
  return { name: checker.name, options, host, run: (work, failed) => checker.run(host, work, failed) };
}

/** The default export of a package: OpenCode 1 calls `server`, OpenCode 2 calls `setup`. */
export const plugin = (check: Check, version1: (patronus: Patronus, input: PluginInput) => Hooks,
  version2: (patronus: Patronus, context: Plugin.Context) => Promise<void>) => ({
  id: `patronus-${check}`,
  async server(input: PluginInput, options: Choices = {}): Promise<Hooks> {
    // Not awaited, and a failure is ignored: without a screen there is nobody to show it to.
    const notify: Host["notify"] = (message, variant) => void input.client.tui.showToast({ body: { message, variant } }).catch(() => {});
    return version1(start(check, options, { agent: "opencode", cwd: input.directory, notify,
      progress: (message) => message && notify(message, "info") }), input);
  },
  async setup(context: Plugin.Context): Promise<void> {
    await version2(start(check, context.options, { agent: "opencode", cwd: context.location.directory, notify: (message) => console.error(message) }), context);
  },
});

const NOTES = { user: NOTE.input, assistant: (_name: string, found: string[]) => NOTE.answer(found) };
type Role = keyof typeof NOTES;

/** The note to put in place of a user message or an answer, if the check finds something in it or cannot run. */
const blocked = ({ name, host, run }: Patronus, text: string, role: Role = "user", files?: Buffer[]): Promise<string | undefined> => run(async (guard) => {
  const checked = await (role === "user" ? guard.input(text, files) : guard.answer(text));
  if (!checked.blocked) return undefined;
  const note = NOTES[role](name, checked.found);
  if (role === "user") host.notify(note, "warning");
  return note;
}, (note) => note);

/**
 * Checks what the user sends. The note replaces a blocked message, and the model answers the note:
 * an error thrown here would show the user "Unexpected server error" and no reason.
 */
export const checkMessage1 = (patronus: Patronus): NonNullable<Hooks["chat.message"]> => async (_input, { message, parts }) => {
  // The content of attached text files is in text parts of its own by now.
  const note = await blocked(patronus, parts.flatMap((p) => (p.type === "text" ? [p.text] : [])).join("\n"), "user", filesOf(parts));
  if (note) parts.splice(0, parts.length, { id: parts[0].id, sessionID: message.sessionID, messageID: message.id, type: "text", text: note });
};

/** The answer of OpenCode 1. It has already streamed to the screen; this replaces it in the session and for the model. */
export const checkAnswer1 = (patronus: Patronus): NonNullable<Hooks["experimental.text.complete"]> => async (_input, output) => {
  output.text = await blocked(patronus, output.text, "assistant") ?? output.text;
};

/** Every kind of request OpenCode 2 sends to the model; each has a hook of its own. */
export const REQUESTS2 = ["context", "compaction", "generate", "title"] as const;

/**
 * Checks what the user sends in OpenCode 2, with the files attached: only the request to the model holds
 * the text of text files. With `answers` also what the model said: OpenCode 2 cannot change an answer, so the note
 * replaces it in the requests that follow. The user sees the note about a file or an answer below it.
 */
export async function checkMessages2(patronus: Patronus, { session, event }: Plugin.Context, answers = false): Promise<void> {
  /** The outcome per text, so the history is not checked again for each request. */
  const outcomes = new Map<string, string | undefined>();
  /** The notes to show once a session is idle: a message sent before that would start the model again. */
  const notes = new Map<string, string>();
  /** Which session was told about which text, as the history comes back with each request. */
  const told = new Set<string>();
  const check = async (text: string, role: Role, sessionID?: string, files: Buffer[] = []) => {
    const key = `${role} ${text}`;
    if (outcomes.size >= 10_000) outcomes.clear();
    const note = outcomes.has(key) && !files.length ? outcomes.get(key) : await blocked(patronus, text, role, files);
    if (!files.length) outcomes.set(key, note);
    if (!note) return undefined;
    outcomes.set(`user ${note}`, undefined);
    if (sessionID && !told.has(`${sessionID} ${key}`)) {
      if (told.size >= 10_000) told.clear();
      told.add(`${sessionID} ${key}`);
      notes.set(sessionID, note);
    }
    return note;
  };
  await session.hook("prompt", async (event) => {
    // An attached text file is in the request to the model as text.
    const files = event.prompt.files?.filter((file) => !file.uri.startsWith("data:text/"));
    const note = await check(event.prompt.text, "user", undefined, filesOf(files));
    if (note) event.prompt = { text: note };
  });
  for (const kind of REQUESTS2) {
    await session.hook(kind, async (event) => {
      event.messages = await Promise.all(event.messages.map(async (message) => {
        const { role, content } = message;
        if (role !== "user" && !(answers && role === "assistant")) return message;
        const parts = await Promise.all(content.map(async (part) => {
          const note = part.type === "text" ? await check(part.text, role, event.sessionID) : undefined;
          return note ? { type: "text", text: note } : part;
        }));
        return { ...message, content: parts } as typeof message;
      }));
    });
  }
  if (answers) await session.hook("experimental.idle", async ({ sessionID }) => {
    const answer = (await session.context({ sessionID })).findLast((m) => m.type === "assistant");
    for (const part of answer?.content ?? []) if (part.type === "text") await check(part.text, "assistant", sessionID);
  });
  void (async () => {
    for await (const { data } of event.subscribe({ types: ["session.execution.succeeded"] })) {
      const { sessionID } = data as { sessionID: string };
      const note = notes.get(sessionID);
      notes.delete(sessionID);
      if (note) await session.synthetic({ sessionID, text: note, description: note, resume: false });
    }
  })().catch((error) => patronus.host.notify(`Patronus ${patronus.name} cannot show its notes in the session: ${error}`, "warning"));
}
