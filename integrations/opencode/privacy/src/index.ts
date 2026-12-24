// SPDX-License-Identifier: MIT
// Patronus Privacy for OpenCode: masks personal data and secrets in every request before the model reads it.
import { FILE_TOOLS, Masker, maskStrings } from "./shared/agent.ts";
import { plugin, REQUESTS2, type Patronus } from "./shared/opencode.ts";

type Mask = (text: string) => string;
const TEXTS = ["text", "output", "error", "prompt", "description", "filename"] as const;
/** What a message part of OpenCode 1 or 2, or the state of a tool call in 1, may hold. */
type Texts = { [K in (typeof TEXTS)[number]]?: unknown } & { input?: unknown };
type Part = Texts & { type: string; state?: Texts; result?: { type: string; value: unknown } };

/** A copy of `source` with `mask` applied to its texts; ids, provider data and images stay. */
function maskTexts<T extends Texts>(source: T, mask: Mask): T {
  const out: Texts = { ...source };
  for (const key of TEXTS) if (typeof source[key] === "string") out[key] = mask(source[key]);
  if (source.input !== undefined) out.input = maskStrings(source.input, mask);
  return out as T;
}

function maskPart(part: Part, mask: Mask): Part {
  const out = maskTexts(part, mask);
  if (part.state) out.state = maskTexts(part.state, mask);
  if (part.result) {
    const { type, value } = part.result;
    out.result = { type, value: type === "content" ? (value as Part[]).map((p) => maskPart(p, mask)) : maskStrings(value, mask) };
  }
  return out;
}

/** `mask` masks the parts of each message (if the check fails, every text becomes the note); `restore` undoes it for a file tool. */
function masker({ run }: Patronus) {
  const masker = new Masker();
  return {
    mask: (messages: readonly (readonly Part[])[]): Promise<Part[][]> => {
      const all = (mask: Mask) => messages.map((parts) => parts.map((part) => maskPart(part, mask)));
      return run((guard) => masker.mask(all, guard.pieces), (note) => all(() => note));
    },
    restore: <T>(tool: string, input: T): T => (FILE_TOOLS.includes(tool) ? masker.restore(input) : input),
  };
}

/** The title OpenCode 1 gives a session until it has asked the model for one. */
const UNTITLED = /^New session - /;

export default plugin("privacy", (patronus, { client }) => {
  const { mask, restore } = masker(patronus);
  return {
    // OpenCode 1 asks the model for a title with the first message before a plugin can mask it. So that
    // request is off, and the masked message gives the title.
    config: async (config) => {
      config.agent = { ...config.agent, title: { ...config.agent?.title, disable: true } };
    },
    "chat.message": async ({ sessionID }, { parts }) => {
      const { data: session } = await client.session.get({ path: { id: sessionID } });
      const first = parts.find((p) => p.type === "text");
      if (!first || !session || session.parentID || !UNTITLED.test(session.title)) return;
      const [[{ text }]] = await mask([[first]]);
      const title = String(text).trim().split("\n")[0].slice(0, 80);
      if (title) await client.session.update({ path: { id: sessionID }, body: { title } });
    },
    "experimental.chat.messages.transform": async (_input, { messages }) => {
      (await mask(messages.map((m) => m.parts))).forEach((parts, i) => (messages[i].parts = parts as typeof messages[number]["parts"]));
    },
    // OpenCode's own instructions with the user's AGENTS.md.
    "experimental.chat.system.transform": async (_input, { system }) => {
      const [parts] = await mask([system.map((text) => ({ type: "text", text }))]);
      system.splice(0, system.length, ...parts.map((p) => String(p.text)));
    },
    "tool.execute.before": async ({ tool }, output) => {
      Object.assign(output.args, restore(tool, output.args));
    },
  };
}, async (patronus, { session, tool }) => {
  const { mask, restore } = masker(patronus);
  for (const kind of REQUESTS2) {
    await session.hook(kind, async (event) => {
      const [system, ...masked] = await mask([event.system, ...event.messages.map((m) => m.content)]);
      event.system = system as typeof event.system;
      event.messages = event.messages.map((m, i) => ({ ...m, content: masked[i] }) as unknown as typeof m);
    });
  }
  await tool.hook("execute.before", (event) => {
    event.input = restore(event.tool, event.input);
  });
});
