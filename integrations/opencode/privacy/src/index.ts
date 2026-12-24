// SPDX-License-Identifier: MIT
// Patronus Privacy for OpenCode: masks personal data and secrets in every message before the model reads it.
import { maskCache, maskStrings } from "./shared/agent.ts";
import { plugin, type Patronus } from "./shared/opencode.ts";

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

/** Masks the parts of each message; the history is not scanned again. If the check fails, every text becomes the note. */
function masker({ run }: Patronus) {
  const recall = maskCache();
  return (messages: readonly (readonly Part[])[]): Promise<Part[][]> => {
    const all = (mask: Mask) => messages.map((parts) => parts.map((part) => maskPart(part, mask)));
    return run((guard) => recall(all, async (text) => (await guard.input(text)).text), (note) => all(() => note));
  };
}

/** The title OpenCode 1 gives a session until it has asked the model for one. */
const UNTITLED = /^New session - /;

export default plugin("privacy", (patronus, { client }) => {
  const mask = masker(patronus);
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
  };
}, async (patronus, { session }) => {
  const mask = masker(patronus);
  // Each kind of model request has a hook of its own; one left out would send the originals.
  for (const kind of ["context", "compaction", "generate", "title"] as const) {
    await session.hook(kind, async (event) => {
      const masked = await mask(event.messages.map((m) => m.content));
      event.messages = event.messages.map((m, i) => ({ ...m, content: masked[i] }) as unknown as typeof m);
    });
  }
});
