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
  return (messages: readonly (readonly Part[])[]): Part[][] => {
    const all = (mask: Mask) => messages.map((parts) => parts.map((part) => maskPart(part, mask)));
    return run((guard) => all((text) => recall(text, (original) => guard.input(original).text)), (note) => all(() => note));
  };
}

export default plugin("privacy", (patronus) => {
  const mask = masker(patronus);
  return {
    "experimental.chat.messages.transform": async (_input, { messages }) => {
      mask(messages.map((m) => m.parts)).forEach((parts, i) => (messages[i].parts = parts as typeof messages[number]["parts"]));
    },
  };
}, async (patronus, { session }) => {
  const mask = masker(patronus);
  // Each kind of model request has a hook of its own; one left out would send the originals.
  for (const kind of ["context", "compaction", "generate", "title"] as const) {
    await session.hook(kind, (event) => {
      const masked = mask(event.messages.map((m) => m.content));
      event.messages = event.messages.map((m, i) => ({ ...m, content: masked[i] }) as unknown as typeof m);
    });
  }
});
