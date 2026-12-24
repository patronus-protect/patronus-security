// SPDX-License-Identifier: MIT
// Patronus Privacy for Pi: masks personal data and secrets in every message before the model reads it.
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { FILE_TOOLS, Masker, maskStrings } from "./shared/agent.ts";
import { Patronus } from "./shared/patronus.ts";

type Part = { type: string; text?: string; thinking?: string; arguments?: unknown };
type Message = { role: string; content?: string | Part[]; summary?: string; command?: string; output?: string };

/** `message` with `mask` applied to each of its texts; the same object if nothing changed. */
function maskMessage(message: Message, maskText: (text: string) => string): Message {
  let changed = false;
  const mask = (text: string) => {
    const masked = maskText(text);
    changed ||= masked !== text;
    return masked;
  };
  const out: Message = { ...message };
  if (typeof message.content === "string") out.content = mask(message.content);
  else if (message.content) {
    out.content = message.content.map((p) => p.type === "text" && p.text ? { ...p, text: mask(p.text) }
      : p.type === "thinking" && p.thinking ? { ...p, thinking: mask(p.thinking) }
      : p.type === "toolCall" ? { ...p, arguments: maskStrings(p.arguments, mask) } : p);
  }
  for (const key of ["summary", "command", "output"] as const) if (message[key]) out[key] = mask(message[key]);
  return changed ? out : message;
}

export default function (pi: ExtensionAPI) {
  const patronus = new Patronus(pi, "privacy");
  const masker = new Masker();

  /** `messages` with their texts masked; if the check fails, every text becomes the note. */
  const mask = <T>(ctx: ExtensionContext, messages: T[]): Promise<T[]> => {
    const all = (mask: (text: string) => string) => messages.map((m) => maskMessage(m as Message, mask) as T);
    return patronus.run(ctx, (guard) => masker.mask(all, (text) => guard.pieces(text)), (note) => all(() => note));
  };

  pi.on("context", async ({ messages }, ctx) => {
    const masked = await mask(ctx, messages);
    return masked.some((m, i) => m !== messages[i]) ? { messages: masked } : undefined;
  });

  // Pi writes summaries from what it hands over here, without a "context" event.
  pi.on("session_before_compact", async ({ preparation }, ctx) => {
    preparation.messagesToSummarize = await mask(ctx, preparation.messagesToSummarize);
    preparation.turnPrefixMessages = await mask(ctx, preparation.turnPrefixMessages);
    const [{ summary }] = await mask(ctx, [{ role: "", summary: preparation.previousSummary }]);
    preparation.previousSummary = summary;
  });
  pi.on("session_before_tree", async ({ preparation: { entriesToSummarize: entries } }, ctx) => {
    const messages = await mask(ctx, entries.map((e) => (e.type === "message" ? e.message : e)));
    entries.splice(0, entries.length, ...entries.map((e, i) => (e.type === "message" ? { ...e, message: messages[i] } : messages[i]) as typeof e));
  });

  pi.on("tool_call", ({ toolName, input }) => {
    if (!FILE_TOOLS.includes(toolName)) return;
    try {
      Object.assign(input, masker.restore(input));
    } catch (error) {
      return { block: true, reason: (error as Error).message };
    }
  });
}
